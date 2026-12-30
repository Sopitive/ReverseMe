// HelpVerbsHybrid.cpp -- help entry (category: whole): hybrid.
#include "help/HelpData.h"

namespace rmhelp {

void AddVerbsHybrid(std::vector<VerbDoc>& v) {
    v.push_back({"hybrid", "", "whole",
        "take over one or more functions of a module, on a copy, by compiling source over them",
        "reverseme hybrid <module> <function>[,<function>...] --src <file.c>\n"
        "                 [--out <path>] [--syms <tsv>] [--map <file>] [--apply] [--json]\n"
        "reverseme hybrid project init      <project-dir> <module> [--dll <path>]\n"
        "reverseme hybrid project class-add <project-dir> <name> [--desc TEXT]\n"
        "reverseme hybrid project add       <project-dir> <class> <function>[,<function>...]\n"
        "reverseme hybrid project status    <project-dir> [--json]\n"
        "reverseme hybrid project build     <project-dir> --out <path> [--apply] [--json]\n",
        "<module>      the binary, by file name (see help modules)\n"
        "<function>    one or more names `func`/`names` already knows for this module, comma-\n"
        "              separated or repeated as separate arguments\n"
        "<project-dir> a directory this verb owns (project.json, classes/<name>/, decomp/, ...);\n"
        "              `init` creates it, every other `project` subcommand expects it to exist\n"
        "<class>       a name YOU choose, grouping functions the way real source would -- a real\n"
        "              C++ class/struct if the function is a method and you know it, anything\n"
        "              else otherwise. Must already exist (`class-add`); there is no way to add a\n"
        "              function with no class\n",
        "--src <file.c>   a C file defining (at least) every named function -- decompiled, hand-\n"
        "                 edited, or both; other functions in it are ignored\n"
        "--out <path>     where the patched copy is written. Default: <module> with \".hybrid\"\n"
        "                 before its extension, beside the original -- the original is NEVER\n"
        "                 touched without --apply naming it explicitly\n"
        "--syms <tsv>     an `emit` tree's syms.tsv (name/RVA/kind rows): resolves a global this\n"
        "                 source reads or writes, and a dllimport'd API it calls, to their real\n"
        "                 addresses in the module -- `emit` always writes one, so a function lifted\n"
        "                 the normal way (decompile-all + emit) already has this\n"
        "--map <file>     an lld-link /MAP of a build matching --src, for the same GLOBAL lookup\n"
        "                 when there is no emit tree; it has no import rows, so a function calling\n"
        "                 a dllimport'd API still needs --syms\n"
        "--apply          allow --out to be the module's own path, or a path under what looks\n"
        "                 like a game install (steamapps/common); refused otherwise\n"
        "--json           one line of JSON instead of the text report\n"
        "--desc TEXT      (project class-add) a one-line note on what the class groups, kept in\n"
        "                 its class.json; purely for your own reference\n",
        "Compiles --src once (clang, -O0) and, for each named function, tries one of three\n"
        "placements, in order (docs/HYBRID.md): INPLACE (the recompiled function, plus any of its\n"
        "own trailing padding, fits where the original lived -- same entry address, no jmp at all),\n"
        "CONTINUATION (it doesn't fit, but its first basic block(s) do: that head stays at the\n"
        "original address and falls through into a jmp to the rest, in a newly appended executable\n"
        "section), or HOOK (not even the first basic block fits: the entry becomes a 5-byte jmp\n"
        "straight to the whole recompiled body there instead). A function the classifier refuses\n"
        "outright -- too small even for a 5-byte jmp, needs its own exception handler, more than one\n"
        "piece, something jumps into its middle, ... -- is reported and left untouched; see its\n"
        "reason. The \"something jumps into its middle\" check needs a census built first\n"
        "(emit --bytes none --bytes-eh all --link over the whole module) -- without one, check by hand\n"
        "with `callers`/`ripxref` on the address before trusting a function picked from a real module.\n"
        "Every other named function, not just the ones that changed, is still checked:\n"
        "a byte-diff against the original (only the spans this run owns may differ), the rebuilt\n"
        "RUNTIME_FUNCTION table must stay sorted, and every rebuilt UNWIND_INFO must re-decode --\n"
        "failing any of that refuses to write the output at all, rather than write a broken copy.\n"
        "Everything but these two paragraphs of front-end argument handling runs natively in\n"
        "src/hybrid/ (no Python), proved end to end by tests/hybrid.sh on a\n"
        "self-contained fixture module (never a real one) -- read docs/HYBRID.md before relying on\n"
        "this for anything beyond that: there is no cave reuse yet (overflow always goes to fresh\n"
        "appended space, never a dead stretch of the original image).\n"
        "\n"
        "`project` keeps functions across runs instead of specifying them fresh every time: `init`\n"
        "resolves and records the module (read-only, never written); `class-add` declares a named\n"
        "group, which must exist before `add` can put a function in it -- there is no way to add a\n"
        "loose function; each class is ONE shared, hand-editable src.c (several functions per file,\n"
        "as real source would have them), and `build` compiles every class, plans and patches all of\n"
        "them together into one output -- a function in one class calling a function in a different\n"
        "class (or one not in the project at all) resolves to its real address regardless. `status`\n"
        "reports every class's functions and whether each still classifies as takeable. `decomp/`\n"
        "inside the project is a real `emit` tree over the union of every function ever added,\n"
        "regenerated on each `add` -- the path to a full decompile project is to keep adding until it\n"
        "covers most of the module, then drop its --list restriction and move on to `emit --link`,\n"
        "with each class's src.c as that tree's per-function overrides. Proved the same way, on the\n"
        "same fixture (tests/hybrid_project.sh).\n",
        "The text report lists every named function's outcome (REFUSED <reason>, or its placement\n"
        "and byte count) and, on success, where the patched copy was written. `--json` gives\n"
        "{\"module\":...,\"out\":<path or null>,\"functions\":[{\"name\":...,\"status\":...,\n"
        "\"strategy\":...,\"bytes\":[...],\"reason\":[...]|null}, ...]}; `out` is null whenever nothing\n"
        "was written (every function refused, or a safety check failed after building).\n",
        "reverseme hybrid mylib.dll ht_edit --src fixed.c --out mylib.hybrid.dll\n"
        "reverseme hybrid mylib.dll fn_a,fn_b,fn_c --src lifted.c --syms emit_out/syms.tsv --json\n"
        "reverseme hybrid project init myproj mylib.dll\n"
        "reverseme hybrid project class-add myproj UI --desc \"render frame / HUD\"\n"
        "reverseme hybrid project add myproj UI PushFrame,DrawCursor\n"
        "reverseme hybrid project build myproj --out mylib.hybrid.dll\n",
        "classify names func emit",
        "Linux, Windows (no Python: the engine is native; `--target x86_64-pc-windows-msvc` clang\n"
        "+ lld-link must be available, and the fixture proof's load step needs wine, which is\n"
        "Linux-only)"});
}

}  // namespace rmhelp
