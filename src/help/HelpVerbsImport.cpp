// HelpVerbsImport.cpp -- help entries (category: names): import, import-script.
#include "help/HelpData.h"

namespace rmhelp {

void AddVerbsImport(std::vector<VerbDoc>& v) {
    v.push_back({"import", "", "names",
        "bring everything from an IDA database or Ghidra program over: names, types, prototypes, comments",
        "reverseme import <module> --from ida <db.i64|db.idb> [--native|--idalib] [--no-copy]\n"
        "reverseme import <module> --from ghidra <project.gpr|project-dir> <program>\n"
        "reverseme import <module> --from pdb <file.pdb>\n"
        "reverseme import <module> --from dwarf [<debug-file>]\n"
        "reverseme import <module> --from il2cpp [global-metadata.dat]\n"
        "reverseme import <module> --from delphi\n"
        "reverseme import <module> --from file <export.json>\n"
        "reverseme import <module> --from ... [--only names,types,protos,locals,comments,funcs,bookmarks]\n"
        "                          [--dry-run] [--force] [--by WHO] [--confidence high|med|low]\n"
        "                          [--all-protos] [--keep-boilerplate] [--report FILE] [--json]\n",
        "<module>    the binary the database was made from, by file name (see help modules)\n"
        "--from ida      an IDA database (.i64/.idb); read natively -- no IDA, idalib or Python needed\n"
        "--from ghidra   a Ghidra project (.gpr or its folder) and the program name in it; headless, read-only\n"
        "--from pdb      a Microsoft PDB; read natively\n"
        "--from dwarf    DWARF debug data, in the program or in its separate debug file (see help dwarf)\n"
        "--from il2cpp   a Unity game's metadata, found next to the program when not given (same as `il2cpp --apply`)\n"
        "--from delphi   the class records of a Delphi or Free Pascal program (same as `delphi --apply`)\n"
        "--from file     an rm-import-v1 JSON file (what `import-script` exporters write)\n",
        "--native        (--from ida) require the native reader; error out instead of falling back to idalib\n"
        "--idalib        (--from ida) use the idalib (Python) exporter instead of the native reader\n"
        "                (needed for Hex-Rays locals and pseudocode comments, stack-frame names)\n"
        "--only LIST     categories to import: names types protos locals comments funcs bookmarks\n"
        "                (default: all)\n"
        "--dry-run, -n   print the summary, write nothing (no records, types, report file)\n"
        "--force         overwrite existing real names, user types and applied types; accept a\n"
        "                database from another build\n"
        "--by WHO        the by= written on records (default ida / ghidra / import)\n"
        "--confidence C  confidence written on name records: high | med | low (default med)\n"
        "--all-protos    also the prototypes IDA / Ghidra inferred, not only the ones a person set\n"
        "--keep-boilerplate   also loader / analyzer comments (UWOP_*, jumptable ... case, RTTI plates)\n"
        "                and any text repeated on 25+ addresses\n"
        "--report FILE   where the list of skipped / degraded items goes (default\n"
        "                <store>/<sha16>.import-report.txt)\n"
        "--no-copy       (--from ida) open the .i64 in place instead of a temporary copy\n"
        "--json          the summary as one JSON document\n"
        "--dll <path>    analyse this file under the module name (records the path in\n"
        "                .reverseme/dllpaths.txt)\n",
        "One command moves what you have in IDA or Ghidra into this tool's stores, so nothing is\n"
        "re-typed. It reads the neutral file rm-import-v1 (docs/IMPORT.md, `reverseme docs\n"
        "import`) and applies each part the right way:\n"
        "\n"
        "  names      -> annotation store (by=ida|ghidra), same rules as `names import`: a real name\n"
        "                is kept unless --force, the input SHA-256 must match (exit 5 if not)\n"
        "  types      -> user types: structs and unions with members at absolute offsets, arrays,\n"
        "                nested structs, pointers, typedefs; enums become integer typedefs (values\n"
        "                in <sha16>.import-enums.h), bitfields one storage integer, function\n"
        "                pointers void *; your names win over inferred types\n"
        "  protos     -> applied argument / return types (what `types <m> apply` stores) and typed\n"
        "                globals; `func` then prints `WinMain(HINSTANCE__ *a1, ..., char *a3, ...)`\n"
        "  locals     -> notes on the function (our vN ids cannot be matched to IDA's names)\n"
        "  comments, bookmarks, function-start hints -> notes on the record of the address, found\n"
        "                by show / find / the SQL annotations table\n"
        "\n"
        "Run with --dry-run first. A re-import is idempotent (0 records written the second time).\n"
        "--from ida reads the database directly (the IDA 9.x container), with no IDA / idalib /\n"
        "Python: names, function boundaries, comments, bookmarks, prototypes, typed globals, typedefs,\n"
        "enums and struct/union layouts. It leaves out Hex-Rays edits (renamed locals, pseudocode\n"
        "comments; it says how many functions have some), stack-frame names, bitmask enums and what it\n"
        "cannot model exactly (image-base-relative pointers, some bitfield packings) -- there --idalib\n"
        "(needs REVERSEME_IDA_PYTHON, a Python with the idapro package, and REVERSEME_IDADIR) or\n"
        "`import-script ida` in the IDA GUI (File > Script file, JSON to --from file) still apply.\n"
        "--from ghidra runs analyzeHeadless (REVERSEME_GHIDRA_HOME, or Settings > External tools in the\n"
        "GUI); inside the Ghidra GUI use `import-script ghidra`.\n"
        "\n"
        "Exit codes: 0 ok, 1 usage, 2 file / store error, 3 exporter failed, 5 database from another\n"
        "build (refused).\n",
        "A summary like names import's, one block per category: counts (in the database / new /\n"
        "unchanged / kept ...), then `degraded / skipped, by reason` (the most frequent first) and\n"
        "the path of the report file that lists every item. stderr starts with the store line.\n"
        "--json: {module, sha256, source, dry_run, records_written, categories:{<cat>:{<counter>:N}},\n"
        "reasons:{...}, exporter_notes:[...], examples:[...], store_file, report_file}.\n",
        "reverseme import reach_tag_test.exe --from ida reach_tag_test.exe.i64 --dry-run\n"
        "    (a Halo: Reach tool build; the .i64 is copied first, nothing is written)\n"
        "    // import reach_tag_test.exe: IDA database reach_tag_test.exe.i64\n"
        "    //   names: 107474 in the database, 15281 new, 0 overwritten, 0 unchanged, 0 kept (existing name)\n"
        "    //   types: 457 structs/unions in the database, 457 new, 0 replaced, 0 unchanged ...\n"
        "    //   protos: 686 functions with a user prototype, 1534 args new, ... 626 returns new ...\n"
        "    //   comments: 427633 in the database, 5981 imported, 324846 skipped: auto-generated ...\n"
        "    //   locals: 2145 functions with named locals / frame variables ... 3076 stack-frame variables kept as notes\n"
        "    //   funcs: 98038 functions in the database, 97972 also in this tool's index, 66 start hints ...\n"
        "    //   degraded / skipped, by reason:\n"
        "    //     3076  locals: kept as notes only (our vN ids carry no stack offset ...)\n"
        "    //     55  types: enum kept as an integer typedef (enumerators in the import-enums header)\n"
        "reverseme import reach_tag_test.exe --from ida reach_tag_test.exe.i64 --only types,protos\n"
        "    just the structs / enums / typedefs and the prototypes; then `func` prints the typed signature:\n"
        "    int32_t __fastcall WinMain(HINSTANCE__ *a1, HINSTANCE__ *a2, char *a3, int32_t a4)\n"
        "    (it was `int __fastcall sub_14005D3C0(__int64 a1, __int64 a2, __int64 a3, int a4)`)\n"
        "reverseme import mylib.dll --from ghidra /work/proj.gpr mylib.dll\n"
        "    a Ghidra program, read-only (names, data types, user signatures, comments, Note bookmarks)\n"
        "reverseme import mylib.dll --from file mylib.dll.i64.rm-import.json --json\n"
        "    the file an exporter script wrote inside the IDA / Ghidra GUI, as one JSON document\n",
        "import-script names types howto:move-from-ida-ghidra howto:import-names howto:user-types "
        "topic:naming topic:store",
        "all"});

    v.push_back({"import-script", "", "names",
        "print the exporter script to run inside the IDA or Ghidra GUI",
        "reverseme import-script ida|ghidra [--out FILE]\n",
        "ida      tools/import/ida_export.py: File > Script file... in IDA (any IDA 9.x with IDAPython)\n"
        "ghidra   tools/import/ghidra_export.java: Script Manager in Ghidra (headless: analyzeHeadless\n"
        "         -postScript)\n",
        "(none)   the global --out FILE / -o FILE saves the script instead of printing it\n",
        "The exporters are compiled into the binary, so a release package needs no tools/ folder.\n"
        "The IDA script writes <database>.rm-import.json next to the database (RM_IMPORT_OUT and\n"
        "RM_IMPORT_ONLY in IDA's environment change that); the Ghidra script asks for the output\n"
        "file. Feed the file to `reverseme import <module> --from file`. The same scripts run\n"
        "headless: `import --from ida|ghidra` uses them.\n",
        "The script text on stdout (or `// wrote <file>` and how to run it on stderr with --out).\n",
        "reverseme import-script ida --out ida_export.py\n"
        "    then in IDA: File > Script file... > ida_export.py\n"
        "reverseme import-script ghidra --out ~/ghidra_scripts\n"
        "    then add that folder in Ghidra's Script Manager and run ghidra_export.java\n",
        "import howto:move-from-ida-ghidra",
        "all"});
}

} // namespace rmhelp
