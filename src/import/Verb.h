#pragma once
// ---------------------------------------------------------------------------
// import/Verb.h  --  `import <module> --from ida|ghidra|file ...` and `import-script ida|ghidra`
//
// Included INTO Cli.cpp (after NamesVerb.h): it uses that TU's AnnotTarget / LoadPeImage / ExSec and the
// namesverb process helpers. The format and the exporters are documented in docs/release/IMPORT.md;
// the applying code is src/import/Apply*.cpp, which knows nothing about the CLI.
// ---------------------------------------------------------------------------
#include "import/Apply.h"
#include "rm_import_scripts.h"   // build/gen: tools/import/* compiled in
#include "help/Help.h"

namespace importverb {

inline const char* ScriptText(const std::string& name) {
    for (size_t i = 0; i < kImportScriptsN; ++i) if (name == kImportScripts[i].name) return kImportScripts[i].text;
    return nullptr;
}

inline int Usage() {
    std::cerr <<
        "usage: reverseme import <module> --from ida <db.i64|db.idb> [--native|--idalib] [--no-copy]\n"
        "                                 --from ghidra <project.gpr|project-dir> <program>\n"
        "                                 --from pdb <file.pdb>              (native PDB reader: names, prototypes, typed globals, struct/enum layouts)\n"
        "                                 --from dwarf [<debug-file>]        (DWARF of gcc, clang or rustc, in the program or its debug file)\n"
        "                                 --from il2cpp [global-metadata.dat]  (a Unity game: C# names, prototypes, class layouts, texts)\n"
        "                                 --from delphi                      (a Delphi / Free Pascal program: names, prototypes, class layouts)\n"
        "                                 --from file <export.json>          (an rm-import-v1 file; see import-script)\n"
        "         --from ida reads the database natively (no IDA/idalib/Python); --idalib forces the idalib path,\n"
        "         --native requires the native reader (errors instead of falling back).\n"
        "                       [--only names,types,protos,locals,comments,funcs,bookmarks] [--dry-run] [--force]\n"
        "                       [--by WHO] [--confidence high|med|low] [--all-protos] [--keep-boilerplate] [--report FILE] [--json] [--dll <path>]\n"
        "       reverseme import-script ida|ghidra [--out FILE]      (the exporter to run inside the IDA / Ghidra GUI)\n";
    return rmhelp::UsageHint("import");
}

// import-script ida|ghidra   (the global --out FILE saves the script; the dispatcher handles it)
inline int RunScript(int argc, char** argv) {
    std::string which;
    for (int i = 2; i < argc; ++i) if (which.empty() && argv[i][0] != '-') which = argv[i];
    std::string name = which == "ida" ? "ida_export.py" : (which == "ghidra" || which == "ghidra-java") ? "ghidra_export.java" : "";
    if (name.empty()) { std::cerr << "[ERROR] import-script: say which tool: ida | ghidra\n"; return Usage(); }
    const char* text = ScriptText(name);
    if (!text) { std::cerr << "[ERROR] this build has no embedded " << name << "\n"; return 2; }
    std::cout << text;
    fprintf(stderr, "// %s: %s\n", name.c_str(),
            which == "ida" ? "IDA: File > Script file... ; it writes <database>.rm-import.json next to the database."
                           : "Ghidra: Script Manager > run; it asks for the output file (add the script's folder as a script directory).");
    return 0;
}

} // namespace importverb
