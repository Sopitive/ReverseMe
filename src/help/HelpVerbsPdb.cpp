// HelpVerbsPdb.cpp -- help entry (category: winapp): pdb.
#include "help/HelpData.h"

namespace rmhelp {

void AddVerbsPdb(std::vector<VerbDoc>& v) {
    v.push_back({"pdb", "", "winapp",
        "read a Microsoft PDB (program database): function prototypes + RVAs, typed globals, struct/union/enum layouts, and reconstructed C declarations",
        "reverseme pdb <file.pdb> [--funcs] [--globals] [--types] [--udts] [--decls] [--func <name>] [--streams]\n",
        "<file.pdb>    a Microsoft PDB (MSF 7.00 container)\n"
        "--funcs       every function: RVA, byte length, and prototype (from its CodeView type)\n"
        "--globals     every typed global: RVA, C type, name\n"
        "--types       struct / union / enum definitions with member offsets and enum values\n"
        "--udts        the S_UDT name -> type-index bindings (typedefs and tag names)\n"
        "--decls       reconstruct C declarations: enums, structs/unions, typedefs, extern protos + globals\n"
        "--func NAME   one function's signature + its locals, source-like\n"
        "--streams     the raw MSF stream table (bytes + block count per stream)\n",
        "(no flags)    a summary: block size, stream count, age/signature, module and section counts\n",
        "A PDB holds the symbols, types and line info a Microsoft toolchain emits next to an EXE/DLL.\n"
        "This reads it natively -- the MSF container, the PDB info / DBI / TPI streams, and the CodeView\n"
        "symbol and type records -- with no DIA, llvm-pdbutil or other toolchain (REA and most tools shell\n"
        "out to DIA; here it is built in). Functions come from S_GPROC32/S_LPROC32 (RVA via the section\n"
        "headers, length, and the LF_PROCEDURE/MFUNCTION prototype); globals from S_GDATA32; and struct /\n"
        "union / enum layouts from the TPI (PDB stores explicit member offsets, so no alignment guessing).\n"
        "To enrich the decompiler with all of this at once, use `import --from pdb <file.pdb>` instead --\n"
        "it feeds the same names, prototypes, typed globals and type layouts into the annotation store, so\n"
        "every verb (func, sql, types, fields) then shows the real names and types. Read-only, offline.\n"
        "Exit codes: 0 ok, 1 usage / no such function, 2 unreadable / not a PDB.\n",
        "Overview: `block size`, `streams`, `age`, `sig`, `modules`, `sections`. --funcs/--globals: one\n"
        "line each (`0xRVA  len  prototype`). --types: a `struct NAME // size 0xN` header then `+0xOFF type\n"
        "name` members. --decls: valid-ish C. --func: a `// name @ 0xRVA (N bytes)` line, the signature,\n"
        "and the locals in a `{ ... }` body.\n",
        "reverseme pdb app.pdb --types\n"
        "    every struct/union/enum with member offsets\n"
        "reverseme pdb app.pdb --func RenderScene\n"
        "    one function's signature and locals\n"
        "reverseme import app.exe --from pdb app.pdb\n"
        "    load the PDB's names/types/prototypes into the store so `func app.exe RenderScene` is enriched\n",
        "import wasm cil hermes",
        "all"});
    v.push_back({"export", "", "winapp",
        "write your names, prototypes, typed globals and types as a PDB that other debuggers and disassemblers load",
        "reverseme export <module> --to pdb [<file.pdb>] [--all] [--no-guesses]\n",
        "<module>       the program (Windows, x64)\n"
        "<file.pdb>     where to write; default: the name the program itself asks for, in the current folder\n",
        "--all          also write functions without a name, as sub_<address>\n"
        "--no-guesses   leave out names of low confidence (the ones shown with a `?`)\n"
        "--dll <path>   the program file, when it is not found by name\n",
        "Puts everything ReverseMe knows by name into a Microsoft PDB: function names with their address and\n"
        "length, prototypes, globals with their type, and the structs, unions, enums and typedefs you imported\n"
        "or wrote. WinDbg, Visual Studio, x64dbg, IDA, Ghidra and Binary Ninja read such a file. It carries the\n"
        "program's own identifier, so a debugger accepts it as that program's PDB. A program linked without a\n"
        "debug record has no identifier: the PDB then has to be loaded by hand.\n"
        "An existing PDB that ReverseMe did not write is never replaced. Exit codes: 0 ok, 1 the module was not\n"
        "found, 2 wrong usage, not a Windows x64 program, or the file cannot be written.\n",
        "One line with the counts, then how a debugger finds the file.\n",
        "reverseme export game.exe --to pdb\n"
        "reverseme export game.exe --to pdb symbols/game.pdb --all\n",
        "pdb names types import",
        "all"});
}

} // namespace rmhelp
