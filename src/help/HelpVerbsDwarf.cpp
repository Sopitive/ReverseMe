// HelpVerbsDwarf.cpp -- help entry (category: winapp): dwarf.
#include "help/HelpData.h"

namespace rmhelp {

void AddVerbsDwarf(std::vector<VerbDoc>& v) {
    v.push_back({"dwarf", "", "winapp",
        "read DWARF debug data (gcc, clang, rustc): functions, prototypes, globals, type layouts, locals and source lines",
        "reverseme dwarf <file> [--funcs] [--globals] [--types] [--udts] [--decls] [--lines] [--sections] [--match T]\n"
        "reverseme dwarf <file> --func <name> | --line ADDR...\n"
        "reverseme dwarf <file> ... [--debug-file F] [--no-verify] [--full-path]\n",
        "<file>        an ELF, Mach-O or PE program, a separate debug file, or a .dSYM bundle\n",
        "(no flags)       a summary: where the data was found, versions, languages, compilers\n"
        "--funcs          every function: address, length, prototype\n"
        "--globals        every global with a fixed address: address, type, name\n"
        "--types          structs, unions and enums with member offsets and values\n"
        "--udts           typedefs (also --typedefs)\n"
        "--decls          the same as C declarations\n"
        "--func NAME      one function: where its parameters are, its locals, inlined calls\n"
        "--lines          the whole line table: address, file:line\n"
        "--line ADDR...   function, inlined callers and file:line of each address\n"
        "--sections       the debug sections, their sizes and packing\n"
        "--match T        only names that contain T\n"
        "--debug-file F   use this debug file; refused when it is from another build\n"
        "--no-verify      accept it all the same (names and lines may then be wrong)\n"
        "--full-path      print source paths in full\n",
        "Reads DWARF versions 2 to 5 itself. Data outside the program is looked for on this computer only:\n"
        "/usr/lib/debug/.build-id, the symbol store, .gnu_debuglink, .dwo and .dwp files, a .dSYM bundle\n"
        "beside the program. It is used only when its identifier fits. To get a file from a server, see\n"
        "`symstore fetch`. Addresses are relative to the image base, as everywhere in ReverseMe.\n"
        "To use the names and types in every other command: `import <module> --from dwarf`.\n"
        "zstd-packed sections need libzstd on the computer (Linux); zlib needs nothing.\n"
        "Exit codes: 0 ok, 1 usage or no such function, 2 unreadable, 3 no debug data, 5 another build.\n",
        "Names that stand for several layouts get `__2`, `__3`. `later:` in --func means the variable's place\n"
        "changes inside the function. Notes start with `// note:` and say what was left out and why.\n",
        "reverseme dwarf ./server --types --match session\n"
        "reverseme dwarf ./server --line 0x1a2f0\n"
        "reverseme import ./server --from dwarf\n",
        "import symbolize symstore elf pdb",
        "all"});
}

} // namespace rmhelp
