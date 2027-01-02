#pragma once
// dwarf/DwOpen.h -- what Cli.cpp needs of the DWARF reader: the `dwarf` command, the document for `import --from dwarf`, and
// the address lookup behind `symbolize` for programs without a PDB. docs/release/DWARF.md.
#include "dwarf/DwModel.h"
#include "import/Doc.h"

namespace rmdwarf {

struct Opened { std::shared_ptr<DwFile> prog, dbg; std::string how; bool proven = false; std::unique_ptr<Dwarf> dw; std::unique_ptr<Model> m; };
// `path`: a program, a debug file or a dSYM bundle. `debugFile`: use this one ("" = look for it). rc: 2 unreadable, 3 no debug data, 5 another build.
bool OpenFor(const std::string& path, const std::string& debugFile, bool force, Opened& o, std::string& err, int& rc);

int RunDwarf(int argc, char** argv);
// `module`: the file the engine reads (a converted ELF is traced back to the program it came from). `given`: a debug file, or "".
bool ParseDwarfToDoc(const std::string& module, const std::string& given, bool force, rmimport::Doc& d, std::string& srcDesc, std::string& err, int& rc);

// Runs `symbolize` on DWARF. -1: not ours (a PE file without DWARF), use the PDB way.
int SymbolizeDwarf(int argc, char** argv);

}  // namespace rmdwarf
