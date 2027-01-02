#pragma once
// dwarf/SymFetch.h -- `symstore fetch`: ask a public server for the debug file of one program, only when told to (docs/release/DWARF.md).
namespace rmdwarf { int RunSymFetch(int argc, char** argv); }
