#pragma once
//
// NativeAnalyze.h — reconstructed from ReverseMe.pdb (recovery/pdbdump).
//   Base types/functions (FunctionEntry, VtableHit, FnHashEntry, FindVtables,
//   HashAllFunctions, …) come from src/ReAnalysis.h (byte-exact).
//   Added here (not present in ReAnalysis.h but used by NativeDecompile.cpp):
//     JumpTable        — types/NativeAnalyze__JumpTable.txt (byte-exact)
//     RecoverJumptable — globals.txt signature
//
#include "platform_compat.h"                // Win->Linux shim (must precede any Windows type/macro use)

#include <cstdint>
#include <string>
#include <vector>

#include "ReAnalysis.h"   // NativeAnalyze base namespace
#include "PeEditor.h"                        // PeEditor::Pe (RecoverJumptable param)

namespace NativeAnalyze {

// Layout from types/NativeAnalyze__JumpTable.txt:
//   jmpRva u32 @0x00, tableRva u32 @0x04, entryCount u32 @0x08,
//   targets vector<u32> @0x10, defaultRva u32 @0x28.
struct JumpTable {
    unsigned int              jmpRva;      // +0x00
    unsigned int              tableRva;    // +0x04
    unsigned int              entryCount;  // +0x08
    std::vector<unsigned int> targets;     // +0x10
    unsigned int              defaultRva;  // +0x28
};

// globals.txt: bool RecoverJumptable(PeEditor::Pe&, u64, u32, u32, u32, JumpTable&)
bool RecoverJumptable(PeEditor::Pe& pe, uint64_t jmpVa,
                      unsigned int a, unsigned int b, unsigned int c,
                      JumpTable& out);

} // namespace NativeAnalyze
