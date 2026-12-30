#pragma once
//
// NativeCFG.h — reconstructed from ReverseMe.pdb (recovery/pdbdump).
//   InsnInfo / BB / CFG / Region / Build / BuildRegionTree come from
//   src/ReAnalysis.h (byte-exact). Added here:
//     enum RegionKind — types.txt (enum NativeCFG::RegionKind, int)
//     Analyze         — globals.txt signature
//
#include "platform_compat.h"                // Win->Linux shim (must precede any Windows type/macro use)

#include <set>

#include "ReAnalysis.h"   // NativeCFG base namespace

namespace NativeCFG {

// enum NativeCFG::RegionKind (types.txt) — underlying int; values byte-exact.
// ReAnalysis.h stores Region::kind as int (layout-identical to this enum).
enum RegionKind : int {
    Block      = 0,
    IfThen     = 1,
    IfThenElse = 2,
    Loop       = 3,
    Switch     = 4,
    Sequence   = 5,
    Goto       = 6,
};

// globals.txt: void Analyze(CFG&) — annotates a built CFG (dominators/loops).
void Analyze(CFG& cfg);

} // namespace NativeCFG
