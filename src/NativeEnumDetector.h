#pragma once
//
// NativeEnumDetector.h — reconstructed from ReverseMe.pdb (recovery/pdbdump).
//   EnumEntry / EnumTable / Scan come from src/ReAnalysis.h
//   (byte-exact). Added here (used by NativeDecompile.cpp):
//     LookupSlot / PickBest — globals.txt signatures
//
#include "platform_compat.h"                // Win->Linux shim (must precede any Windows type/macro use)

#include <cstdint>
#include <string>
#include <vector>

#include "ReAnalysis.h"   // NativeEnumDetector base namespace

namespace NativeEnumDetector {

// globals.txt: const std::string* LookupSlot(const EnumTable&, __int64)
const std::string* LookupSlot(const EnumTable& t, int64_t value);

// globals.txt: const EnumTable* PickBest(const vector<EnumTable>&,
//                                        const vector<__int64>&)
const EnumTable* PickBest(const std::vector<EnumTable>& tables,
                          const std::vector<int64_t>& observedValues);

} // namespace NativeEnumDetector
