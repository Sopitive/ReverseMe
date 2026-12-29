#pragma once
//
// NativeDecompile.h — public surface of the in-process native decompiler.
//   The NativeDecompile::Decompile signature + all shared analysis types
//   (NativeAnalyze / NativeCFG / NativeEnumDetector namespaces) are already
//   recovered byte-exact in src/ReAnalysis.h, so we reuse it.
//   Layout source for ReverseMe::DecompileContext:
//     recovery/pdbdump/types/ReverseMe__DecompileContext.txt
//
#include "platform_compat.h"                // Win->Linux shim (must precede any Windows type/macro use)

#include <cstdint>
#include <string>

#include "ReAnalysis.h"   // NativeDecompile::Decompile + shared types

namespace ReverseMe {

// Passed to PluginHost::ApplyDecompileHooks. Byte-exact layout:
//   moduleName std::string @0x00, rva uint @0x20, imageBase u64 @0x28,
//   dllPath std::string @0x30.
struct DecompileContext {
    std::string  moduleName;   // +0x00
    unsigned int rva;          // +0x20
    uint64_t     imageBase;    // +0x28
    std::string  dllPath;      // +0x30
};

} // namespace ReverseMe

namespace NativeDecompile {

// types/NativeDecompile__CrossModuleCaller.txt (byte-exact):
//   callerModule std::string @0x00, thunkRva u32 @0x20, apiName std::string @0x28.
// Returned across the TU boundary by GetCrossModuleCallers().
struct CrossModuleCaller {
    std::string  callerModule;  // +0x00
    unsigned int thunkRva;      // +0x20
    std::string  apiName;       // +0x28
};

} // namespace NativeDecompile
