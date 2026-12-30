#pragma once
//
// PluginHost.h — reconstructed from ReverseMe.pdb (recovery/pdbdump).
//   globals.txt:
//     std::string ApplyDecompileHooks(const ReverseMe::DecompileContext&,
//                                     std::string)
//   Definition lives in PluginHost.obj inside ReverseMe_Analysis.lib.
//
#include <string>

#include "NativeDecompile.h"   // ReverseMe::DecompileContext

namespace PluginHost {

// Runs registered decompile plugins over `body`, returns the (possibly
// rewritten) text. Note: `body` is passed BY VALUE (matches the mangled sig).
std::string ApplyDecompileHooks(const ReverseMe::DecompileContext& ctx,
                                std::string body);

} // namespace PluginHost
