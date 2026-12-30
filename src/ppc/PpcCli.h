#pragma once
// ppc/PpcCli.h -- entry point of the Xbox 360 (PowerPC) verbs; called from Cli.cpp before the x64 dispatch.
#include <functional>
#include <string>
#include <vector>
#include <cstdint>

namespace ppc {
namespace cli {

// If argv names a verb this layer answers AND its module is a PowerPC image, runs it: returns true with the exit
// code in rc.  `resolveModule` maps a module token (name) to a file path (the host's FindModulePath).
bool Dispatch(int argc, char** argv, const std::function<bool(const std::string&, std::string&)>& resolveModule, int& rc);

// True if the file is a PE whose machine type is PowerPC (cheap header read).
bool IsPpcFile(const std::string& path);

// Decompile-prefetch neighbor collector: the callees, callers and address-referenced functions of the
// function containing `rva`, as function-start RVAs (deduped, frame-save/restore helpers excluded,
// bounded by `cap`). Uses the process-cached PPC analysis, so it is cheap in a warm process. Returns
// false if the module/function could not be analysed. Mirrors the x64 `CollectNeighbors` for PPC.
bool CollectNeighbors(const std::string& path, uint32_t rva, std::vector<uint32_t>& out, size_t cap = 48);

}  // namespace cli
}  // namespace ppc
