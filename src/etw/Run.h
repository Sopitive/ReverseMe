#pragma once
// etw/Run.h -- the `etw` verb (docs/ETW.md). argv[1] == "etw".
#include <functional>
#include <string>

namespace etw {

// Resolves a module token (name or path) to a file. Supplied by Cli.cpp (module search roots, REVERSEME_DLL_ROOTS).
using Resolver = std::function<bool(const std::string& token, std::string& path)>;
int Run(int argc, char** argv, const Resolver& resolve);

} // namespace etw
