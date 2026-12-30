#pragma once
// winapp/Link.h -- cross-link a server DLL found on disk to ReverseMe's RTTI class model by running `classes` on it.
#include "winapp/Wa.h"

namespace wa {
// Runs `reverseme classes <dll> <pattern> --max 12` in a child process with REVERSEME_DLL_ROOTS naming the DLL's folder
// (so the module resolves by name and nothing is recorded in dllpaths.txt). Returns indented text ready to print:
// the command to repeat, then up to 14 result lines (or why there were none).
std::string LinkClasses(const std::string& hostDll, const std::string& pattern, const std::string& indent);
}
