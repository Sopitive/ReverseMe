#pragma once
#include <string>
namespace ppc {
// Ground-truth bench: discovered function starts vs a linker map and .pdata, decoder coverage, call-graph sanity.
// Returns 0; prints the report (text, or JSON with json = true).
int RunBench(const std::string& pePath, const std::string& mapPath, bool json, bool verbose);
}
