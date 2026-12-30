#pragma once
// winapp/WinmdDetail.h -- activation lines and the per-type detail view (shared by the text and JSON printers).
#include "winapp/WinmdRun.h"

namespace wa {
struct DllFacts { bool ok = false; std::string version, description, company; };
DllFacts FactsOf(const std::string& hostPath);
std::string ActLine(const ActEntry& e);                                  // one human line for a registry/package entry
void PrintTypeDetail(const WinmdOpts& o, WinmdSet& s, const WmModule& m, const WmType& t);
}
