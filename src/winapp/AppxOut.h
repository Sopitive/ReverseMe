#pragma once
// winapp/AppxOut.h -- rendering of AppxPackage (text and JSON) for the `appx` verb.
#include "winapp/AppxModel.h"

namespace wa {

struct AppxView { bool apps = false, exts = false, act = false, caps = false, files = false, deps = false, all = true; std::string match; bool json = false; };

bool AppxMatch(const AppxPackage& p, const std::string& m);        // m empty = true
void PrintAppx(const AppxPackage& p, const AppxView& v);           // one package
void PrintAppxJson(const AppxPackage& p, const AppxView& v);
void PrintAppxTableJson(const std::vector<AppxPackage>& ps, const std::vector<std::string>& skipped, const AppxView& v);
void PrintAppxTable(const std::vector<AppxPackage>& ps, const std::vector<std::string>& skipped, const AppxView& v);

} // namespace wa
