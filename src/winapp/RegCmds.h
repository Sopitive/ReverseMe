#pragma once
// winapp/RegCmds.h -- the `reg` verb's commands over one open hive.
#include "winapp/Regf.h"

namespace wa {

struct RegCtx { Hive h; bool json = false, raw = false; };

int RegLs(RegCtx& c, const std::string& path);
int RegGet(RegCtx& c, const std::string& path, const std::string& name, bool all);
int RegTree(RegCtx& c, const std::string& path, int maxDepth, size_t limit);
int RegFind(RegCtx& c, const std::string& text, const std::string& under, bool keys, bool values, bool data, size_t limit);

} // namespace wa
