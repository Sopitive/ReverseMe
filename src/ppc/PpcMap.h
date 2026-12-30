#pragma once
// ppc/PpcMap.h -- minimal reader of an MSVC linker .map (function symbols only): ground truth for the bench.
// (The full importer with object files, flags and decorated-name types is the xex branch's; this one only
// extracts `f` symbols so the bench stays independent of it.)
#include <cstdint>
#include <map>
#include <string>

namespace ppc {

struct MapSym { std::string name; std::string obj; bool funclet = false; };

// va -> symbol for every function ('f') symbol; false if the file is unreadable or has none.
bool ReadMapFunctions(const std::string& path, std::map<uint32_t, MapSym>& out);
inline bool IsFuncletName(const std::string& n) {
    return n.rfind("__unwind$", 0) == 0 || n.rfind("__catch$", 0) == 0 || n.rfind("__ehhandler$", 0) == 0
        || n.rfind("__tailMerge", 0) == 0 || n.rfind("__catchsym$", 0) == 0;
}

}  // namespace ppc
