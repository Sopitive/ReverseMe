#pragma once
// hermes/HbcIndex.h -- whole-bundle indexes built in one pass over all instructions: string -> function references,
// closure parents, the Metro module table (`__d(factory, id, [deps])` calls) and function -> module ownership.
#include "hermes/HbcBundle.h"
#include <map>

namespace hbc {

struct Module { uint32_t id = 0, fn = 0; std::vector<uint32_t> deps; std::string hint; bool depsComplete = true; uint32_t defFn = 0, defOff = 0; };

bool IsClosureName(const char* opName);   // CreateClosure* | CreateGenerator* | CreateAsyncClosure*

class Index {
public:
    std::vector<uint64_t> strRefs;                 // (stringId << 32 | functionId), sorted, unique
    std::vector<uint32_t> parent;                  // closure parent function per function (kNone when unreferenced)
    std::vector<Module> mods;                      // Metro modules in definition order
    std::vector<uint32_t> modFuncCount;            // functions owned per module (index into mods)
    std::vector<int32_t> modOf;                    // module index owning each function (-1 none)
    std::map<uint32_t, uint32_t> modById;          // module id -> index into mods
    uint64_t insnCount = 0; double seconds = 0;
    static constexpr uint32_t kNone = 0xFFFFFFFFu;

    void Build(const Bundle& b);
    std::vector<uint32_t> FuncsOf(uint32_t strId) const;     // functions that load string strId (any string operand)
    std::string ModLabel(const Bundle& b, int32_t mi) const; // "#412" or "#412 (hint)"
private:
    void ScanDefines(const Bundle& b, uint32_t fn, uint32_t strId);
    void ComputeHints(const Bundle& b);
};

} // namespace hbc
