// hermes/HbcHints.cpp -- one-line module hints: the names a factory assigns to its `exports` object.
#include "hermes/HbcIndex.h"
#include <cstring>
#include <map>
#include <set>
namespace hbc {

void Index::ComputeHints(const Bundle& b) {
    for (Module& m : mods) {
        const Func& f = b.funcs[m.fn]; std::set<uint32_t> expRegs, modRegs; std::map<uint32_t, uint32_t> strReg; std::vector<std::string> names; bool wholeExports = false;
        Insn in; uint32_t off = 0;
        while (off < f.size && b.Decode(f, off, in) && !in.bad) {
            const OpInfo& oi = in.Info(); off += in.len; const char* n = oi.name;
            if (!strcmp(n, "LoadConstString")) { strReg[in.v[0]] = in.v[1]; expRegs.erase(in.v[0]); modRegs.erase(in.v[0]); continue; }
            if (!strcmp(n, "Call4") && expRegs.count(in.v[3]) && strReg.count(in.v[4])) {                 // Object.defineProperty(exports, "name", {...}) re-export
                const std::string& key = b.Str(strReg[in.v[4]]); if (key != "__esModule" && names.size() < 6) names.push_back(key);
            }
            if (!strcmp(n, "LoadParam")) { expRegs.erase(in.v[0]); modRegs.erase(in.v[0]); if (in.v[1] == 6) expRegs.insert(in.v[0]); else if (in.v[1] == 5) modRegs.insert(in.v[0]); continue; }
            if (!strncmp(n, "Put", 3) || !strncmp(n, "TryPut", 6)) {
                if (!strcmp(n, "PutByVal") || !strncmp(n, "PutOwnBy", 8)) continue;
                const std::string& key = b.Str(in.v[in.NumOps() - 1]);
                if (expRegs.count(in.v[0]) && key != "__esModule" && names.size() < 6) names.push_back(key);
                else if (modRegs.count(in.v[0]) && key == "exports") wholeExports = true;
                continue;
            }
            if (WritesDst(oi)) { expRegs.erase(in.v[0]); modRegs.erase(in.v[0]); }
        }
        std::string h; size_t shown = 0; std::set<std::string> seen;
        for (auto& x : names) { if (!seen.insert(x).second) continue; if (shown++ >= 4) break; h += (h.empty() ? "" : ",") + x; }
        if (h.empty() && wholeExports) h = "module.exports=";
        m.hint = h;
    }
    for (Module& m : mods) {                                         // barrels (export * from ...) export nothing themselves: name them after what they pull in
        if (!m.hint.empty() || m.deps.empty()) continue;
        std::string h; size_t shown = 0;
        for (uint32_t d : m.deps) {
            auto it = modById.find(d); if (it == modById.end() || mods[it->second].hint.empty() || mods[it->second].hint[0] == '(') continue;
            std::string first = mods[it->second].hint.substr(0, mods[it->second].hint.find(',')); if (first == "module.exports=") continue;
            if (shown++ >= 3) break;
            h += (h.empty() ? "" : ",") + first;
        }
        if (!h.empty()) m.hint = "(barrel) " + h;
    }
}

} // namespace hbc
