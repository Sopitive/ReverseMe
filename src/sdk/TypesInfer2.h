#pragma once
// sdk/TypesInfer2.h -- InferThisTypes: assign a reflected class to the argument of each SDK function that works on it.
#include "TypesInfer.h"

namespace sdkverb {

inline std::vector<ArgType> InferArgTypes(const Ctx& C, const std::vector<sdk::HkClass>& cls, const std::set<std::string>& emitted, const std::map<uint32_t, std::string>& known) {
    std::vector<ArgType> out; const sdk::Input& I = C.L.in; libsig::Image im; std::string err; if (!im.Load(C.L.path, err)) return out;
    csh h; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) return out; cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    std::map<std::string, const sdk::HkClass*> by; for (auto& c : cls) by[c.name] = &c;
    std::vector<std::pair<std::string, std::set<int64_t>>> flat; std::map<int64_t, int> users;                       // class -> all field offsets (own + inherited)
    for (auto& c : cls) { if (!emitted.count(sdk::Ident(c.name)) || c.mem.size() < 3) continue; std::set<int64_t> s;
        for (const sdk::HkClass* k = &c; k;) { for (auto& m : k->mem) if (m.offset >= 8) s.insert(m.offset); auto p = by.find(k->parentName); k = (p == by.end() || k->parentName.empty()) ? nullptr : p->second; }
        if (s.size() >= 3) { flat.push_back({ c.name, s }); for (int64_t o : s) ++users[o]; } }
    for (size_t f = 0; f < I.n(); ++f) { if (!C.isMem[f] || I.size(f) < 24 || I.size(f) > 0x6000 || known.count(I.fb[f])) continue;
        ArgUse u = ScanArgUse(h, im, I.fb[f], I.fe[f]);
        for (int a = 1; a <= 4; ++a) { if (u.disp[a].size() < 3) continue; const std::pair<std::string, std::set<int64_t>>* best = nullptr; int bh = 0, bu = 0, bt = (int)u.disp[a].size();
            for (auto& fl : flat) { int hits = 0, uniq = 0; for (int64_t o : u.disp[a]) if (fl.second.count(o)) { ++hits; if (users[o] <= 2) ++uniq; }
                if (hits > bh || (hits == bh && uniq > bu)) { best = &fl; bh = hits; bu = uniq; } }
            if (best && bh >= 3 && bu >= 2 && bh * 10 >= bt * 7) { out.push_back({ I.fb[f], a - 1, best->first, bh, bt, bu }); break; } } }
    cs_close(&h); return out;
}

} // namespace sdkverb
