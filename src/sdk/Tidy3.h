#pragma once
// sdk/Tidy3.h -- reading_order.md, unresolved.tsv and the subsystem table of index.md.
#include "Tidy2.h"
#include <sstream>

namespace sdkverb {

inline bool IsAutoLike(const std::string& n) { return n.empty() || n.compare(0, 4, "sub_") == 0 || n.compare(0, 3, "vt0") == 0 || n.compare(0, 3, "vt1") == 0 || (n.compare(0, 2, "vt") == 0 && n.size() > 8 && isxdigit((unsigned char)n[2]) && isxdigit((unsigned char)n[7])); }

// returns the markdown block for index.md
inline std::string WriteTidyFiles(const Ctx& C, const Tidy& T, const sdk::GroupOf& G, const std::map<uint32_t, std::string>& nm, const std::string& out) {
    const sdk::Input& I = C.L.in; std::ostringstream ro, un, md; size_t k = 0, unres = 0;
    auto nameOf = [&](size_t f) { auto it = nm.find(I.fb[f]); if (it != nm.end()) return it->second; char b[32]; snprintf(b, sizeof b, "sub_%llX", (unsigned long long)(I.base + I.fb[f])); return std::string(b); };
    ro << "# Reading order\n\nBottom-up over the call graph: a function appears after everything it calls (inside this dump), so leaf helpers come first and entry points last.\n"
          "Functions that call each other (a cycle) are listed together, marked `~`. Columns: position, address, size, callers, name, file.\n\n";
    int lastScc = -1; std::vector<size_t> inScc; std::map<int, size_t> sccSize; for (uint32_t f : T.order) ++sccSize[T.scc[f]];
    for (uint32_t f : T.order) { ++k; ro << k << (sccSize[T.scc[f]] > 1 ? " ~ " : "   ") << Hex(I.fb[f]) << " " << I.size(f) << "b " << T.fanIn[f] << "in " << nameOf(f) << "  " << G.kind[f] << "/" << G.name[f] << ".c\n"; (void)lastScc; }
    // importance = how much reading this function pays off: callers (fan-in) weigh most, size and being called from outside add
    struct U { size_t f; double imp; }; std::vector<U> us;
    for (size_t f = 0; f < I.n(); ++f) { if (!C.isMem[f] || !IsAutoLike(nameOf(f)) || I.size(f) <= 8) continue; size_t outside = 0; for (uint32_t c : I.in[f]) if (!C.isMem[c]) ++outside;
        us.push_back({ f, (double)T.fanIn[f] * 2.0 + std::sqrt((double)I.size(f)) + (double)outside * 3.0 + (double)T.fanOut[f] * 0.3 }); }
    std::sort(us.begin(), us.end(), [](const U& a, const U& b) { return a.imp > b.imp; });
    un << "rva\tsize\tfan_in\tfan_out\tcalled_from_outside\timportance\tclass_guess\tsubsystem\tfile\n";
    for (auto& u : us) { size_t outside = 0; for (uint32_t c : I.in[u.f]) if (!C.isMem[c]) ++outside; ++unres;
        un << Hex(I.fb[u.f]) << "\t" << I.size(u.f) << "\t" << T.fanIn[u.f] << "\t" << T.fanOut[u.f] << "\t" << outside << "\t" << (int)u.imp << "\t" << T.cls[u.f] << "\t" << T.sub[u.f] << "\t" << G.kind[u.f] << "/" << G.name[u.f] << ".c\n"; }
    WriteFile(out + "/reading_order.md", ro.str()); WriteFile(out + "/unresolved.tsv", un.str());
    md << "\n## Subsystems (class keywords + call-graph consensus)\n\n| subsystem | functions | bytes |\n|---|---:|---:|\n";
    std::vector<std::pair<std::string, std::pair<size_t, size_t>>> ss(T.subSize.begin(), T.subSize.end()); std::sort(ss.begin(), ss.end(), [](auto& a, auto& b) { return a.second.second > b.second.second; });
    for (auto& s : ss) md << "| " << s.first << " | " << s.second.first << " | " << s.second.second << " |\n";
    md << "\nClass labels were spread to " << T.classProp << " function(s) whose neighbours agree; subsystem labels to " << T.subProp << ".\n"
       << "`reading_order.md` lists " << k << " functions leaf-first; `unresolved.tsv` lists the " << unres << " still unnamed ones, most worth naming first.\n";
    return md.str();
}

} // namespace sdkverb
