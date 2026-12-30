#pragma once
// sdk/FuncletCmd.h -- `sdk funclets <module>`: the EH funclets (catch$ / dtor$ / filt$ / fin$ ...) read from the unwind data,
// the function each belongs to and that function's owner (a library, the CRT, or the game).
#include "Auto2.h"

namespace sdkverb {

inline int CmdFunclets(const Args& a, AutoCtx& X, const std::string& mod) {
    const sdk::Input& I = X.L.in; sdk::FuncletMap M = sdk::FindFunclets(I);
    struct Row { size_t f; int root; };
    std::vector<Row> rows; std::map<std::string, size_t> by;
    for (size_t f = 0; f < I.n(); ++f) { if (M.parents[f].empty()) continue; std::set<int> rs; sdk::FuncletRoots(M, f, rs); int r = rs.size() == 1 ? *rs.begin() : -1; rows.push_back({ f, r });
        ++by[r >= 0 ? (OwnerName(X, (size_t)r, true).empty() ? "game" : OwnerName(X, (size_t)r, true)) : "ambiguous"]; }
    if (a.json) { printf("{\"module\":\"%s\",\"unwind_entries\":%zu,\"funclets\":%zu,\"handlers\":%zu,\"owners\":{", JsonEsc(mod).c_str(), M.entries, rows.size(), M.handlerUse.size());
        bool first = true; for (auto& kv : by) { printf("%s\"%s\":%zu", first ? "" : ",", kv.first.c_str(), kv.second); first = false; } printf("}}\n"); return 0; }
    if (a.csv) { printf("rva,name,parent_rva,parent_name,owner,funclet_owner_before\n");
        for (auto& r : rows) { std::string own = r.root >= 0 ? OwnerName(X, (size_t)r.root, true) : "?"; if (own.empty()) own = "game";
            printf("0x%X,%s,0x%X,%s,%s,%s\n", I.fb[r.f], NameFor(X, r.f).c_str(), r.root >= 0 ? I.fb[(size_t)r.root] : 0, r.root >= 0 ? NameFor(X, (size_t)r.root).c_str() : "", own.c_str(), "-"); }
        return 0; }
    printf("// sdk funclets %s: %zu unwind entries, %zu EH funclets, %zu distinct exception handlers; a funclet belongs to its parent function's owner\n", mod.c_str(), M.entries, rows.size(), M.handlerUse.size());
    for (auto& kv : by) printf("//   parent owned by %-14s %zu funclet(s)\n", kv.first.c_str(), kv.second);
    printf("//   owner of the funclets changed by this rule: %zu\n", X.A.refunc);
    return 0;
}

} // namespace sdkverb
