#pragma once
// cls/Ensure.h -- the structural inference with its cache; usable from anywhere that has a path, a hash and the function ranges.
#include "cls/Load.h"
#include "cls/Infer.h"
#include "Names.h"

namespace rmcls {

// Name-derived records for the merged view: `Class::method` names of `P` against the classes the cache + store know.
inline std::vector<Rec> NameRecs(const rmnames::Provider& P, const std::string& sha) {
    Db d0 = LoadFullDb(sha); std::set<std::string> known; for (auto& kv : d0.classes) known.insert(kv.first);
    std::vector<NameEntry> ents; for (auto& kv : P.best) { NameEntry e; e.rva = kv.first; e.name = kv.second.name; e.guess = kv.second.guess; ents.push_back(e); }
    std::vector<Rec> out; InferNames(ents, known, out); return out;
}

// Run (or reuse) the structural inference for the module; fills `out` when it ran.
inline bool EnsureCache(const std::string& pe, const std::string& sha, const std::string& module, const FnList& fns, const rmnames::Provider& P, bool force, InferResult* out, std::string& err, const std::vector<Rec>* seeds = nullptr) {
    if (!force && CacheValid(sha)) return true;
    InferResult tmp; InferResult& r = out ? *out : tmp; InferOpts o; if (seeds) o.seedMembers = *seeds;
    NameOf nf = [&P](uint32_t rva) -> std::string { auto e = P.find(rva); return e ? e->name : std::string(); };
    if (!Infer(pe, fns, nf, o, r, err)) return false;
    return WriteCache(sha, r.recs, module, err);
}

}  // namespace rmcls
