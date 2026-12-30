#pragma once
// cls/VerbCore.h -- shared plumbing of the class verbs (included by Cli.cpp; uses ResolveModuleName, FindModulePath, NativeAnalyze).
#include "cls/Header.h"
#include "cls/Infer.h"
#include "Names.h"
#include <chrono>

namespace clsv {

using namespace rmcls;

struct Tgt { std::string module, path, sha; uint64_t base = 0; const rmnames::Provider* P = nullptr; FnList fns; bool haveFns = false; };

inline bool Open(const std::string& modTok, const std::string& dll, Tgt& t) {
    t.module = ResolveModuleName(TrimCopy(modTok));
    if (!dll.empty()) { t.path = dll; if (!ReadPeImageBase(t.path, t.base)) { std::cerr << "[ERROR] can't read --dll path\n"; return false; } }
    else if (!FindModulePath(t.module, t.path, t.base)) { std::cerr << "[ERROR] couldn't find " << t.module << " on disk. Pass --dll <path>.\n"; return false; }
    t.path = WideToUtf8(t.path); t.sha = annot::Sha256File(t.path);
    if (t.sha.empty()) { std::cerr << "[ERROR] cannot hash " << t.path << "\n"; return false; }
    t.P = &rmnames::For(t.module, t.path, t.base); return true;
}
// function ranges (cached in the Tgt)
inline const FnList& Ranges(Tgt& t) {
    if (t.haveFns) return t.fns;
    NativeAnalyze::Report rep; std::string e;
    if (NativeAnalyze::Analyze(t.path, rep, e)) for (auto& f : rep.functions) t.fns.push_back({ (uint32_t)f.beginRva, (uint32_t)f.endRva });
    std::sort(t.fns.begin(), t.fns.end()); t.fns.erase(std::unique(t.fns.begin(), t.fns.end()), t.fns.end()); t.haveFns = true; return t.fns;
}
inline uint32_t SizeOf(Tgt& t, uint32_t rva) {
    const FnList& r = Ranges(t); auto it = std::lower_bound(r.begin(), r.end(), std::make_pair(rva, 0u)); return it != r.end() && it->first == rva ? it->second - rva : 0;
}
inline std::string FnName(const Tgt& t, uint32_t rva) { auto e = t.P->find(rva); return e ? rmnames::Shown(*e) : std::string(); }
inline std::string Display(const Tgt& t, uint32_t rva) { return t.P->display(rva); }
inline std::vector<NameEntry> Names(const Tgt& t) {
    std::vector<NameEntry> v; for (auto& kv : t.P->best) { NameEntry e; e.rva = kv.first; e.name = kv.second.name; e.guess = kv.second.guess; v.push_back(e); } return v;
}
}  // namespace clsv
