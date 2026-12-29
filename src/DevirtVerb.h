#pragma once
// DevirtVerb.h -- `devirt`: every virtual / indirect call site of a module or function with its resolution status
// (src/dc/Devirt.cpp, docs/release/DEVIRT.md).
//
// Included INTO Cli.cpp (uses FindModulePath, ResolveModuleName, JsonEsc, ResolveFnArg).
//
//   reverseme devirt <module> [<fn>] [--status S] [--origin O] [--class C] [--summary] [--limit N] [--json]
#include "dc/Bridge.h"
#include "help/Help.h"

namespace devirtverb {

inline std::string Nm(const rmnames::Provider& P, uint32_t rva) {
    auto e = P.find(rva);
    if (e && !e->name.empty()) return e->name;
    char b[32]; snprintf(b, sizeof b, "sub_%llX", (unsigned long long)(P.base + rva));
    return b;
}

struct Opts { int jobs = 0, level = 2; bool rebuild = false, index = false; bool json = false, summary = false, onlyVirtual = false; int limit = 0; std::string status, origin, cls; bool chaExplicit = false, localExplicit = false; };

inline bool Keep(const dcbridge::VCallRow& r, const Opts& o) {
    if (o.onlyVirtual && r.slot < 0) return false;
    if (!o.status.empty() && o.status != dcbridge::VStatusName(r.status)) return false;
    if (!o.origin.empty() && o.origin != dcbridge::VOriginName(r.origin)) return false;
    if (!o.cls.empty() && r.cls.find(o.cls) == std::string::npos) return false;
    return true;
}

inline void Summary(const std::vector<dcbridge::VCallRow>& rows, size_t fns, bool json, const std::string& module) {
    std::map<std::string, size_t> st, org, how, why; size_t virt = 0, rew = 0;
    for (auto& r : rows) {
        ++st[dcbridge::VStatusName(r.status)]; ++org[dcbridge::VOriginName(r.origin)];
        if (r.slot >= 0) ++virt; if (r.rewritten) ++rew;
        if (!r.status && r.slot >= 0 && !r.why.empty()) ++why[r.why.substr(0, r.why.find(':'))];
        if (r.status && r.how) ++how[dcbridge::VHowName(r.how)];
    }
    auto mapJs = [](const std::map<std::string, size_t>& m) { std::string s = "{"; bool f = true;
        for (auto& kv : m) { if (!f) s += ","; f = false; s += "\"" + kv.first + "\":" + std::to_string(kv.second); } return s + "}"; };
    if (json) {
        printf("{\"module\":\"%s\",\"functions\":%zu,\"indirect_sites\":%zu,\"virtual_sites\":%zu,\"rewritten\":%zu,\"status\":%s,\"origin\":%s,\"technique\":%s,\"unresolved\":%s}\n",
               JsonEsc(module).c_str(), fns, rows.size(), virt, rew, mapJs(st).c_str(), mapJs(org).c_str(), mapJs(how).c_str(), mapJs(why).c_str());
        return;
    }
    printf("// devirt %s: %zu function(s), %zu indirect call site(s), %zu through a vtable slot, %zu rewritten as direct calls\n", module.c_str(), fns, rows.size(), virt, rew);
    printf("status:    "); for (auto& kv : st) printf(" %s=%zu", kv.first.c_str(), kv.second); printf("\n");
    printf("receiver:  "); for (auto& kv : org) printf(" %s=%zu", kv.first.c_str(), kv.second); printf("\n");
    printf("technique: "); for (auto& kv : how) printf(" %s=%zu", kv.first.c_str(), kv.second); printf("\n");
    printf("unresolved:"); for (auto& kv : why) printf(" %s=%zu", kv.first.c_str(), kv.second); printf("\n");
}

inline void PrintRow(const rmnames::Provider& P, const dcbridge::VCallRow& r, uint64_t base) {
    std::string tgt = r.target ? Nm(P, r.target) : std::string();
    printf("0x%llX  in %s  ", (unsigned long long)(base + r.ip), Nm(P, r.func).c_str());
    if (r.slot >= 0) printf("vcall slot 0x%X", r.slot * 8); else printf("indirect call");
    printf("  [%s", dcbridge::VStatusName(r.status));
    if (r.how) printf(", %s", dcbridge::VHowName(r.how));
    printf("]  receiver=%s", dcbridge::VOriginName(r.origin));
    if (!r.cls.empty()) printf("  class=%s", r.cls.c_str());
    if (!tgt.empty()) printf("  -> %s%s", tgt.c_str(), r.rewritten ? "  (rewritten)" : "");
    if (!r.status && !r.why.empty()) printf("  why=%s", r.why.c_str());
    if (!r.cands.empty()) { printf("  candidates:"); for (size_t i = 0; i < r.cands.size() && i < 8; ++i) printf(" %s", Nm(P, r.cands[i]).c_str()); }
    printf("\n");
}

inline void PrintJson(const rmnames::Provider& P, const std::string& module, size_t fns, const std::vector<dcbridge::VCallRow>& rows, uint64_t base) {
    printf("{\"module\":\"%s\",\"functions\":%zu,\"count\":%zu,\"sites\":[", JsonEsc(module).c_str(), fns, rows.size());
    for (size_t i = 0; i < rows.size(); ++i) { const auto& r = rows[i];
        // 0 is not a real address (it's the image header) -- an unresolved/candidate
        // site (94% of vcall_sites on a real binary) must emit JSON null here, the
        // same contract the SQL path already uses (sql/Devirt.h: NULL, not 0), not a
        // literal 0 a caller could mistake for a real target to navigate to.
        char targetJson[32];
        if (r.target) snprintf(targetJson, sizeof(targetJson), "%llu", (unsigned long long)(base + r.target));
        else snprintf(targetJson, sizeof(targetJson), "null");
        printf("%s{\"site\":%llu,\"function\":%llu,\"function_name\":\"%s\",\"slot\":%d,\"status\":\"%s\",\"technique\":\"%s\",\"receiver\":\"%s\","
               "\"class\":\"%s\",\"target\":%s,\"rewritten\":%s,\"guard\":%s,\"why\":\"%s\",\"candidates\":[",
               i ? "," : "", (unsigned long long)(base + r.ip), (unsigned long long)(base + r.func), JsonEsc(Nm(P, r.func)).c_str(), r.slot,
               dcbridge::VStatusName(r.status), dcbridge::VHowName(r.how), dcbridge::VOriginName(r.origin), JsonEsc(r.cls).c_str(),
               targetJson, r.rewritten ? "true" : "false", r.guard ? "true" : "false", JsonEsc(r.why).c_str());
        for (size_t k = 0; k < r.cands.size(); ++k) printf("%s%llu", k ? "," : "", (unsigned long long)(base + r.cands[k]));
        printf("]}"); }
    printf("]}\n");
}

inline int Run(int argc, char** argv) {
    Opts o; std::vector<std::string> pos;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--json") o.json = true;
        else if (a == "--summary") o.summary = true;
        else if (a == "--virtual") o.onlyVirtual = true;
        else if (a == "--status" && i + 1 < argc) o.status = argv[++i];
        else if (a == "--origin" && i + 1 < argc) o.origin = argv[++i];
        else if (a == "--class" && i + 1 < argc) o.cls = argv[++i];
        else if (a == "--limit" && i + 1 < argc) o.limit = atoi(argv[++i]);
        else if (a == "--index") o.index = true;
        else if (a == "--local") { o.level = 1; o.localExplicit = true; }
        else if (a == "--cha") { o.level = 2; o.chaExplicit = true; }
        else if (a == "--rebuild-facts") o.rebuild = true;
        else if (a == "--jobs" && i + 1 < argc) o.jobs = atoi(argv[++i]);
        else pos.push_back(a); }
    if (pos.empty()) return rmhelp::UsageHint("devirt");
    std::string module = ResolveModuleName(TrimCopy(pos[0])), path; uint64_t base = 0;
    if (!FindModulePath(module, path, base)) { std::cerr << "[ERROR] couldn't find " << module << " on disk.\n"; return 2; }
    std::string pe = WideToUtf8(path);
    const rmnames::Provider& P = rmnames::For(module, pe, base);
    std::vector<uint32_t> fns, all; std::string e;
    { NativeAnalyze::Report rep;
      if (!NativeAnalyze::Analyze(pe, rep, e)) { std::cerr << "[ERROR] analyze failed: " << e << "\n"; return 3; }
      for (auto& f : rep.functions) all.push_back((uint32_t)f.beginRva);
      std::sort(all.begin(), all.end()); all.erase(std::unique(all.begin(), all.end()), all.end()); }
    if (pos.size() >= 2) {
        uint32_t rva = 0; if (!ResolveFnArg(module, path, base, pos[1], rva)) return 1;
        unsigned fs = 0, fe = 0;
        if (!NativeAnalyze::FindContainingFunction(pe, rva, fs, fe, e) || fe <= fs) { std::cerr << "[ERROR] no function contains 0x" << std::hex << rva << "\n"; return 3; }
        fns.push_back(fs);
        // A single named function defaults to LOCAL scope (like `vcalls`): fast, no whole-module pass.
        // Whole-program class-hierarchy analysis for it is opt-in with --cha (it must build module facts).
        if (!o.chaExplicit && !o.index && o.level == 2) {
            o.level = 1;
            std::cerr << "// devirt: single function -> local scope (fast). Pass --cha for whole-program class-hierarchy\n"
                         "//         resolution (builds module-wide vtable facts once, then caches them).\n";
        }
    } else fns = all;
    if (o.level == 2)
        std::cerr << "// devirt: class-hierarchy (--cha) over " << all.size() << " function(s); the first run builds the\n"
                     "//         module vtable facts with worker processes (one-time, cached as <sha>.dcvtf).\n";
    std::vector<dcbridge::VCallRow> rows;
    if (!dcbridge::VirtualCalls(pe, fns, rows, e, o.jobs, o.level, &all, o.rebuild)) { std::cerr << "[ERROR] " << e << "\n"; return 3; }
    if (o.index) {
        if (pos.size() >= 2) { std::cerr << "[ERROR] --index writes the whole module's edges: do not name a function\n"; return 2; }
        size_t ne = 0;
        if (!dcbridge::SaveDevirtEdges(pe, rows, ne)) { std::cerr << "[ERROR] could not write the call-graph sidecar\n"; return 3; }
        fprintf(stderr, "// devirt: wrote %zu resolved edge(s) for callers / callees / xref / explain\n", ne);
    }
    if (o.summary) { Summary(rows, fns.size(), o.json, module); return 0; }
    std::vector<dcbridge::VCallRow> out;
    for (auto& r : rows) if (Keep(r, o)) { out.push_back(r); if (o.limit > 0 && (int)out.size() >= o.limit) break; }
    if (o.json) { PrintJson(P, module, fns.size(), out, base); return 0; }
    for (auto& r : out) PrintRow(P, r, base);
    printf("// %zu site(s)%s\n", out.size(), (o.limit > 0 && (int)out.size() >= o.limit) ? " (limit)" : "");
    return 0;
}

} // namespace devirtverb
