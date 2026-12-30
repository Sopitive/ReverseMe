// types/Verb.cpp — `types <module> stats|list|show|header|sigs|facts`.
#include "types/Inputs.h"
#include "help/Help.h"   // UsageHint: usage errors exit 2 and point at `reverseme help <verb>`
#include "types/Facts.h"
#include "types/Db.h"
#include "types/UserVerb.h"
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sys/resource.h>

namespace types {

namespace {
const char* TkName(TK k) {
    switch (k) { case TK::Param: return "param"; case TK::CallRet: return "ret"; case TK::Global: return "global"; case TK::Load: return "load";
                 case TK::Stack: return "stack"; case TK::Elem: return "elem"; case TK::Tls: return "tls"; }
    return "?";
}
std::string KindStr(uint8_t k) {
    std::string s;
    if (k & K_INT) s += "i"; if (k & K_FLOAT) s += "f"; if (k & K_PTR) s += "p"; if (k & K_VEC) s += "v"; if (k & K_SIGNED) s += "s";
    return s.empty() ? "?" : s;
}
std::string TermStr(const FnFacts& f, uint32_t t, int depth = 0) {
    if (t >= f.terms.size() || depth > 12) return "?";
    const Term& x = f.terms[t]; char b[96];
    switch (x.k) {
    case TK::Param: snprintf(b, sizeof b, "a%u", x.a + 1); return b;
    case TK::CallRet: { const Site& s = f.sites[x.a]; snprintf(b, sizeof b, "ret(0x%X)", s.target); return b; }
    case TK::Global: snprintf(b, sizeof b, "&g_%X", x.a); return b;
    case TK::Load: snprintf(b, sizeof b, "+0x%llX]", (unsigned long long)x.b); return "[" + TermStr(f, x.a, depth + 1) + b;
    case TK::Stack: snprintf(b, sizeof b, "&frame[0x%llX]", (unsigned long long)x.b); return b;
    case TK::Elem: snprintf(b, sizeof b, "+0x%llX + i*0x%X", (unsigned long long)x.b, x.c); return "(" + TermStr(f, x.a, depth + 1) + b + ")";
    case TK::Tls: return "tls";
    }
    return "?";
}
double MaxRssMb() { struct rusage ru{}; getrusage(RUSAGE_SELF, &ru); return ru.ru_maxrss / 1024.0; }
double ChildRssMb() { struct rusage ru{}; getrusage(RUSAGE_CHILDREN, &ru); return ru.ru_maxrss / 1024.0; }
} // namespace

int RunVerb(Inputs& in, const std::vector<std::string>& args) {
    if (args.empty()) { fprintf(stderr, "usage: reverseme types <module> stats|list|show <type|fn|global>|header [--out f]|sigs|dump [--out f]|facts <fn> [--any-build-facts]\n"
                                 "       reverseme types <module> import|apply|set-arg|set-ret|set-global|set-local|set-tls-block|unset|applied|user-header|check ...\n"); return rmhelp::UsageHint("types"); }
    std::string sub = args[0];
    {   static const std::vector<std::string> kSubs = { "stats", "list", "show", "header", "sigs", "dump", "facts", "extract", "check",
            "import", "apply", "set-arg", "set-ret", "set-global", "set-local", "set-tls-block", "unset", "applied", "user-header" };
        if (std::find(kSubs.begin(), kSubs.end(), sub) == kSubs.end())   // before any fact extraction (that takes minutes)
            return rmhelp::UnknownSub("types", sub, kSubs, "reverseme types <module> stats|list|show|header|sigs|dump|facts|extract|check|import|apply|set-*|unset|applied|user-header ...");
    }
    ExtractOptions eo; std::vector<std::string> pos; std::string outPath; bool json = false; size_t maxN = 50;
    bool force = false, dryRun = false;
    for (size_t i = 1; i < args.size(); ++i) {
        const std::string& a = args[i];
        if (a == "--jobs" && i + 1 < args.size()) eo.jobs = atoi(args[++i].c_str());
        else if (a == "--rebuild") eo.noCache = true;
        else if (a == "--any-build-facts") eo.anyBuild = true;
        else if (a == "--sample" && i + 1 < args.size()) eo.sample = (uint32_t)atoi(args[++i].c_str());
        else if (a == "--out" && i + 1 < args.size()) outPath = args[++i];
        else if (a == "--json") json = true;
        else if (a == "--all") maxN = SIZE_MAX;
        else if (a == "--max" && i + 1 < args.size()) maxN = (size_t)atol(args[++i].c_str());
        else if (a == "-v" || a == "--verbose") eo.verbose = true;
        else if (a == "--force") force = true;
        else if (a == "--dry-run") dryRun = true;
        else pos.push_back(a);
    }
    if (getenv("REVERSEME_TYPES_VERBOSE")) eo.verbose = true;
    if (getenv("REVERSEME_TYPES_ANY_BUILD_FACTS")) eo.anyBuild = true;

    // user-supplied types (UserVerb*.cpp): import / apply / set-* / unset / applied need no facts
    { int r = RunUserVerb(in, sub, pos, json, force, dryRun); if (r >= 0) return r; }

    if (sub == "facts") {   // raw per-function facts (no cache, no solve)
        if (pos.empty()) { fprintf(stderr, "usage: reverseme types <module> facts <fn>...\n"); return rmhelp::UsageHint("types"); }
        for (auto& p : pos) { uint32_t r; if (!in.resolve(p, r)) return 4; eo.only.push_back(r); }
        FactSet fs; std::string err;
        if (!LoadOrExtract(in.pePath, in.cacheDir, eo, fs, err)) { fprintf(stderr, "[ERROR] %s\n", err.c_str()); return 3; }
        for (auto& f : fs.fns) {
            std::string nm = in.fnName ? in.fnName(f.rva) : "";
            printf("## %s 0x%X  ok=%d params=%zu ret=%d%s insns=%u\n", nm.empty() ? "sub" : nm.c_str(), f.rva, f.ok, f.params.size(), f.retSize, f.retFloat ? "f" : "", f.ninsns);
            for (size_t i = 0; i < f.terms.size(); ++i) printf("  t%zu %-6s %s use=%02X\n", i, TkName(f.terms[i].k), TermStr(f, (uint32_t)i).c_str(), f.terms[i].use);
            for (auto& a : f.acc) printf("  %s %s +0x%X :%u %s\n", a.write ? "W" : "R", TermStr(f, a.term).c_str(), a.off, a.size, KindStr(a.kind).c_str());
            for (auto& a : f.args) printf("  arg %u of call 0x%X (site 0x%X) = %s%+d\n", a.idx + 1, f.sites[a.site].target, f.sites[a.site].ip, TermStr(f, a.term).c_str(), a.delta);
            for (auto& c : f.cargs) printf("  carg %u of call 0x%X = 0x%llX\n", c.idx + 1, f.sites[c.site].target, (unsigned long long)c.value);
            for (auto& s : f.sites) if (s.vtTerm >= 0) printf("  vcall [%s+0x%X]->slot 0x%X\n", TermStr(f, (uint32_t)s.vtTerm).c_str(), s.vtOff, s.vslot);
            for (auto& e : f.eqs) printf("  eq %s == %s%+d\n", TermStr(f, e.a).c_str(), TermStr(f, e.b).c_str(), e.delta);
            for (auto& c : f.cst) printf("  cstore [%s+0x%X] = &0x%X\n", TermStr(f, c.term).c_str(), c.off, c.value);
            for (auto& r : f.rets) printf("  return %s%+d\n", TermStr(f, r.term).c_str(), r.delta);
        }
        return 0;
    }

    // `check <fn>...` reads only those functions' facts: without a saved whole-module set, extract just them
    if (sub == "check" && !eo.noCache && !FactsCached(in.sha256, in.cacheDir, eo.anyBuild))
        for (auto& p : pos) if (p != "--undeclared") { uint32_t r; if (!in.resolve(p, r)) return 4; eo.only.push_back(r); }
    auto t0 = std::chrono::steady_clock::now();
    FactSet fs; std::string err;
    if (!LoadOrExtract(in.pePath, in.cacheDir, eo, fs, err)) { fprintf(stderr, "[ERROR] %s\n", err.c_str()); return 3; }
    double tFacts = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    if (sub == "extract") {
        size_t ok = 0, acc = 0, args = 0, eqs = 0, terms = 0;
        for (auto& f : fs.fns) { ok += f.ok; acc += f.acc.size(); args += f.args.size(); eqs += f.eqs.size(); terms += f.terms.size(); }
        printf("// types extract %s: %zu function(s), %zu analysed; %zu terms, %zu accesses, %zu pointer args, %zu eqs; %.1f s (%s); rss %.0f MB, worker rss %.0f MB\n",
               in.module.c_str(), fs.fns.size(), ok, terms, acc, args, eqs, tFacts, fs.fromCache ? "cache" : "extracted", MaxRssMb(), ChildRssMb());
        return 0;
    }
    if (sub == "check") return RunUserCheck(in, fs, pos, json, maxN);
    return RunDbVerb(in, fs, sub, pos, outPath, json, maxN, tFacts);
}

} // namespace types
