#pragma once
// InlinesVerb.h -- `inlines`: where the compiler inlined a function (src/dc/Inline.*, docs/DECOMPILER.md "Inlined functions").
//
// Included INTO Cli.cpp (uses its static helpers FindModulePath, ResolveModuleName, JsonEsc).
//
//   reverseme inlines <module> [<function>] [--of <function>] [--min N] [--clones] [--all] [--json]
#include "dc/Bridge.h"
#include "help/Help.h"

namespace inlinesverb {

struct Row { uint32_t func; std::vector<dc::InlineSite> sites; };

inline std::string Nm(const rmnames::Provider& P, uint32_t rva) {
    auto e = P.find(rva);
    if (e && !e->name.empty()) return e->name;
    char b[32]; snprintf(b, sizeof b, "sub_%llX", (unsigned long long)(P.base + rva));
    return b;
}

// The inlined copies of `fn` (of: true) or inside it, conf 1 and 2, by address. uncalled: `fn` has no caller left, so the rule that a template
// needs one is dropped (tools/inlines: 67-81% of those are right, as with the rule). Empty for what the scan does not read (PowerPC, ARM).
inline std::vector<dc::InlineSite> Likely(const std::string& path, uint32_t fn, bool of, bool every = false, bool uncalled = false) {
    std::vector<dc::InlineSite> out; NativeAnalyze::Report rep; std::string e; if (!NativeAnalyze::Analyze(path, rep, e)) return out;
    std::vector<std::pair<uint32_t, uint32_t>> fns; for (auto& f : rep.functions) fns.push_back({ (uint32_t)f.beginRva, (uint32_t)f.endRva });
    std::sort(fns.begin(), fns.end()); fns.erase(std::unique(fns.begin(), fns.end()), fns.end());
    dc::InlineOptions o; o.needCallers = !uncalled; dc::InlineScan S; if (!dcbridge::ScanInlines(path, fns, o, S, e)) return out;
    for (auto& s : S.sites) if (s.kind != 'c' && s.conf() >= 1 && (every || (of ? s.tmpl : s.func) == fn)) out.push_back(s);
    std::sort(out.begin(), out.end(), [](const dc::InlineSite& a, const dc::InlineSite& b) { return a.start < b.start; });
    return out;
}

inline int Run(int argc, char** argv) {
    std::vector<std::string> pos; bool json = false; int minLen = 5; std::string of; bool clones = true, cloneEvents = true; int minConf = 1; bool showClones = false, needCallers = true; int cloneMax = 400, cloneK = 6, cloneMin = 3;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--json") json = true;
        else if (a == "--min" && i + 1 < argc) minLen = atoi(argv[++i]);
        else if (a == "--of" && i + 1 < argc) of = argv[++i];
        else if (a == "--no-clones") clones = false;
        else if (a == "--any-template") needCallers = false;
        else if (a == "--all") { minConf = 0; showClones = true; }
        else if (a == "--clones") showClones = true;
        else if (a == "--clone-max" && i + 1 < argc) cloneMax = atoi(argv[++i]);
        else if (a == "--clone-k" && i + 1 < argc) cloneK = atoi(argv[++i]);
        else if (a == "--clone-shapes") cloneEvents = false;
        else if (a == "--clone-min" && i + 1 < argc) cloneMin = atoi(argv[++i]);
        else pos.push_back(a); }
    if (pos.empty()) return rmhelp::UsageHint("inlines");
    std::string module = ResolveModuleName(TrimCopy(pos[0])), path; uint64_t base = 0;
    if (!FindModulePath(module, path, base)) { std::cerr << "[ERROR] couldn't find " << module << " on disk.\n"; return 2; }
    path = WideToUtf8(path);
    NativeAnalyze::Report rep; std::string e;
    if (!NativeAnalyze::Analyze(path, rep, e)) { std::cerr << "[ERROR] analyze failed: " << e << "\n"; return 3; }
    std::vector<std::pair<uint32_t, uint32_t>> fns;
    for (auto& f : rep.functions) fns.push_back({ (uint32_t)f.beginRva, (uint32_t)f.endRva });
    std::sort(fns.begin(), fns.end()); fns.erase(std::unique(fns.begin(), fns.end()), fns.end());
    dc::InlineOptions o; o.minLen = minLen; o.clones = clones; o.cloneMax = cloneMax; o.cloneK = cloneK; o.cloneMin = cloneMin; o.cloneEvents = cloneEvents; o.needCallers = needCallers;
    dc::InlineScan S;
    if (!dcbridge::ScanInlines(path, fns, o, S, e)) { std::cerr << "[ERROR] " << e << "\n"; return 3; }
    const rmnames::Provider& P = rmnames::For(module, path, base);
    uint32_t onlyFn = 0, onlyOf = 0; bool haveFn = false, haveOf = false;
    if (pos.size() >= 2) { if (!ResolveFnArg(module, path, base, pos[1], onlyFn)) return 1; haveFn = true; }
    if (!of.empty()) { if (!ResolveFnArg(module, path, base, of, onlyOf)) return 1; haveOf = true; }
    std::vector<const dc::InlineSite*> out;
    for (auto& s : S.sites) {
        if (haveFn && s.func != onlyFn) continue;
        if (haveOf && s.tmpl != onlyOf) continue;
        if (s.conf() < minConf || (s.kind == 'c' && !showClones)) continue;
        out.push_back(&s);
    }
    if (json) {
        std::ostringstream js; js << "{\"module\":\"" << JsonEsc(module) << "\",\"functions\":" << S.functions << ",\"insns\":" << S.insns
            << ",\"templates\":" << S.templates << ",\"generic\":" << S.generic << ",\"sites\":[";
        for (size_t i = 0; i < out.size(); ++i) { auto& s = *out[i];
            js << (i ? "," : "") << "{\"func\":" << s.func << ",\"start\":" << s.start << ",\"end\":" << s.end << ",\"template\":" << s.tmpl << ",\"tstart\":" << s.tstart
               << ",\"template_name\":\"" << JsonEsc(Nm(P, s.tmpl)) << "\",\"collapse\":" << (s.col.ok ? 1 : 0) << ",\"tcallers\":" << s.tcallers << ",\"conf\":" << s.conf() << ",\"ev\":" << s.evMatched << ",\"ev_total\":" << s.evTotal << ",\"cls\":" << s.cls << ",\"fuzzy\":" << (s.fuzzy ? 1 : 0) << ",\"exact\":" << s.exact << ",\"kind\":\"" << s.kind << "\",\"len\":" << s.tmplLen << ",\"matched\":" << s.matched
               << ",\"skipped\":" << s.skipped << ",\"calls\":" << s.calls << ",\"imms\":" << s.imms << ",\"imms_eq\":" << s.immsEq
               << ",\"bindings\":\"" << JsonEsc(s.bindings) << "\"}"; }
        js << "],\"classes\":{";
        for (size_t i = 0; i < S.classes.size(); ++i) js << (i ? "," : "") << "\"" << S.classes[i].fn << "\":[" << S.classes[i].strict << "," << S.classes[i].relaxed << "]";
        js << "}}\n"; std::cout << js.str();
        return 0;
    }
    printf("// inlines %s: %zu function(s), %zu instruction(s), %zu template function(s) + %zu repeated region(s) (%zu too generic): %zu inlined body(ies)%s\n", module.c_str(),
           S.functions, S.insns, S.templates, S.cloneTemplates, S.generic, out.size(), haveFn || haveOf ? " shown" : "");
    for (auto* s : out)
        printf("  %s +0x%X..0x%X  %s %s%s (%d of %d insns, %d skipped%s%s)%s\n", Nm(P, s->func).c_str(), s->start, s->end, s->kind == 'c' ? "repeats the region at" : "inlines",
               s->kind == 'c' ? Nm(P, s->tmpl).c_str() : Nm(P, s->tmpl).c_str(), s->kind == 'c' ? ("+0x" + ([&] { char b[16]; snprintf(b, sizeof b, "%X", s->tstart); return std::string(b); })()).c_str() : "",
               s->matched, s->tmplLen, s->skipped, s->bindings.empty() ? "" : "; ", s->bindings.c_str(), s->col.ok ? "  [collapsible]" : "");
    return 0;
}

} // namespace inlinesverb

static int RunInlines(int argc, char** argv) { return inlinesverb::Run(argc, argv); }
