#pragma once
// behav/BehavVerb.h -- `behaves`: names for functions from another program that does the same things (Behav.h).
//
// Included INTO Cli.cpp after EmulateVerb.h (uses ResolveModuleName, FindModulePath, OpenIndexFor, rmnames, annot, xexcache, JsonEsc).
//
//   reverseme behaves index <module> [--out FILE]
//   reverseme behaves match <module> <database|module> [--all] [--apply] [--json]
//   reverseme behaves eval  <module A> <module B> [--wrong] [--json]
#include "behav/Behav.h"
#include "dc/Sem.h"
#include "elf/ElfPe.h"

namespace behavverb {

struct Args { std::vector<std::string> pos; std::string out; bool json = false, all = false, apply = false, wrong = false, fresh = false; int jobs = 0; size_t limit = 60; };

inline int Usage() {
    std::cerr << "usage: reverseme behaves index <module> [--out FILE] [--jobs N] [--fresh]\n"
                 "       reverseme behaves match <module> <database|module> [--all | --limit N] [--apply] [--json] [--jobs N]\n"
                 "       reverseme behaves eval <module A> <module B> [--wrong] [--json] [--jobs N]\n";
    return rmhelp::UsageHint("behaves");
}

// The names a program has, guesses left out: a guess must not become the source of another.
inline void Names(const std::string& module, const std::string& pe, uint64_t base, bhv::Program& p) {
    const rmnames::Provider& P = rmnames::For(module, pe, base);
    for (auto& f : p.fns) { const rmnames::Entry* e = P.find(f.begin); f.name = e && !e->guess && !P.sharedStubs.count(f.begin) ? e->name : std::string(); }
}

struct Target { std::string module, path, sha; uint64_t base = 0; bool database = false; };

// A module name, a program file or a database -> its prints, made once per build and kept in the cache directory.
inline int Open(const std::string& tok, const Args& a, bhv::Program& p, Target& t) {
    std::error_code ec; std::string err;
    auto fail = [&](const std::string& m, int rc) { std::cerr << "[ERROR] behaves: " << m << "\n"; return rc; };
    if (std::filesystem::is_regular_file(std::filesystem::path(tok), ec)) {
        if (bhv::IsDatabase(tok)) { if (!bhv::Load(tok, p, err)) return fail(err, 2); t.module = p.module; t.sha = p.sha; t.database = true; return 0; }
        t.path = tok; t.module = std::filesystem::path(tok).filename().string();
        if ((xexcache::IsXexFile(tok) || xexcache::IsElfFile(tok)) && !xexcache::Materialize(tok, t.path, err)) return fail(tok + ": " + err, 2);
    } else {
        t.module = ResolveModuleName(TrimCopy(tok)); std::string w;
        if (!FindModulePath(t.module, w, t.base)) return fail("no file, database or module named " + tok, 2);
        t.path = WideToUtf8(w);
    }
    if (!bhv::SaneFile(t.path, err)) return fail(err, 2);
    bincache::View view;
    if (!OpenIndexFor(t.module, t.path, view, t.sha, t.base)) return 2;
    std::vector<bhv::Fn> fns;
    for (uint32_t i = 0; i < view.hdr->fnCount; ++i) {
        const auto& f = view.fns[i];
        if (f.flags & (bincache::FF_THUNK | bincache::FF_ONLY_RET) || f.end <= f.begin) continue;
        if (fns.empty() || f.begin > fns.back().begin) fns.push_back({ f.begin, f.end, {} });
    }
    const std::string dir = bincache::CacheRoot() + "/" + t.sha.substr(0, 16), file = dir + "/behaves-" + std::to_string(bhv::kPrintVersion) + ".db";
    bool have = !a.fresh && bhv::IsDatabase(file) && bhv::Load(file, p, err) && p.sha == t.sha && p.fns.size() == fns.size();
    for (size_t i = 0; have && i < fns.size(); ++i) have = p.fns[i].begin == fns[i].begin && p.fns[i].end == fns[i].end;
    if (!have) {
        void* lib = dc::SemUnicornLib(err); if (!lib) return fail(err, 3);
        dc::Image im; if (!im.load(t.path, err)) return fail(t.path + ": " + err, 2);
        if (fns.empty()) return fail("no functions found in " + t.module, 3);
        p = {}; p.module = t.module; p.sha = t.sha; p.fns = std::move(fns);
        bhv::Options o; o.jobs = a.jobs > 0 ? std::min(a.jobs, 64) : (int)std::max(1u, std::min(14u, std::thread::hardware_concurrency() / 2));
        auto last = std::chrono::steady_clock::now();
        o.progress = [&](size_t d, size_t n) { auto now = std::chrono::steady_clock::now(); if (now - last > std::chrono::seconds(5)) { last = now; fprintf(stderr, "// behaves: ran %zu of %zu functions\n", d, n); } };
        fprintf(stderr, "// behaves: running %zu functions of %s in %d made-up situations, %d at a time (once per build)\n", p.fns.size(), t.module.c_str(), bhv::kWorlds, o.jobs);
        bhv::Stats st;
        const bhv::Abi abi = rmelf::IsMarked(im.img.data(), im.img.size()) ? bhv::Abi::SysV : bhv::Abi::Win64;
        if (!bhv::RunAll(im, abi, lib, o, p, st, err)) return fail(err, 3);
        size_t slow = 0, bad = 0; for (auto& x : p.prints) { slow += x.slow; bad += x.bad; }
        fprintf(stderr, "// behaves: %llu runs in %.1f s; %zu reached the step limit (%u), %zu met an instruction the emulator does not have\n", (unsigned long long)st.runs, st.seconds, slow, o.steps, bad);
        std::filesystem::create_directories(dir, ec);
        if (!bhv::Save(file, p, err)) std::cerr << "[WARN] behaves: " << err << "\n";
    }
    Names(t.module, t.path, t.base, p);
    return 0;
}

inline int Index(const Args& a) {
    bhv::Program p; Target t; if (int rc = Open(a.pos[0], a, p, t)) return rc;
    if (t.database) { std::cerr << "[ERROR] behaves index: " << a.pos[0] << " is a database already\n"; return 2; }
    const std::string out = a.out.empty() ? std::filesystem::path(t.module).filename().string() + ".behaves" : a.out; std::string err;
    if (!bhv::Save(out, p, err)) { std::cerr << "[ERROR] behaves: " << err << "\n"; return 2; }
    size_t named = 0; for (auto& f : p.fns) named += !f.name.empty();
    std::error_code ec; uint64_t size = (uint64_t)std::filesystem::file_size(out, ec);
    printf("// wrote %s: %zu functions of %s, %zu with names, %.1f MB\n", out.c_str(), p.fns.size(), t.module.c_str(), named, (double)size / 1e6);
    if (!named) printf("// none of them has a name, so this database cannot give any (import the program's PDB or map first: help names)\n");
    return 0;
}

inline std::string Evidence(const bhv::Match& m, const Target& from, uint32_t rva) {
    char b[200]; snprintf(b, sizeof b, "behaves like +0x%X of %.60s (likeness %.2f, next best %.2f, %.0f bits, %d matched neighbours); a guess from emulation", rva, from.module.c_str(), m.sim, m.second, m.info, m.neighbours);
    return b;
}

inline int MatchCmd(const Args& a) {
    bhv::Program B, A; Target tb, ta;
    if (int rc = Open(a.pos[0], a, B, tb)) return rc;
    if (tb.database && a.apply) { std::cerr << "[ERROR] behaves match: --apply needs the program itself, not its database\n"; return 2; }
    if (int rc = Open(a.pos[1], a, A, ta)) return rc;
    size_t namedA = 0; for (auto& f : A.fns) namedA += !f.name.empty();
    if (!namedA) { std::cerr << "[ERROR] behaves match: " << ta.module << " has no names to give (import its PDB or map first: help names)\n"; return 3; }
    std::vector<bhv::Match> M = bhv::MatchAll(A, B, {});
    const rmnames::Provider* P = tb.database ? nullptr : &rmnames::For(tb.module, tb.path, tb.base);
    std::set<std::string> taken; if (P) for (auto& kv : P->best) taken.insert(kv.second.name);
    size_t why[8] = {}, unnamedSource = 0, agree = 0, differ = 0, clash = 0, signal = 0, paired = 0; std::vector<size_t> rows;
    for (size_t i = 0; i < M.size(); ++i) {
        ++why[(int)M[i].why]; signal += M[i].why != bhv::Why::LowSignal;
        if (M[i].why != bhv::Why::Proposed) continue;
        ++paired;
        const std::string& n = A.fns[M[i].a].name; const rmnames::Entry* e = P ? P->find(B.fns[i].begin) : nullptr;
        if (n.empty()) { ++unnamedSource; continue; }
        if (e || !B.fns[i].name.empty()) { (rmnames::Bare(e ? e->name : B.fns[i].name) == n ? agree : differ)++; continue; }   // an existing name always wins
        if (taken.count(n)) { ++clash; continue; }
        rows.push_back(i);
    }
    // two programs that share nothing still have a few functions that happen to do the same
    const bool strangers = paired * 50 < signal || (paired < 10 && paired * 4 < signal);
    std::stable_sort(rows.begin(), rows.end(), [&](size_t x, size_t y) { return M[x].sim * std::min(M[x].info, 500.f) > M[y].sim * std::min(M[y].info, 500.f); });
    FILE* say = a.json ? stderr : stdout;
    if (a.json) {
        std::cout << "{\"module\":\"" << JsonEsc(tb.module) << "\",\"from\":\"" << JsonEsc(ta.module) << "\",\"functions\":" << B.fns.size() << ",\"with_signal\":" << signal << ",\"paired\":" << paired
                  << ",\"little_in_common\":" << (strangers ? "true" : "false") << ",\"already_named\":{\"same\":" << agree << ",\"different\":" << differ << "},\"guesses\":[";
        for (size_t k = 0; k < rows.size(); ++k) { const bhv::Match& m = M[rows[k]]; char b[200];
            snprintf(b, sizeof b, "\",\"guess\":true,\"from_rva\":\"0x%X\",\"likeness\":%.3f,\"next_best\":%.3f,\"bits\":%.0f,\"neighbours\":%d}", A.fns[m.a].begin, m.sim, m.second, m.info, m.neighbours);
            char c[40]; snprintf(c, sizeof c, "{\"rva\":\"0x%X\",\"name\":\"", B.fns[rows[k]].begin); std::cout << (k ? "," : "") << c << JsonEsc(A.fns[m.a].name) << b; }
        std::cout << "]}\n";
    } else {
        printf("// behaves %s <- %s: %zu functions here, %zu do enough to be recognised, %zu paired\n", tb.module.c_str(), ta.module.c_str(), B.fns.size(), signal, paired);
        printf("// %zu name(s) proposed. Every one is a GUESS from what the code does when run on made-up inputs.\n", rows.size());
        size_t n = a.all ? rows.size() : std::min(rows.size(), a.limit);
        for (size_t k = 0; k < n; ++k) { const bhv::Match& m = M[rows[k]];
            printf("  +0x%-8X %s?   likeness %.2f (next %.2f), %.0f bits, %d neighbour(s)\n", B.fns[rows[k]].begin, rmtempl::Display(A.fns[m.a].name).c_str(), m.sim, m.second, m.info, m.neighbours); }
        if (n < rows.size()) printf("  ... %zu more (--all)\n", rows.size() - n);
        printf("// withheld:"); for (int w = 1; w <= (int)bhv::Why::Twins; ++w) printf("%s %zu %s", w > 1 ? ";" : "", why[w], bhv::WhyText((bhv::Why)w)); printf("\n");
        printf("// paired but not proposed: %zu already have that name, %zu already have another (kept), %zu the other side has no name for, %zu the name is in use here\n", agree, differ, unnamedSource, clash);
    }
    if (strangers) fprintf(say, "// WARNING: the two programs have very little in common (%zu of %zu functions paired): these pairs are likely chance\n", paired, signal);
    if (!a.apply) { if (!a.json && !rows.empty()) printf("// --apply writes them as low-confidence names (by=behaves, shown with a `?`); an existing name always wins\n"); return 0; }
    if (strangers) { std::cerr << "[ERROR] behaves match: nothing written, the programs have too little in common\n"; return 3; }
    auto cur = annot::Load(tb.sha); size_t wrote = 0;
    for (size_t i : rows) {
        annot::Record r; auto it = cur.find(B.fns[i].begin); if (it != cur.end()) r = it->second;
        if (!r.name.empty() && !rmnames::IsAutoName(r.name)) continue;
        std::string ev = Evidence(M[i], ta, A.fns[M[i].a].begin);
        r.rva = B.fns[i].begin; r.name = A.fns[M[i].a].name; r.module = tb.module; r.by = "behaves"; r.confidence = "low"; r.evidence = r.evidence.empty() ? ev : r.evidence + "  ||  " + ev; r.ts = annot::NowStamp();
        std::string err; if (!annot::Append(tb.sha, r, err)) { std::cerr << "[ERROR] " << err << "\n"; return 2; }
        ++wrote;
    }
    rmnames::Invalidate();
    fprintf(say, "// wrote %zu guess(es) to %s\n", wrote, annot::PathForBuild(tb.sha).c_str());
    return 0;
}

inline int Eval(const Args& a) {
    bhv::Program A, B; Target ta, tb;
    if (int rc = Open(a.pos[0], a, A, ta)) return rc;
    if (int rc = Open(a.pos[1], a, B, tb)) return rc;
    std::vector<bhv::Match> M = bhv::MatchAll(A, B, {}); std::vector<size_t> wrong;
    bhv::Score s = bhv::Evaluate(A, B, M, &wrong);
    if (!s.named) { std::cerr << "[ERROR] behaves eval: no function has the same name in both programs, so there is nothing to measure with\n"; return 3; }
    auto pc = [](size_t x, size_t n) { return n ? 100.0 * (double)x / (double)n : 0.0; };
    if (a.json) {
        printf("{\"a\":\"%s\",\"b\":\"%s\",\"named_in_both\":%zu,\"with_signal\":%zu,\"right\":%zu,\"split_part\":%zu,\"wrong\":%zu,\"wrong_not_in_a\":%zu,\"withheld\":%zu,\"best_is_right\":%zu,"
               "\"different_code\":{\"with_signal\":%zu,\"right\":%zu,\"wrong\":%zu}}\n", JsonEsc(ta.module).c_str(), JsonEsc(tb.module).c_str(), s.named, s.signal, s.right, s.part, s.wrong, s.absentWrong, s.withheld, s.rank1, s.diffSignal, s.diffRight, s.diffWrong);
        return 0;
    }
    printf("// behaves eval: names carried from %s to %s, checked against the names both have\n", ta.module.c_str(), tb.module.c_str());
    printf("  functions named in both        %zu\n  with enough signal             %zu\n  right                          %zu\n  wrong                          %zu (%zu of them on functions %s does not have)\n", s.named, s.signal, s.right, s.wrong, s.absentWrong, ta.module.c_str());
    printf("  a split-off part of the named  %zu (f.part.0 and f; neither right nor wrong)\n  withheld                       %zu\n", s.part, s.withheld);
    printf("  right among the proposed       %.1f%%\n  best candidate is the right    %.1f%% of those with signal\n", pc(s.right, s.right + s.wrong), pc(s.rank1, s.signal));
    printf("  where the code itself differs  %zu with signal, %zu right, %zu wrong\n", s.diffSignal, s.diffRight, s.diffWrong);
    if (a.wrong) for (size_t i : wrong) printf("  wrong: +0x%X %s, proposed %s (likeness %.2f, %.0f bits)\n", B.fns[i].begin, B.fns[i].name.c_str(), A.fns[M[i].a].name.c_str(), M[i].sim, M[i].info);
    return 0;
}

inline int Run(int argc, char** argv) {
    Args a; const std::string sub = argv[2];
    for (int i = 3; i < argc; ++i) {
        std::string x = argv[i]; char* e = nullptr; auto num = [&](long lo, long hi, long& v) { if (i + 1 >= argc) return false; v = strtol(argv[++i], &e, 10); return *e == 0 && v >= lo && v <= hi; }; long v = 0;
        if (x == "--json") a.json = true; else if (x == "--all") a.all = true; else if (x == "--apply") a.apply = true; else if (x == "--wrong") a.wrong = true; else if (x == "--fresh") a.fresh = true;
        else if (x == "--out" && i + 1 < argc) a.out = argv[++i];
        else if (x == "--jobs") { if (!num(1, 64, v)) { std::cerr << "[ERROR] behaves: --jobs takes 1 to 64\n"; return Usage(); } a.jobs = (int)v; }
        else if (x == "--limit") { if (!num(0, 10000000, v)) { std::cerr << "[ERROR] behaves: --limit takes a number\n"; return Usage(); } a.limit = (size_t)v; }
        else if (x.size() > 1 && x[0] == '-') { std::cerr << "[ERROR] behaves: unknown option " << x << "\n"; return Usage(); }
        else a.pos.push_back(x);
    }
    if (sub == "index" && a.pos.size() == 1) return Index(a);
    if (sub == "match" && a.pos.size() == 2) return MatchCmd(a);
    if (sub == "eval" && a.pos.size() == 2) return Eval(a);
    return Usage();
}

}  // namespace behavverb
