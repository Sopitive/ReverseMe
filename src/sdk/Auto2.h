#pragma once
// sdk/Auto2.h -- the residual list (game code to rebuild) and the attribution summary.
#include "Auto.h"
#include "Version2.h"
namespace sdkverb {

// This library's membership mask within ONE AutoCtx (owner == libIdx, every function at once).
inline std::vector<uint8_t> LibMask(const sdk::Input& I, const sdk::Attr& A, size_t libIdx) {
    std::vector<uint8_t> m(I.n(), 0); for (size_t f = 0; f < I.n(); ++f) m[f] = A.owner[f] == (int)libIdx; return m;
}

struct ResRow { size_t f; std::string flag; };
inline std::vector<ResRow> Residual(const Args& a, const AutoCtx& X) {
    std::vector<ResRow> r; const sdk::Input& I = X.L.in;
    for (size_t f = 0; f < I.n(); ++f) {
        if (X.A.owner[f] >= 0) continue;
        std::string fl; if (X.unkOf[f] >= 0) { if (a.dropUnknown && X.unk[(size_t)X.unkOf[f]].conf >= 0.7) continue; fl = X.unk[(size_t)X.unkOf[f]].name + "?"; }
        if (X.stub[f]) { if (a.noStubs) continue; fl += (fl.empty() ? "" : ",") + std::string("stub"); }
        r.push_back({ f, fl });
    }
    return r;
}

inline std::string NameFor(const AutoCtx& X, size_t f) {
    const sdk::Input& I = X.L.in; if (!I.name[f].empty()) return I.name[f];
    char b[32]; snprintf(b, sizeof b, "sub_%llX", (unsigned long long)(I.base + I.fb[f])); return b;
}

inline int CmdResidual(const Args& a, AutoCtx& X, const std::string& mod) {
    const sdk::Input& I = X.L.in; auto rows = Residual(a, X); size_t bytes = 0; for (auto& r : rows) bytes += I.size(r.f);
    if (a.rvasOnly) { for (auto& r : rows) printf("0x%X\n", I.fb[r.f]); return 0; }
    if (a.csv) { printf("rva,size,name,flag\n"); for (auto& r : rows) printf("0x%X,%u,%s,%s\n", I.fb[r.f], I.size(r.f), NameFor(X, r.f).c_str(), r.flag.c_str()); return 0; }
    size_t attr = 0, abytes = 0; for (size_t f = 0; f < I.n(); ++f) if (X.A.owner[f] >= 0) { ++attr; abytes += I.size(f); }
    if (a.json) { printf("{\"module\":\"%s\",\"functions\":%zu,\"attributed\":%zu,\"attributed_bytes\":%zu,\"residual\":%zu,\"residual_bytes\":%zu,\"functions_list\":[", JsonEsc(mod).c_str(), I.n(), attr, abytes, rows.size(), bytes);
        for (size_t i = 0; i < rows.size(); ++i) printf("%s{\"rva\":%u,\"size\":%u,\"name\":\"%s\",\"flag\":\"%s\"}", i ? "," : "", I.fb[rows[i].f], I.size(rows[i].f), JsonEsc(NameFor(X, rows[i].f)).c_str(), rows[i].flag.c_str());
        printf("]}\n"); return 0; }
    printf("// sdk residual %s: %zu function(s); %zu (%zu bytes) belong to an SDK / CRT / STL; game code to rebuild: %zu function(s), %zu bytes\n", mod.c_str(), I.n(), attr, abytes, rows.size(), bytes);
    for (auto& r : rows) printf("  0x%07X %7u  %-40s %s\n", I.fb[r.f], I.size(r.f), NameFor(X, r.f).substr(0, 40).c_str(), r.flag.c_str());
    return 0;
}

inline int CmdAutoSummary(const Args& a, AutoCtx& X, const std::string& mod) {
    const sdk::Input& I = X.L.in; const sdk::Attr& A = X.A; size_t attr = 0, abytes = 0, tb = 0;
    for (size_t f = 0; f < I.n(); ++f) { tb += I.size(f); if (A.owner[f] >= 0) { ++attr; abytes += I.size(f); } }
    std::vector<size_t> ord; for (size_t i = 0; i < A.ps.size(); ++i) if (A.active[i]) ord.push_back(i);
    std::sort(ord.begin(), ord.end(), [&](size_t x, size_t y) { return A.nBytes[x] > A.nBytes[y]; });
    auto rows = Residual(a, X); size_t rb = 0; for (auto& r : rows) rb += I.size(r.f);
    std::map<size_t, sdk::VerInfo> ver; if (!a.noVersion) for (size_t i : ord) ver[i] = DetectVersionFull(X.C, A.ps[i].name, LibMask(I, A, i));
    if (a.json) { printf("{\"module\":\"%s\",\"functions\":%zu,\"bytes\":%zu,\"attributed\":%zu,\"attributed_bytes\":%zu,\"contested\":%zu,\"residual\":%zu,\"residual_bytes\":%zu,\"libraries\":[", JsonEsc(mod).c_str(), I.n(), tb, attr, abytes, A.contested, rows.size(), rb);
        bool first = true; for (size_t i : ord) { printf("%s{\"name\":\"%s\",\"kind\":\"%s\",\"strong_seeds\":%zu,\"functions\":%zu,\"bytes\":%zu", first ? "" : ",", A.ps[i].name.c_str(), A.ps[i].kind.c_str(), A.nStrong[i], A.nMem[i], A.nBytes[i]); first = false;
            if (!a.noVersion) { printf(",\"version\":"); sdk::PrintVersionJson(ver[i]); } printf("}"); }
        printf("],\"unknown\":["); for (size_t k = 0; k < X.unk.size(); ++k) { auto& u = X.unk[k]; printf("%s{\"name\":\"%s\",\"functions\":%zu,\"bytes\":%zu,\"rva_lo\":%u,\"rva_hi\":%u,\"confidence\":%.2f,\"evidence\":[", k ? "," : "", u.name.c_str(), u.fns.size(), u.bytes, u.lo, u.hi, u.conf);
            for (size_t e = 0; e < u.evidence.size(); ++e) printf("%s\"%s\"", e ? "," : "", JsonEsc(u.evidence[e]).c_str()); printf("]}"); }
        printf("]}\n"); return 0; }
    printf("// sdk auto %s: %zu function(s), %zu bytes; sig sets named %zu function(s) in memory\n", mod.c_str(), I.n(), tb, X.sm.hits);
    printf("//   %-16s %-5s %6s %8s %10s  %s\n", "library", "kind", "seeds", "members", "bytes", "version");
    for (size_t i : ord) printf("  %-18s %-5s %6zu %8zu %10zu  %s\n", A.ps[i].name.c_str(), A.ps[i].kind.c_str(), A.nStrong[i], A.nMem[i], A.nBytes[i], a.noVersion ? "" : sdk::VersionBrief(ver[i]).c_str());
    { auto root = sdk::GameRoot(I, &X.A.owner); std::string r; for (auto& c : root) r += c + "/"; if (!r.empty()) printf("//   game source root (paths under it are the game's own): %s\n", r.c_str()); }
    for (auto& u : X.unk) printf("  %-18s %-5s %6s %8zu %10zu   conf %.2f  %s  [%s]\n", u.name.c_str(), "?", "-", u.fns.size(), u.bytes, u.conf, u.evidence.empty() ? "" : u.evidence[0].c_str(), u.evidence.empty() ? "" : u.evidence.back().c_str());
    printf("// attributed %zu function(s) %zu bytes (%zu contested); game code: %zu function(s), %zu bytes\n", attr, abytes, A.contested, rows.size(), rb);
    return 0;
}

// `sdk detect`: the same attribution as `sdk auto` (overlaps resolved), one row per library, then the unknown libraries
inline int CmdDetect(const Args& a, const std::string& mod) {
    AutoCtx X; Args b = a; b.noUnknown = false; if (!PrepareAuto(b, mod, X)) return 2; const sdk::Input& I = X.L.in; const sdk::Attr& A = X.A;
    struct Row { size_t i; size_t strong, members, bytes; std::vector<RunSum> runs; }; std::vector<Row> rows;
    for (size_t i = 0; i < A.ps.size(); ++i) { if (A.nStrong[i] == 0) continue; Row r{ i, A.nStrong[i], A.nMem[i], A.nBytes[i], {} }; std::vector<uint8_t> m(I.n(), 0);
        for (size_t f = 0; f < I.n(); ++f) m[f] = A.owner[f] == (int)i; r.runs = Runs(I, m, 0x4000); std::sort(r.runs.begin(), r.runs.end(), [](const RunSum& x, const RunSum& y) { return x.bytes > y.bytes; }); rows.push_back(r); }
    std::sort(rows.begin(), rows.end(), [](const Row& x, const Row& y) { return x.bytes > y.bytes; });
    auto verdict = [&](const Row& r) { return A.ps[r.i].scattered ? (r.strong >= 3 ? "embedded" : "traces") : r.strong >= 10 && r.members >= 30 ? "embedded" : r.strong >= 3 ? "probable" : "traces"; };
    size_t attr = 0, ab = 0; for (size_t f = 0; f < I.n(); ++f) if (A.owner[f] >= 0) { ++attr; ab += I.size(f); }
    std::map<size_t, sdk::VerInfo> ver; if (!a.noVersion) for (auto& r : rows) ver[r.i] = DetectVersionFull(X.C, A.ps[r.i].name, LibMask(I, A, r.i));
    if (a.json) { printf("{\"module\":\"%s\",\"functions\":%zu,\"attributed\":%zu,\"contested\":%zu,\"sdks\":[", JsonEsc(X.L.modName).c_str(), I.n(), attr, A.contested);
        for (size_t k = 0; k < rows.size(); ++k) { auto& r = rows[k]; printf("%s{\"sdk\":\"%s\",\"kind\":\"%s\",\"verdict\":\"%s\",\"strong_seeds\":%zu,\"members\":%zu,\"bytes\":%zu,\"runs\":[", k ? "," : "", A.ps[r.i].name.c_str(), A.ps[r.i].kind.c_str(), verdict(r), r.strong, r.members, r.bytes);
            for (size_t q = 0; q < r.runs.size() && q < 8; ++q) printf("%s{\"rva_lo\":%u,\"rva_hi\":%u,\"functions\":%zu,\"bytes\":%zu}", q ? "," : "", r.runs[q].lo, r.runs[q].hi, r.runs[q].n, r.runs[q].bytes); printf("]");
            if (!a.noVersion) { printf(",\"version\":"); sdk::PrintVersionJson(ver[r.i]); } printf("}"); }
        printf("],\"unknown\":["); for (size_t k = 0; k < X.unk.size(); ++k) { auto& u = X.unk[k]; printf("%s{\"name\":\"%s\",\"functions\":%zu,\"bytes\":%zu,\"confidence\":%.2f,\"evidence\":[", k ? "," : "", u.name.c_str(), u.fns.size(), u.bytes, u.conf);
            for (size_t e = 0; e < u.evidence.size(); ++e) printf("%s\"%s\"", e ? "," : "", JsonEsc(u.evidence[e]).c_str()); printf("]}"); }
        printf("]}\n"); return 0; }
    printf("// sdk detect %s: %zu function(s); every profile run, overlaps resolved (a function goes to its best evidence); membership at confidence >= %.2f\n", X.L.modName.c_str(), I.n(), a.minConf);
    printf("//   %-16s %-5s %-9s %6s %8s %9s  %-16s  largest address runs (rva)\n", "library", "kind", "verdict", "seeds", "members", "bytes", "version");
    for (auto& r : rows) { printf("  %-18s %-5s %-9s %6zu %8zu %9zu  %-16s  ", A.ps[r.i].name.c_str(), A.ps[r.i].kind.c_str(), verdict(r), r.strong, r.members, r.bytes, a.noVersion ? "" : sdk::VersionBrief(ver[r.i]).c_str());
        for (size_t k = 0; k < r.runs.size() && k < 3; ++k) printf(" 0x%X-0x%X (%zu)", r.runs[k].lo, r.runs[k].hi, r.runs[k].n); printf("\n"); }
    for (auto& u : X.unk) printf("  %-18s %-5s %-9s %6s %8zu %9zu   0x%X-0x%X   %s\n", u.name.c_str(), "?", "unknown", "-", u.fns.size(), u.bytes, u.lo, u.hi, u.evidence.empty() ? "" : u.evidence[0].c_str());
    if (rows.empty() && X.unk.empty()) printf("// no built-in SDK profile matched; try --seed-string / --seed-source with `sdk members`\n");
    else printf("// %zu function(s) belong to a library (%zu contested between two); `sdk residual %s` lists the rest\n", attr, A.contested, X.L.modName.c_str());
    return 0;
}

} // namespace sdkverb
