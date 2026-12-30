#pragma once
// sdk/Cmds2.h -- members / names / classes subcommands.
#include "Cmds.h"
#include "Version.h"   // sdk::VerInfo: the low (no-Ctx) tier 1 / tier 3 layer only -- tier 2 is computed by the
                        // caller (sdk/Run.h, where sdk/Version2.h's Ctx-dependent half is already in scope) and
                        // handed in, so this file need not pull in the whole RefMatch/Xfer chain.

namespace sdkverb {

// `ver` is precomputed by the caller (Run.h: DetectVersionFull, nullptr when --no-version). `--version`
// (a.version) prints ONLY this library's version detail (full evidence, runner-up) instead of the member table.
inline int CmdMembers(const Args& a, Ctx& C, const std::string& mod, const sdk::VerInfo* ver = nullptr) {
    if (a.version) {
        sdk::VerInfo v; const sdk::VerInfo& r = ver ? *ver : v;
        if (a.json) { printf("{\"module\":\"%s\",\"sdk\":\"%s\",\"version\":", JsonEsc(mod).c_str(), JsonEsc(C.P().name).c_str()); sdk::PrintVersionJson(r); printf("}\n"); return 0; }
        printf("// sdk members %s %s --version: %s\n", mod.c_str(), C.P().name.c_str(), sdk::VersionBrief(r).c_str());
        printf("//   evidence: %s\n", r.evidence.empty() ? "(none)" : r.evidence.c_str());
        if (r.hasRunnerUp) printf("//   runner-up: %s -- %s\n", r.ruValue.c_str(), r.ruEvidence.c_str());
        return 0;
    }
    const sdk::Input& I = C.L.in; size_t cnt = 0, bytes = 0, seeds = 0;
    for (size_t f = 0; f < I.n(); ++f) if (C.isMem[f]) { ++cnt; bytes += I.size(f); if (C.R.seed[f]) ++seeds; }
    auto runs = Runs(I, C.isMem, 0x4000);
    for (auto& ex : a.explain) {                       // --explain RVA: why is (or is not) this function a member
        uint64_t v = strtoull(ex.c_str(), nullptr, 16); if (v >= I.base) v -= I.base; int f = I.fnAt((uint32_t)v);
        if (f < 0) { printf("// explain %s: no function there\n", ex.c_str()); continue; }
        printf("// explain 0x%X (%s, %u bytes): conf %.2f -> %s%s\n", I.fb[(size_t)f], Disp(C, (size_t)f).c_str(), I.size((size_t)f), C.R.conf[(size_t)f], C.isMem[(size_t)f] ? "MEMBER" : "not a member",
               C.R.foreign.size() > (size_t)f && C.R.foreign[(size_t)f] ? (C.R.foreign[(size_t)f] == 1 ? "  [CRT/signature utility]" : "  [another SDK's seed]") : "");
        for (auto& e : C.R.ev[(size_t)f]) printf("    %-10s %.2f  %s\n", e.kind.c_str(), e.w, e.detail.c_str());
        for (size_t k = 0; k < C.seeds.size(); ++k) if (k != C.self && C.seeds[k].conf[(size_t)f] > 0) for (auto& e : C.seeds[k].ev[(size_t)f])
            printf("    other SDK %s: %s %.2f  %s\n", C.profs[k].name.c_str(), e.kind.c_str(), e.w, e.detail.c_str());
        printf("    callers %zu, callees %zu, tables %zu\n", I.in[(size_t)f].size(), I.out[(size_t)f].size(), I.fnTables[(size_t)f].size()); }
    if (!a.explain.empty()) return 0;
    if (a.json) {
        printf("{\"module\":\"%s\",\"sdk\":\"%s\",\"min_conf\":%.2f,\"members\":%zu,\"bytes\":%zu,\"direct\":%zu", JsonEsc(mod).c_str(), JsonEsc(C.P().name).c_str(), a.minConf, cnt, bytes, seeds);
        if (ver) { printf(",\"version\":"); sdk::PrintVersionJson(*ver); }
        printf(",\"runs\":[");
        for (size_t k = 0; k < runs.size(); ++k) printf("%s{\"rva_lo\":%u,\"rva_hi\":%u,\"functions\":%zu,\"bytes\":%zu}", k ? "," : "", runs[k].lo, runs[k].hi, runs[k].n, runs[k].bytes);
        printf("],\"functions\":["); bool first = true;
        for (size_t f = 0; f < I.n(); ++f) { if (!C.isMem[f]) continue;
            printf("%s{\"rva\":%u,\"size\":%u,\"conf\":%.3f,\"name\":\"%s\",\"evidence\":[", first ? "" : ",", I.fb[f], I.size(f), C.R.conf[f], JsonEsc(Disp(C, f)).c_str()); first = false;
            for (size_t k = 0; k < C.R.ev[f].size(); ++k) printf("%s{\"kind\":\"%s\",\"w\":%.2f,\"detail\":\"%s\"}", k ? "," : "", C.R.ev[f][k].kind.c_str(), C.R.ev[f][k].w, JsonEsc(C.R.ev[f][k].detail).c_str()); printf("]}"); }
        printf("]}\n"); return 0; }
    if (a.csv) { printf("rva,size,conf,name,evidence\n");
        for (size_t f = 0; f < I.n(); ++f) if (C.isMem[f]) printf("0x%X,%u,%.3f,%s,%s\n", I.fb[f], I.size(f), C.R.conf[f], Disp(C, f).c_str(), EvKinds(C.R, f).c_str()); return 0; }
    printf("// sdk members %s %s: %zu function(s), %zu bytes, conf >= %.2f; %zu with direct evidence, %zu address run(s)\n", mod.c_str(), C.P().name.c_str(), cnt, bytes, a.minConf, seeds, runs.size());
    if (ver) printf("//   version: %s -- %s\n", sdk::VersionBrief(*ver).c_str(), ver->evidence.empty() ? "(no evidence)" : ver->evidence.c_str());
    if (a.ranges) { for (auto& r : runs) printf("  0x%07X-0x%07X  %6zu function(s)  %8zu bytes\n", r.lo, r.hi, r.n, r.bytes); return 0; }
    for (size_t f = 0; f < I.n(); ++f) if (C.isMem[f])
        printf("  0x%07X %6u  %.2f  %-26s %-34s %s\n", I.fb[f], I.size(f), C.R.conf[f], EvKinds(C.R, f).substr(0, 26).c_str(), Disp(C, f).substr(0, 34).c_str(), EvBrief(C.R, f).c_str());
    return 0;
}

inline int CmdNames(const Args& a, Ctx& C, const std::string& mod) {
    const sdk::Input& I = C.L.in; const rmnames::Provider& P = rmnames::For(C.L.modName, C.L.path, I.base);
    size_t nNew = 0, kept = 0; std::vector<annot::Record> writes;
    if (!a.json) printf("// sdk names %s %s: %zu proposed name(s) from %zu recovered class(es)\n", mod.c_str(), C.P().name.c_str(), C.names.size(), C.classes.size());
    for (auto& n : C.names) {
        const rmnames::Entry* e = P.find(n.rva); bool have = e && !rmnames::IsAutoName(e->name) && e->by.compare(0, 4, "sdk:") != 0;
        if (have) ++kept; else ++nNew;
        if (!a.json) printf("  0x%07X %-8s %-4s %-40s %s%s\n", n.rva, n.kind.c_str(), n.conf.c_str(), n.name.c_str(), n.evidence.c_str(), have ? ("   [kept: " + e->name + " by " + e->by + "]").c_str() : "");
        bool same = e && e->by == "sdk:" + C.P().name && e->name == n.name;
        bool synthetic = n.evidence.find("an unlabeled table") != std::string::npos || n.evidence.find("class unknown") != std::string::npos;   // vt<rva>_...: shown, never written
        if (!have && !same && !synthetic) { annot::Record r; r.rva = n.rva; r.name = n.name; r.by = "sdk:" + C.P().name; r.confidence = n.conf; r.module = C.L.modName; r.ts = annot::NowStamp();
            r.tags = { "sdk", C.P().name, n.kind }; r.evidence = n.evidence; writes.push_back(r); }
    }
    if (a.json) { printf("{\"module\":\"%s\",\"sdk\":\"%s\",\"names\":[", JsonEsc(mod).c_str(), JsonEsc(C.P().name).c_str());
        for (size_t i = 0; i < C.names.size(); ++i) { auto& n = C.names[i]; const rmnames::Entry* e = P.find(n.rva); bool have = e && !rmnames::IsAutoName(e->name) && e->by.compare(0, 4, "sdk:") != 0;
            printf("%s{\"rva\":%u,\"name\":\"%s\",\"kind\":\"%s\",\"confidence\":\"%s\",\"evidence\":\"%s\",\"existing\":\"%s\"}", i ? "," : "", n.rva, JsonEsc(n.name).c_str(), n.kind.c_str(), n.conf.c_str(), JsonEsc(n.evidence).c_str(), have ? JsonEsc(e->name).c_str() : ""); }
        printf("],\"new\":%zu,\"kept\":%zu}\n", nNew, kept); }
    else printf("// %zu new, %zu already have a name (an existing name always wins)\n", nNew, kept);
    if (!a.apply) { if (!a.json) printf("// --apply writes the new ones (except vt<rva>_ names of tables whose class is unknown) as by=sdk:%s to %s (use REVERSEME_ANNOT_DIR for a scratch copy)\n", C.P().name.c_str(), annot::PathForBuild(C.L.sha).c_str()); return 0; }
    if (a.dry) { fprintf(stderr, "// --dry-run: nothing written (%zu record(s) would go to %s)\n", writes.size(), annot::PathForBuild(C.L.sha).c_str()); return 0; }
    for (auto& r : writes) { std::string err; if (!annot::Append(C.L.sha, r, err)) { std::cerr << "[ERROR] " << err << "\n"; return 2; } }
    rmnames::Invalidate(); fprintf(a.json ? stderr : stdout, "// wrote %zu record(s) to %s\n", writes.size(), annot::PathForBuild(C.L.sha).c_str());
    return 0;
}

} // namespace sdkverb
