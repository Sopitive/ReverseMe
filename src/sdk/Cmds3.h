#pragma once
// sdk/Cmds3.h -- classes / entry subcommands.
#include "Cmds2.h"
#include "Layout.h"

namespace sdkverb {

inline int CmdClasses(const Args& a, Ctx& C, const std::string& mod, const std::string& which) {
    if (C.classes.empty()) { std::cerr << "[ERROR] " << C.P().name << " has no reflection scan (only profiles with `reflect hkclass` recover classes)\n"; return 1; }
    auto obj = sdk::ObjNames(C.classes);
    if (!which.empty()) { bool any = false;
        for (auto& c : C.classes) if (c.name == which || (which.back() == '*' && c.name.compare(0, which.size() - 1, which, 0, which.size() - 1) == 0)) { printf("%s\n", sdk::Layout(c, obj).c_str()); any = true; }
        if (!any) { std::cerr << "[ERROR] no recovered class '" << which << "' (`sdk classes " << mod << " " << C.P().name << "` lists them)\n"; return 1; } return 0; }
    if (a.json) { printf("{\"module\":\"%s\",\"classes\":[", JsonEsc(mod).c_str());
        for (size_t i = 0; i < C.classes.size(); ++i) { auto& c = C.classes[i];
            printf("%s{\"name\":\"%s\",\"parent\":\"%s\",\"size\":%u,\"class_obj\":%u,\"vtable\":%u,\"typeinfo\":%u,\"members\":[", i ? "," : "", JsonEsc(c.name).c_str(), JsonEsc(c.parentName).c_str(), c.size, c.obj, c.vtable, c.tinfo);
            for (size_t k = 0; k < c.mem.size(); ++k) printf("%s{\"name\":\"%s\",\"offset\":%u,\"type\":\"%s\"}", k ? "," : "", JsonEsc(c.mem[k].name).c_str(), c.mem[k].offset, JsonEsc(sdk::MemberType(c.mem[k], obj)).c_str()); printf("]}"); }
        printf("]}\n"); return 0; }
    printf("// sdk classes %s %s: %zu reflected class(es); `sdk classes %s %s <Class>` prints one as a struct\n", mod.c_str(), C.P().name.c_str(), C.classes.size(), mod.c_str(), C.P().name.c_str());
    printf("//   %-40s %-28s %6s %4s  %-10s %s\n", "class", "parent", "size", "mem", "vtable", "initialiser");
    for (auto& c : C.classes) printf("  %-42s %-28s 0x%-4X %4zu  %-10s 0x%X\n", c.name.c_str(), c.parentName.c_str(), c.size, c.mem.size(), c.vtable ? ("0x" + [&] { char b[16]; snprintf(b, sizeof b, "%X", c.vtable); return std::string(b); }()).c_str() : "-", c.classFn);
    return 0;
}

inline int CmdEntry(const Args& a, Ctx& C, const std::string& mod) {
    const sdk::Input& I = C.L.in; sdk::Boundary B = sdk::ComputeBoundary(I, C.isMem);
    std::vector<sdk::FieldHit> attr = sdk::AttributeFields(I, C.classes, C.isMem);
    std::map<uint32_t, std::set<uint32_t>> gameCalls;                               // outside caller -> entry points it calls
    for (auto& e : B.entries) for (uint32_t c : e.callers) gameCalls[c].insert(e.fn);
    std::vector<std::pair<uint32_t, size_t>> gc; for (auto& kv : gameCalls) gc.push_back({ kv.first, kv.second.size() });
    std::stable_sort(gc.begin(), gc.end(), [](auto& x, auto& y) { return x.second > y.second; });
    auto cl = [&](size_t f) { return attr[f].cls >= 0 ? C.classes[(size_t)attr[f].cls].name + " (" + std::to_string(attr[f].hits) + "/" + std::to_string(attr[f].of) + " fields)" : std::string(); };
    size_t T = (size_t)(a.top > 0 ? a.top : 25);
    if (a.json) {
        printf("{\"module\":\"%s\",\"sdk\":\"%s\",\"members\":%zu,\"entry_points\":%zu,\"outside_callers\":%zu,\"callbacks\":%zu,\"entries\":[", JsonEsc(mod).c_str(), JsonEsc(C.P().name).c_str(), B.members, B.entries.size(), gameCalls.size(), B.callbacks.size());
        for (size_t i = 0; i < B.entries.size() && i < T; ++i) { auto& e = B.entries[i]; printf("%s{\"rva\":%u,\"name\":\"%s\",\"callers\":%zu,\"class\":\"%s\",\"caller_rvas\":[", i ? "," : "", I.fb[e.fn], JsonEsc(Disp(C, e.fn)).c_str(), e.callers.size(), JsonEsc(cl(e.fn)).c_str());
            for (size_t k = 0; k < e.callers.size() && k < 12; ++k) printf("%s%u", k ? "," : "", I.fb[e.callers[k]]); printf("]}"); }
        printf("],\"callbacks_out\":["); for (size_t i = 0; i < B.callbacks.size() && i < T; ++i) { auto& e = B.callbacks[i]; printf("%s{\"rva\":%u,\"name\":\"%s\",\"called_from_sdk\":%zu,\"in_degree\":%zu}", i ? "," : "", I.fb[e.fn], JsonEsc(Disp(C, e.fn)).c_str(), e.callers.size(), I.in[e.fn].size()); }
        printf("],\"outside_callers_top\":["); for (size_t i = 0; i < gc.size() && i < T; ++i) printf("%s{\"rva\":%u,\"name\":\"%s\",\"entry_points\":%zu}", i ? "," : "", I.fb[gc[i].first], JsonEsc(Disp(C, gc[i].first)).c_str(), gc[i].second); printf("]}\n"); return 0; }
    printf("// sdk entry %s %s: %zu member(s); %zu entry point(s) called from %zu outside function(s); %zu outside function(s) the SDK calls\n", mod.c_str(), C.P().name.c_str(), B.members, B.entries.size(), gameCalls.size(), B.callbacks.size());
    printf("\n== ENTRY POINTS: SDK functions with callers outside the SDK (most callers first) ==\n");
    for (size_t i = 0; i < B.entries.size() && i < T; ++i) { auto& e = B.entries[i]; printf("  0x%07X %6u b  %3zu caller(s)  %-34s %s\n", I.fb[e.fn], I.size(e.fn), e.callers.size(), Disp(C, e.fn).substr(0, 34).c_str(), cl(e.fn).c_str()); }
    printf("\n== OUTSIDE FUNCTIONS THAT CALL INTO THE SDK (the glue layer; most distinct entry points first) ==\n");
    for (size_t i = 0; i < gc.size() && i < T; ++i) printf("  0x%07X %6u b  %3zu entry point(s)  %s\n", I.fb[gc[i].first], I.size(gc[i].first), gc[i].second, Disp(C, gc[i].first).c_str());
    printf("\n== CALLBACKS / HOST SERVICES: outside functions the SDK calls (most SDK call sites first) ==\n");
    for (size_t i = 0; i < B.callbacks.size() && i < T; ++i) { auto& e = B.callbacks[i]; printf("  0x%07X %6u b  %3zu SDK caller(s)  %4zu total caller(s)  %s%s\n", I.fb[e.fn], I.size(e.fn), e.callers.size(), I.in[e.fn].size(), Disp(C, e.fn).c_str(), I.in[e.fn].size() >= 60 ? "   [shared utility]" : ""); }
    std::vector<sdk::Orchestrator> orc = sdk::FindOrchestrators(I, C.classes);
    if (!orc.empty()) { printf("\n== ORCHESTRATORS: vtable functions that call 2+ other virtuals of their own class (a class's step / update driver) ==\n");
        for (auto& o : orc) { printf("  0x%07X %6u b  %s slot %u calls slot(s)", I.fb[o.fn], I.size(o.fn), o.cls.c_str(), o.slot); for (unsigned s : o.calls) printf(" %u", s); printf("   %s\n", Disp(C, o.fn).c_str()); } }
    std::vector<sdk::Driver> dr = sdk::FindDrivers(I, C.classes, C.isMem);
    if (!dr.empty()) { printf("\n== DRIVERS: functions that load a pointer field and call virtuals of the class it points to (* = reaches an orchestrator) ==\n");
        std::map<std::string, int> shown;
        for (auto& d : dr) { std::string key = d.outer + "." + d.member + " -> " + d.inner; if (shown[key]++ >= 5) continue;
            printf("  %s0x%07X %6u b  %2zu caller(s)  %-44s slot(s)", d.viaOrchestrator ? "*" : " ", I.fb[d.fn], I.size(d.fn), I.in[d.fn].size(), key.c_str());
            for (unsigned s : d.slots) printf(" %u", s); printf("   %s\n", Disp(C, d.fn).c_str()); } }
    if (!C.classes.empty()) { printf("\n== MEMBERS THAT WORK ON A REFLECTED CLASS (touch >=3 of its fields at offsets few other classes share) ==\n");
        std::map<int, std::vector<std::pair<int, size_t>>> byCls; for (size_t f = 0; f < I.n(); ++f) if (attr[f].cls >= 0) byCls[attr[f].cls].push_back({ attr[f].hits, f });
        for (auto& kv : byCls) { auto& v = kv.second; std::sort(v.rbegin(), v.rend()); if (v.size() < 2) continue; printf("  %s (size 0x%X, %zu function(s)):", C.classes[(size_t)kv.first].name.c_str(), C.classes[(size_t)kv.first].size, v.size());
            for (size_t i = 0; i < v.size() && i < 4; ++i) printf(" 0x%X[%d]%s", I.fb[v[i].second], v[i].first, I.in[v[i].second].empty() ? "" : "*"); printf("\n"); }
        printf("  (a trailing * marks a function with direct callers; [n] = fields touched)\n"); }
    return 0;
}

} // namespace sdkverb
