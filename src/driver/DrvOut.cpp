// driver/Out.cpp -- the human-readable report of `driver <module>`.
#include "driver/Out.h"
#include "driver/Analyze.h"
#include "Names.h"
#include <algorithm>
#include <cstdio>

namespace drv {

std::string FnLabel(const Report& R, uint32_t rva) {
    char b[24]; snprintf(b, sizeof b, "+0x%X", rva);
    const rmnames::Provider& P = rmnames::For(R.module, R.path, R.imageBase);
    const rmnames::Entry* e = P.find(rva);
    return e ? P.display(rva) + " (" + b + ")" : std::string(b);
}

std::string CtlCodeText(uint32_t v) {
    static const char* const meth[] = { "METHOD_BUFFERED", "METHOD_IN_DIRECT", "METHOD_OUT_DIRECT", "METHOD_NEITHER" };
    static const char* const acc[] = { "FILE_ANY_ACCESS", "FILE_READ_ACCESS", "FILE_WRITE_ACCESS", "FILE_READ_ACCESS|FILE_WRITE_ACCESS" };
    char b[160]; snprintf(b, sizeof b, "CTL_CODE(0x%X, 0x%X, %s, %s)", v >> 16, (v >> 2) & 0xFFF, meth[v & 3], acc[(v >> 14) & 3]); return b;
}

static void Head(const char* t) { printf("\n%s\n", t); }

void Print(const Report& R, const Show& s) {
    printf("// driver %s: %s", R.module.c_str(), R.primaryKind.c_str());
    if (R.kinds.size() > 1) { printf("  (also:"); for (auto& k : R.kinds) if (k != R.primaryKind) printf(" %s", k.c_str()); printf(")"); }
    printf("\n");
    for (auto& n : R.notes) printf("// note: %s\n", n.c_str());
    if (s.all) {
        printf("%-24s %s", "entry point", FnLabel(R, R.entry).c_str());
        if (R.gsEntry) { printf("  [GsDriverEntry]"); if (R.cookieInit) printf("  cookie init %s", FnLabel(R, R.cookieInit).c_str()); printf("\n%-24s %s\n", "DriverEntry", FnLabel(R, R.realEntry).c_str()); } else printf("\n");
        for (auto& sl : R.slots) printf("%-24s %s\n", sl.field.c_str(), FnLabel(R, sl.handler).c_str());
        if (R.wdfTable) printf("%-24s version %u.%u, %u framework function slot(s) in the bind info, %zu call(s) named\n", "KMDF", R.wdfMajor, R.wdfMinor, R.wdfCount, R.wdf.size());
    }
    if (s.all || s.names) {
        Head("device and object names");
        if (R.names.empty()) printf("  (none found)\n");
        size_t hidden = 0;
        for (auto& n : R.names) { if (!s.names && (n.kind == "registry key" || n.kind == "path" || n.kind == "session path" || n.kind == "object type")) { ++hidden; continue; }
            printf("  %-14s %s", n.kind.c_str(), n.text.c_str()); if (!n.apis.empty()) { printf("   [used with"); for (auto& a : n.apis) printf(" %s", a.c_str()); printf("]"); }
            for (uint32_t f : n.fns) printf("  in %s", FnLabel(R, f).c_str()); printf("\n"); }
        if (hidden) printf("  (+ %zu registry key / path string(s); `--devices` lists every name)\n", hidden);
    }
    if (s.all || s.dispatch) {
        Head("DRIVER_OBJECT dispatch table (DriverEntry stores)");
        if (R.dispatch.empty()) printf("  (no MajorFunction[] store recognised%s)\n", R.primaryKind == "KMDF" || R.primaryKind == "minifilter" ? ": framework drivers register through the framework" : "");
        for (auto& d : R.dispatch) printf("  [%2d] %-44s -> %s\n", d.mj, d.mjName.c_str(), FnLabel(R, d.handler).c_str());
    }
    if (s.all || s.ioctls) {
        Head("IOCTLs");
        if (R.ioctls.empty()) printf("  (none recognised)\n");
        for (auto& i : R.ioctls) { printf("  0x%08X  %s\n      handler %s in %s [%s]", i.code, CtlCodeText(i.code).c_str(), FnLabel(R, i.handler).c_str(), FnLabel(R, i.fn).c_str(), i.source.c_str());
            for (uint32_t c : i.callees) printf("  calls %s", FnLabel(R, c).c_str()); for (auto& m : i.imports) printf("  uses %s", m.c_str()); printf("\n"); }
    }
    if (s.all || s.filter) {
        if (R.filter.found) {
            Head("minifilter registration");
            printf("  FLT_REGISTRATION at +0x%X  version %u.%02u  flags 0x%X\n", R.filter.reg, R.filter.version >> 8, R.filter.version & 0xFF, R.filter.flags);
            for (auto& c : R.filter.callbacks) printf("  %-34s %s\n", c.first.c_str(), FnLabel(R, c.second).c_str());
            for (auto& o : R.filter.ops) { printf("  %-44s", o.mjName.c_str()); if (o.pre) printf(" pre %s", FnLabel(R, o.pre).c_str()); if (o.post) printf(" post %s", FnLabel(R, o.post).c_str()); printf("\n"); }
            for (auto& c : R.filter.ctxs) printf("  context %-14s size %u pool tag 0x%08X\n", c.typeName.c_str(), c.size, c.poolTag);
        } else if (s.filter) printf("// no minifilter registration recovered\n");
    }
    if (s.all || s.callbacks) {
        Head("registered callbacks");
        std::vector<const Callback*> cb; for (auto& k : R.callbacks) if (k.api != "FltRegisterFilter") cb.push_back(&k);
        if (cb.empty()) printf("  (none)\n");
        std::vector<const Callback*> uniq; std::map<std::string, std::vector<uint32_t>> sites;
        for (auto k : cb) { std::string key = k->api + "|" + k->role + "|" + std::to_string(k->target); if (!sites.count(key)) uniq.push_back(k); if (k->site) sites[key].push_back(k->site); else sites[key]; }
        for (auto k : uniq) { printf("  %-34s %-34s", k->api.c_str(), k->role.c_str()); if (k->target) printf(" %s", FnLabel(R, k->target).c_str());
            auto& v = sites[k->api + "|" + k->role + "|" + std::to_string(k->target)]; for (size_t i = 0; i < v.size() && i < 4; ++i) printf("%s+0x%X", i ? ", " : "   call at ", v[i]); if (v.size() > 4) printf(", ... (%zu sites)", v.size()); printf("\n"); }
    }
    if ((s.all || s.wdf) && !R.wdf.empty()) {
        Head("KMDF framework calls (WdfFunctions[index])");
        std::map<std::string, std::vector<uint32_t>> by; for (auto& w : R.wdf) by[w.name].push_back(w.insn);
        for (auto& kv : by) printf("  %-52s %zu call(s), first at +0x%X\n", kv.first.c_str(), kv.second.size(), kv.second[0]);
    }
    if (s.all || s.imports) {
        Head("imports by kernel subsystem");
        std::map<std::string, std::vector<std::string>> g; for (auto& m : R.imports) g[Subsystem(m.name)].push_back(m.name);
        for (auto& kv : g) { printf("  %-34s %zu:", kv.first.c_str(), kv.second.size()); size_t n = 0; for (auto& x : kv.second) { if (!s.imports && ++n > 12) { printf(" ..."); break; } printf(" %s", x.c_str()); } printf("\n"); }
    }
}

} // namespace drv
