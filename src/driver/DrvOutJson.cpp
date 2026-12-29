// driver/OutJson.cpp -- machine-readable form of a driver Report.
#include "driver/Out.h"
#include "driver/Analyze.h"
#include "Names.h"
#include <cstdio>

namespace drv {

static std::string E(const std::string& s) {
    std::string o; char b[8];
    for (unsigned char c : s) { if (c == '"' || c == '\\') { o += '\\'; o += (char)c; } else if (c < 0x20) { snprintf(b, sizeof b, "\\u%04x", c); o += b; } else o += (char)c; }
    return o;
}
static std::string Q(const std::string& s) { return "\"" + E(s) + "\""; }
static std::string X(uint32_t v) { char b[24]; snprintf(b, sizeof b, "\"0x%X\"", v); return b; }
static std::string Fn(const Report& R, uint32_t v) {
    const rmnames::Provider& P = rmnames::For(R.module, R.path, R.imageBase); const rmnames::Entry* e = v ? P.find(v) : nullptr;
    return "{\"rva\":" + X(v) + ",\"name\":" + Q(e ? P.display(v) : "") + "}";
}

std::string ToJson(const Report& R, const Show& s) {
    std::string o = "{\"module\":" + Q(R.module) + ",\"kind\":" + Q(R.primaryKind) + ",\"kinds\":[";
    for (size_t i = 0; i < R.kinds.size(); ++i) o += (i ? "," : "") + Q(R.kinds[i]);
    o += "],\"entry\":" + Fn(R, R.entry) + ",\"gs_entry\":" + (R.gsEntry ? "true" : "false") + ",\"driver_entry\":" + Fn(R, R.realEntry) + ",\"cookie_init\":" + Fn(R, R.cookieInit);
    o += ",\"slots\":["; for (size_t i = 0; i < R.slots.size(); ++i) o += (i ? "," : "") + std::string("{\"field\":") + Q(R.slots[i].field) + ",\"handler\":" + Fn(R, R.slots[i].handler) + "}";
    o += "],\"dispatch\":["; for (size_t i = 0; i < R.dispatch.size(); ++i) { auto& d = R.dispatch[i];
        o += (i ? "," : "") + std::string("{\"mj\":") + std::to_string(d.mj) + ",\"name\":" + Q(d.mjName) + ",\"handler\":" + Fn(R, d.handler) + ",\"store\":" + X(d.insn) + ",\"in\":" + Fn(R, d.fn) + "}"; }
    o += "],\"names\":["; for (size_t i = 0; i < R.names.size(); ++i) { auto& n = R.names[i];
        o += (i ? "," : "") + std::string("{\"text\":") + Q(n.text) + ",\"kind\":" + Q(n.kind) + ",\"rva\":" + X(n.rva) + ",\"apis\":["; for (size_t k = 0; k < n.apis.size(); ++k) o += (k ? "," : "") + Q(n.apis[k]);
        o += "],\"functions\":["; for (size_t k = 0; k < n.fns.size(); ++k) o += (k ? "," : "") + X(n.fns[k]); o += "]}"; }
    o += "],\"ioctls\":["; for (size_t i = 0; i < R.ioctls.size(); ++i) { auto& t = R.ioctls[i];
        o += (i ? "," : "") + std::string("{\"code\":") + X(t.code) + ",\"device_type\":" + X(t.deviceType) + ",\"function\":" + X(t.function) + ",\"method\":" + std::to_string(t.method) + ",\"access\":" + std::to_string(t.access) +
             ",\"ctl_code\":" + Q(CtlCodeText(t.code)) + ",\"handler\":" + Fn(R, t.handler) + ",\"function_rva\":" + Fn(R, t.fn) + ",\"source\":" + Q(t.source) + ",\"callees\":[";
        for (size_t k = 0; k < t.callees.size(); ++k) o += (k ? "," : "") + Fn(R, t.callees[k]); o += "],\"imports\":["; for (size_t k = 0; k < t.imports.size(); ++k) o += (k ? "," : "") + Q(t.imports[k]); o += "]}"; }
    o += "],\"callbacks\":["; for (size_t i = 0; i < R.callbacks.size(); ++i) { auto& k = R.callbacks[i];
        o += (i ? "," : "") + std::string("{\"api\":") + Q(k.api) + ",\"role\":" + Q(k.role) + ",\"site\":" + X(k.site) + ",\"in\":" + Fn(R, k.fn) + ",\"target\":" + Fn(R, k.target) + ",\"resolved\":" + (k.candidate ? "false" : "true") + "}"; }
    o += "],\"filter\":{\"found\":" + std::string(R.filter.found ? "true" : "false") + ",\"registration\":" + X(R.filter.reg) + ",\"version\":" + std::to_string(R.filter.version) + ",\"operations\":[";
    for (size_t i = 0; i < R.filter.ops.size(); ++i) { auto& p = R.filter.ops[i]; o += (i ? "," : "") + std::string("{\"mj\":") + std::to_string(p.mj) + ",\"name\":" + Q(p.mjName) + ",\"pre\":" + Fn(R, p.pre) + ",\"post\":" + Fn(R, p.post) + "}"; }
    o += "],\"callbacks\":["; for (size_t i = 0; i < R.filter.callbacks.size(); ++i) o += (i ? "," : "") + std::string("{\"name\":") + Q(R.filter.callbacks[i].first) + ",\"handler\":" + Fn(R, R.filter.callbacks[i].second) + "}";
    o += "],\"contexts\":["; for (size_t i = 0; i < R.filter.ctxs.size(); ++i) { auto& c = R.filter.ctxs[i]; o += (i ? "," : "") + std::string("{\"type\":") + Q(c.typeName) + ",\"size\":" + std::to_string(c.size) + ",\"pool_tag\":" + X(c.poolTag) + "}"; }
    o += "]},\"kmdf\":{\"version\":" + Q(R.wdfTable ? std::to_string(R.wdfMajor) + "." + std::to_string(R.wdfMinor) : "") + ",\"function_table_variable\":" + X(R.wdfTable) + ",\"calls\":[";
    for (size_t i = 0; i < R.wdf.size(); ++i) o += (i ? "," : "") + std::string("{\"api\":") + Q(R.wdf[i].name) + ",\"index\":" + std::to_string(R.wdf[i].index) + ",\"site\":" + X(R.wdf[i].insn) + ",\"in\":" + X(R.wdf[i].fn) + "}";
    o += "]},\"imports\":["; for (size_t i = 0; i < R.imports.size(); ++i) o += (i ? "," : "") + std::string("{\"dll\":") + Q(R.imports[i].dll) + ",\"name\":" + Q(R.imports[i].name) + ",\"subsystem\":" + Q(Subsystem(R.imports[i].name)) + "}";
    o += "],\"notes\":["; for (size_t i = 0; i < R.notes.size(); ++i) o += (i ? "," : "") + Q(R.notes[i]);
    (void)s; return o + "]}";
}

} // namespace drv
