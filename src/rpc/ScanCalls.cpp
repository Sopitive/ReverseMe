// rpc/ScanCalls.cpp -- call sites of the NDR client entry points and of the RPC server registration APIs.
#include "rpc/Scan.h"
#include <set>

namespace rpcx {

namespace {
struct Site { uint32_t rva; std::string api; };

bool Interesting(const std::string& n) {
    static const std::set<std::string> k = { "NdrClientCall", "NdrClientCall2", "NdrClientCall3", "NdrClientCall4", "NdrAsyncClientCall", "NdrAsyncClientCall2",
        "Ndr64AsyncClientCall", "NdrDcomAsyncClientCall", "NdrpClientCall3",
        "NdrDllGetClassObject", "NdrDllRegisterProxy", "NdrDllUnregisterProxy", "RpcServerRegisterIf", "RpcServerRegisterIf2", "RpcServerRegisterIf3", "RpcServerRegisterIfEx",
        "RpcServerUseProtseqEpW", "RpcServerUseProtseqEpA", "RpcServerUseProtseqEpExW", "RpcServerUseProtseqEpExA",
        "RpcServerUseProtseqW", "RpcServerUseProtseqA", "RpcServerInterfaceGroupCreateW", "RpcServerInterfaceGroupCreateA", "RpcServerUseProtseqExW", "RpcBindingFromStringBindingW", "RpcBindingFromStringBindingA", "RpcStringBindingComposeW", "RpcStringBindingComposeA" };
    return k.count(n) != 0;
}

// every call of an interesting import in code: direct `call [iat]` and `call thunk` where thunk is `jmp [iat]`
void Collect(const Img& m, std::vector<Site>& out) {
    std::map<uint32_t, std::string> thunks;
    for (auto& s : m.pe.sections) {
        if (!(s.chars & 0x20000000u)) continue;
        for (uint32_t o = 0; o + 6 <= s.rawsize; ++o) {
            const uint8_t* p = m.at(s.vaddr + o, 6); if (!p) break;
            if (p[0] == 0xFF && p[1] == 0x25) {
                uint32_t slot = s.vaddr + o + 6 + (int32_t)wa::R32(p + 2); auto it = m.iat.find(slot);
                if (it != m.iat.end() && Interesting(it->second)) { thunks[s.vaddr + o] = it->second; if (o && m.u8(s.vaddr + o - 1) == 0x48) thunks[s.vaddr + o - 1] = it->second; }
            }
        }
    }
    for (auto& s : m.pe.sections) {
        if (!(s.chars & 0x20000000u)) continue;
        for (uint32_t o = 0; o + 6 <= s.rawsize; ++o) {
            const uint8_t* p = m.at(s.vaddr + o, 6); if (!p) break;
            if (p[0] == 0xFF && p[1] == 0x15) {
                uint32_t slot = s.vaddr + o + 6 + (int32_t)wa::R32(p + 2); auto it = m.iat.find(slot);
                if (it != m.iat.end() && Interesting(it->second)) out.push_back({ s.vaddr + o, it->second });
            } else if (p[0] == 0xE8) {
                uint32_t t = s.vaddr + o + 5 + (int32_t)wa::R32(p + 1); auto it = thunks.find(t);
                if (it != thunks.end()) out.push_back({ s.vaddr + o, it->second });
            }
        }
    }
}

// the RVA a `lea r64, [rip+disp]` into register `reg` (0..15) points at, searching the bytes just before `call`
bool LeaBefore(const Img& m, uint32_t call, uint32_t lo, int reg, uint32_t& target, uint32_t* at = nullptr) {
    for (uint32_t a = call; a-- > lo && call - a < 0x90;) {
        const uint8_t* p = m.at(a, 7); if (!p) continue;
        uint8_t rex = p[0]; if ((rex & 0xFA) != 0x48 || p[1] != 0x8D) continue;
        int r = ((p[2] >> 3) & 7) | ((rex & 4) ? 8 : 0); if ((p[2] & 0xC7) != 0x05 || r != reg) continue;
        target = a + 7 + (int32_t)wa::R32(p + 3); if (at) *at = a; return true;
    }
    return false;
}

// a constant loaded into the 32-bit register `reg` (2 = edx, 8 = r8d) just before `call`; xor reg,reg gives 0
bool ImmBefore(const Img& m, uint32_t call, uint32_t lo, int reg, uint32_t& v, uint32_t exclAt = 0) {
    for (uint32_t a = call; a-- > lo && call - a < 0x60;) {
        if (exclAt && a > exclAt && a < exclAt + 7) continue;                 // inside the 7-byte `lea` already identified: a misaligned decode
        const uint8_t* p = m.at(a, 6); if (!p) continue;
        if (reg == 2) {                                              // lea edx,[base+N] where base was zeroed by `xor base32, base32` earlier
            const uint8_t* q = p; int hi = 0; if (q[0] == 0x41) { hi = 8; ++q; }
            if (q[0] == 0x8D && ((q[1] & 0x38) == 0x10) && ((q[1] & 0xC0) == 0x40 || (q[1] & 0xC0) == 0x80) && (q[1] & 7) != 4) {
                int base = (q[1] & 7) + hi; bool z = false;
                for (uint32_t b = a; b-- > lo && a - b < 0x80 && !z;) {
                    const uint8_t* x = m.at(b, 3); if (!x) continue;
                    if (base < 8) z = (x[0] == 0x33 || x[0] == 0x31) && x[1] == (0xC0 | (base << 3) | base);
                    else z = x[0] == 0x45 && (x[1] == 0x33 || x[1] == 0x31) && x[2] == (0xC0 | ((base - 8) << 3) | (base - 8));
                }
                if (z) { v = (q[1] & 0xC0) == 0x40 ? q[2] : wa::R32(q + 2); return true; }
            }
        }
        if (reg < 8 && p[0] == 0xB8 + reg) { v = wa::R32(p + 1); return true; }
        if (reg >= 8 && p[0] == 0x41 && p[1] == 0xB8 + (reg - 8)) { v = wa::R32(p + 2); return true; }
        if (reg < 8 && (p[0] == 0x33 || p[0] == 0x31) && p[1] == (0xC0 | (reg << 3) | reg)) { v = 0; return true; }
    }
    return false;
}

// The interface a client call site talks to, found through the table it names (a MIDL_STUBLESS_PROXY_INFO or a MIDL_STUB_DESC).
// An interface structure the data scan did not take (or that has no InterpreterInfo of its own) is parsed or completed here.
int ClientIface(const Img& m, Result& r, uint32_t t, bool proxyInfo, std::string& how) {
    uint32_t sd = 0, ir = 0;
    if (proxyInfo) { for (size_t i = 0; i < r.ifaces.size(); ++i) if (r.ifaces[i].infoRva == t && t && !r.ifaces[i].serverLayout) return (int)i; if (!m.ptr(t, sd)) return -1; }
    else { sd = t; for (size_t i = 0; i < r.ifaces.size(); ++i) if (r.ifaces[i].stubDescRva == t && t && r.ifaces[i].kind != "server") return (int)i; }
    if (!m.ptr(sd, ir)) return -1;
    for (size_t i = 0; i < r.ifaces.size(); ++i) {
        Iface& f = r.ifaces[i]; if (f.rva != ir || f.kind == "com") continue;
        if (!f.infoRva && proxyInfo) { f.infoRva = t; f.serverLayout = false; f.kind = "client"; DecodeOne(m, f); how = " (interface completed from the call site)"; return (int)i; }
        if (!proxyInfo && f.kind == "client" && !f.infoRva) { f.stubDescRva = sd; return (int)i; }
        if (f.kind == "server") {                                   // the module also calls the interface it serves: a client view of its own
            Iface g = f; g.kind = "client"; g.serverLayout = false; g.procs.clear(); g.types.clear(); g.registeredAt.clear(); g.dispRva = 0; g.routinesRva = 0;
            g.infoRva = proxyInfo ? t : 0; g.stubDescRva = sd; if (proxyInfo) DecodeOne(m, g);
            g.notes.push_back("client-side view of an interface this module also serves"); r.ifaces.push_back(g); how = " (client view of a served interface)"; return (int)r.ifaces.size() - 1;
        }
        return (int)i;
    }
    Iface g; if (!ParseIface(m, ir, g)) return -1;
    g.kind = "client"; g.serverLayout = false; g.dispRva = 0; g.infoRva = proxyInfo ? t : 0; g.stubDescRva = sd;
    if (proxyInfo) DecodeOne(m, g);
    g.notes.push_back("recovered from a call site"); r.ifaces.push_back(g); how = " (interface structure found through the call site)"; return (int)r.ifaces.size() - 1;
}

// A procedure format string reached only through a call site (no offset table): decode it where it stands.
void AdHocProc(const Img& m, Iface& f, uint32_t sd, uint32_t procAddr, CallSite& c) {
    uint32_t types = 0; m.ptr(sd + 64, types);
    ProcCtx pc; pc.m = &m; pc.procFmt = procAddr; pc.typeFmt = types; pc.defs = &f.types; Proc p;
    if (!DecodeProc32(pc, 0, p)) return;
    for (auto& q : f.procs) if (q.opnum == p.opnum) { c.opnum = (int)p.opnum; return; }
    p.fmtOff = procAddr; f.procs.push_back(p); std::sort(f.procs.begin(), f.procs.end(), [](const Proc& a, const Proc& b) { return a.opnum < b.opnum; });
    f.nProcs = (uint32_t)f.procs.size(); f.countBasis = "procedures seen at call sites"; c.opnum = (int)p.opnum;
}

bool EndpointLike(const std::string& s) {
    if (s.size() < 3 || s.size() > 120) return false;
    if (wa::IEnds(s, ".cpp") || wa::IEnds(s, ".c") || wa::IEnds(s, ".h") || wa::IEnds(s, ".cxx")) return false;           // __FILE__
    for (char c : s) if (c == ' ' || c == '%' || c == ',' || c == ':' || c == '/' || c == '=' || c == '?') return false;
    return true;
}

// Every string literal a function loads with `lea reg,[rip+disp]`; a registering function names its protocol sequence and endpoint this way
// even when the RPC_ENDPOINT_TEMPLATE is built on the stack.
void InferEndpoints(const Img& m, Result& r, const std::set<uint32_t>& fns) {
    for (uint32_t fn : fns) {
        uint32_t end = 0; for (auto& f : m.funcs) if (f.begin == fn) { end = f.end; break; } if (!end || end - fn > 0x4000) continue;
        std::vector<std::string> protos, eps;
        for (uint32_t a = fn; a + 7 <= end; ++a) {
            const uint8_t* p = m.at(a, 7); if (!p) break;
            if ((p[0] & 0xFA) != 0x48 || p[1] != 0x8D || (p[2] & 0xC7) != 0x05) continue;
            uint32_t t = a + 7 + (int32_t)wa::R32(p + 3); std::string w = m.wstr(t, 130); if (w.empty()) w = m.cstr(t, 130); if (w.empty()) continue;
            if (w.compare(0, 2, "nc") == 0 && (w == "ncalrpc" || w.compare(0, 6, "ncacn_") == 0 || w.compare(0, 6, "ncadg_") == 0)) protos.push_back(w);
            else if (EndpointLike(w)) eps.push_back(w);
        }
        if (protos.empty()) continue;
        std::set<std::string> seen;
        for (auto& e : eps) {
            std::string t = protos[0] + ":" + e; bool dup = false; for (auto& x : r.strings) if (x.text == t) dup = true;
            if (!dup && seen.insert(e).second && e.size() >= 4) r.strings.push_back({ "endpoint-inferred", t, fn });
        }
    }
}
} // namespace

void FindCalls(const Img& m, Result& r) {
    std::vector<Site> sites; Collect(m, sites); std::set<uint32_t> regFns;
    for (auto& s : sites) {
        uint32_t fn = m.funcOf(s.rva), lo = fn ? fn : (s.rva > 0x90 ? s.rva - 0x90 : 0); uint32_t t1 = 0, t2 = 0, n = 0, t8 = 0;
        const std::string& a = s.api;
        if (wa::StartsWith(a, "Ndr") && !wa::StartsWith(a, "NdrDll")) {
            CallSite c; c.rva = s.rva; c.func = fn; c.api = a;
            bool proxyInfoForm = a == "NdrClientCall3" || a == "NdrClientCall4" || a == "Ndr64AsyncClientCall" || a == "NdrpClientCall3";
            std::string extra;
            if (proxyInfoForm) {
                uint32_t t1at = 0;
                if (LeaBefore(m, s.rva, lo, 1, t1, &t1at)) { c.argRva = t1; if (ImmBefore(m, s.rva, lo, 2, n, t1at)) c.opnum = (int)n; }
                int ix = t1 ? ClientIface(m, r, t1, true, extra) : -1;
                if (ix >= 0 && c.opnum >= 0 && r.ifaces[ix].nProcs && (uint32_t)c.opnum >= r.ifaces[ix].nProcs) { c.opnum = -1; extra += " (opnum out of the interface's range)"; }
                if (ix >= 0) { c.uuid = r.ifaces[ix].uuid; c.how = std::string(c.opnum >= 0 ? "proxy info + opnum" : "proxy info only") + extra; }
            } else if (LeaBefore(m, s.rva, lo, 1, t1)) {
                c.argRva = t1; LeaBefore(m, s.rva, lo, 2, t2);
                int ix = ClientIface(m, r, t1, false, extra);
                if (ix >= 0) {
                    Iface& f = r.ifaces[ix]; c.uuid = f.uuid; c.how = "stub descriptor" + extra;
                    if (f.procFmtRva && t2 >= f.procFmtRva) for (auto& p : f.procs) if (p.fmtOff == t2 - f.procFmtRva) { c.opnum = (int)p.opnum; c.procOff = p.fmtOff; c.how = "stub descriptor + proc format" + extra; break; }
                    if (c.opnum < 0 && t2) { AdHocProc(m, f, t1, t2, c); if (c.opnum >= 0) c.how = "stub descriptor + proc format (decoded at the call site)" + extra; }
                }
            }
            if (c.uuid.empty()) c.how = "interface not recovered";
            r.calls.push_back(c); r.usesRpc = true;
        } else if (a == "NdrDllGetClassObject" || a == "NdrDllRegisterProxy" || a == "NdrDllUnregisterProxy") {
            if (LeaBefore(m, s.rva, lo, a == "NdrDllGetClassObject" ? 9 : 2, t1)) AddProxyFileList(m, r, t1);
            r.usesRpc = true;
        } else if (wa::StartsWith(a, "RpcServerRegister") || wa::StartsWith(a, "RpcServerInterfaceGroup")) {
            if (fn) regFns.insert(fn);
            if (wa::StartsWith(a, "RpcServerRegister") && LeaBefore(m, s.rva, lo, 1, t1)) for (auto& f : r.ifaces) if (f.rva == t1 && f.kind == "server") f.registeredAt.push_back(fn ? fn : s.rva);
            r.usesRpc = true;
        } else if (wa::StartsWith(a, "RpcServerUseProtseq")) {
            if (fn) regFns.insert(fn);
            bool wide = a.back() == 'W' || a.find("ExW") != std::string::npos;
            if (a.find("Ep") != std::string::npos && LeaBefore(m, s.rva, lo, 1, t1) && LeaBefore(m, s.rva, lo, 8, t8)) {
                std::string ps = wide ? m.wstr(t1) : m.cstr(t1), ep = wide ? m.wstr(t8) : m.cstr(t8);
                if (!ps.empty() && !ep.empty()) r.strings.push_back({ "endpoint", ps + ":" + ep, fn ? fn : s.rva });
            } else if (LeaBefore(m, s.rva, lo, 1, t1)) { std::string ps = wide ? m.wstr(t1) : m.cstr(t1); if (!ps.empty()) r.strings.push_back({ "protseq", ps, fn ? fn : s.rva }); }
            r.usesRpc = true;
        }
    }
    InferEndpoints(m, r, regFns);
}

} // namespace rpcx
