// rpc/Decode.cpp -- from an interface's MIDL_SERVER_INFO / MIDL_STUBLESS_PROXY_INFO to its decoded procedures.
#include "rpc/Scan.h"

namespace rpcx {

namespace {
struct Syn { bool present = false; uint32_t proc = 0, fmtOff = 0, type = 0; };

void ReadSyntaxes(const Img& m, Iface& f, Syn& s32, Syn& s64) {
    uint32_t info = f.infoRva; if (!info) return;
    uint32_t sd = 0, proc = 0, fo = 0, syn = 0; uint64_t cnt = 0;
    m.ptr(info, sd); f.stubDescRva = sd;
    if (f.serverLayout) { m.ptr(info + 8, f.routinesRva); m.ptr(info + 16, proc); m.ptr(info + 24, fo); cnt = m.u64(info + 48); m.ptr(info + 56, syn); }
    else                { m.ptr(info + 8, proc); m.ptr(info + 16, fo); cnt = m.u64(info + 32); m.ptr(info + 40, syn); }
    uint32_t types = 0; if (sd) { m.ptr(sd + 64, types); f.midlVersion = m.u32(sd + 88); f.ndrVersion = m.u32(sd + 76); }
    f.nSyntax = (uint32_t)cnt;
    if (cnt == 0 || cnt > 4 || !syn) { s32 = { proc != 0, proc, fo, types }; return; }
    for (uint32_t i = 0; i < cnt; ++i) {
        uint32_t e = syn + 80 * i; std::string g = m.guid(e); Syn s; s.present = true;
        uint32_t d = 0; m.ptr(e + 24, d); m.ptr(e + 32, s.proc); m.ptr(e + 40, s.fmtOff); m.ptr(e + 48, s.type);
        if (IsNdr32(g)) { s32 = s; if (!f.dispRva) f.dispRva = d; } else if (IsNdr64(g)) s64 = s;
    }
    if (!s32.present && proc) s32 = { true, proc, fo, types };
}

void RunDecode(const Img& m, Iface& f) {
    f.procs.clear(); f.types.clear();
    Syn s32, s64; ReadSyntaxes(m, f, s32, s64);
    f.hasNdr32 = s32.present; f.hasNdr64 = s64.present; f.ndr64Rva = s64.proc;
    f.procFmtRva = s32.proc; f.fmtOffRva = s32.fmtOff; f.typeFmtRva = s32.type;
    if (!s32.present) { f.notes.push_back(s64.present ? "NDR64-only interface: procedures are counted, not typed" : "no interpreter tables (hand-written or /Os stubs)"); }
    uint32_t n = f.nProcs;
    if (f.kind == "server" && f.dispRva) { n = m.u32(f.dispRva); f.countBasis = "RPC_DISPATCH_TABLE.DispatchTableCount"; }
    TypeDec td(m, s32.type, true, &f.types); ProcCtx c; c.td = &td; c.m = &m; c.procFmt = s32.proc; c.typeFmt = s32.type; c.objectIface = f.kind == "com"; c.defs = &f.types;
    bool run = f.kind == "client" || (f.kind == "com" && n == 0);
    if (run) f.countBasis = "format-offset table run validated by procedure numbers";
    if (n > 4096) { f.notes.push_back("implausible procedure count " + std::to_string(n)); n = 0; }
    for (uint32_t i = 0; s32.present && (run ? i < 2048 : i < n); ++i) {
        uint32_t fo = m.u16(s32.fmtOff + 2ull * i); Proc p; p.opnum = i; p.fmtOff = fo;
        if (!m.at(s32.fmtOff + 2ull * i, 2)) { if (run) break; p.undecodable = "format offset table truncated"; f.procs.push_back(p); continue; }
        // a COM interface lists only its own methods; the table pointer is biased by the inherited count, so the slots before it read
        // unrelated bytes. A real entry is recognised by its procedure number being its own slot.
        bool com = f.kind == "com";
        auto inherited = [&] { p.delegated = true; p.ok = true; p.name = "-"; p.undecodable = "inherited / unused slot (no format string)"; f.procs.push_back(p); };
        if (fo == 0xFFFF) { if (run) break; inherited(); continue; }
        if (com && (i < 3 || !LooksLikeProc32(c, fo) || !(m.u8(s32.proc + fo + 1) & 0x04) || m.u16(s32.proc + fo + 2 + ((m.u8(s32.proc + fo + 1) & 8) ? 4 : 0)) != i)) { inherited(); continue; }
        if (run && (!LooksLikeProc32(c, fo))) break;
        if (!DecodeProc32(c, fo, p)) { if (run) break; p.opnum = i; f.procs.push_back(p); continue; }
        if (run && p.opnum != i) break;
        if (p.opnum != i) f.notes.push_back(wa::Fmt("opnum %u: format string says procedure number %u", i, p.opnum));
        p.opnum = i;
        if (f.routinesRva) { m.ptr(f.routinesRva + 8ull * i, p.serverRva); }
        if (s64.present && s64.fmtOff) { uint32_t pr64 = 0; if (m.ptr(s64.fmtOff + 8ull * i, pr64)) CrossCheckNdr64(m, pr64, p); }
        f.procs.push_back(p);
    }
    f.nProcs = (uint32_t)f.procs.size();
}
} // namespace

void DecodeOne(const Img& m, Iface& f) { RunDecode(m, f); }

void DecodeInterfaces(const Img& m, Result& r) {
    for (auto& f : r.ifaces) RunDecode(m, f);
}

} // namespace rpcx
