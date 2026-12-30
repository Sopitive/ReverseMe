// rpc/ProcDec.cpp -- NDR32 procedure header and parameter list.
#include "rpc/ProcDec.h"

namespace rpcx {

static std::string HandleText(const Img& m, uint32_t p, uint8_t ht, size_t& adv, bool& ok) {
    ok = true; adv = 0;
    if (ht == 0) {
        uint8_t k = m.u8(p); uint16_t off = m.u16(p + 2);
        if (k == FC_BIND_PRIMITIVE) { adv = 4; return wa::Fmt("explicit handle_t @stack+0x%X", off); }
        if (k == FC_BIND_GENERIC)   { adv = 6; return wa::Fmt("explicit generic handle (routine #%u) @stack+0x%X", m.u8(p + 4), off); }
        if (k == FC_BIND_CONTEXT)   { adv = 6; return wa::Fmt("explicit context handle @stack+0x%X", off); }
        ok = false; return wa::Fmt("explicit handle of unknown kind 0x%02X", k);
    }
    switch (ht) {
        case FC_BIND_PRIMITIVE: return "implicit handle_t (stub descriptor)"; case FC_AUTO_HANDLE: return "auto_handle";
        case FC_CALLBACK_HANDLE: return "callback_handle"; case FC_BIND_GENERIC: return "implicit generic handle"; case FC_BIND_CONTEXT: return "implicit context handle";
        default: ok = false; return wa::Fmt("handle type 0x%02X", ht);
    }
}

bool LooksLikeProc32(const ProcCtx& c, uint32_t fmtOff) {
    const Img& m = *c.m; uint32_t p = c.procFmt + fmtOff; if (!m.at(p, 12)) return false;
    uint8_t ht = m.u8(p), oi = m.u8(p + 1); if (ht != 0 && (ht < FC_BIND_CONTEXT || ht > FC_CALLBACK_HANDLE)) return false;
    if (oi & 0x80) return false;                                           // the unused bit
    p += 2; if (oi & 0x08) p += 4;
    uint16_t stack = m.u16(p + 2); if ((oi & 4) && stack < 8) return false;               // an object procedure at least passes `this`
    return stack < 0x2000 && (stack % 8) == 0;
}

bool DecodeProc32(const ProcCtx& c, uint32_t fmtOff, Proc& pr) {
    const Img& m = *c.m; uint32_t p = c.procFmt + fmtOff; pr.fmtOff = fmtOff;
    if (!m.at(p, 8)) { pr.undecodable = "procedure format offset is outside the image"; return false; }
    uint8_t ht = m.u8(p), oi = m.u8(p + 1); pr.oiFlags = oi; p += 2;
    if (oi & 0x08) { pr.rpcFlags = m.u32(p); p += 4; }
    pr.opnum = m.u16(p); pr.stackSize = m.u16(p + 2); p += 4;
    pr.isObject = (oi & 0x04) != 0;
    if (pr.isObject) pr.handle = "this (object interface)";
    else { size_t adv; bool ok; pr.handle = HandleText(m, p, ht, adv, ok); p += (uint32_t)adv; if (!ok) { pr.undecodable = pr.handle; return false; } }
    if (!m.at(p, 6)) { pr.undecodable = "truncated Oif header"; return false; }
    uint8_t opt = m.u8(p + 4), np = m.u8(p + 5); p += 6;
    pr.hasReturn = (opt & 0x04) != 0; pr.hasPipes = (opt & 0x08) != 0; pr.async = (opt & 0xA0) != 0;
    pr.newCorr = c.newCorrHint;
    if (opt & 0x40) { uint8_t es = m.u8(p); if (es < 2 || es > 32) { pr.undecodable = "bad extension size"; return false; } pr.newCorr = (m.u8(p + 1) & 1) != 0; p += es; }
    TypeDec local(m, c.typeFmt, pr.newCorr, c.defs); TypeDec& td = c.td ? *c.td : local; td.begin(pr.newCorr);
    int idx = 0; uint32_t q = p;
    for (int i = 0; i < np; ++i, q += 6) {
        if (!m.at(q, 6)) { pr.undecodable = "truncated parameter list"; return false; }
        uint16_t at = m.u16(q); bool ret = (at & 0x20) != 0;
        td.paramStack[m.u16(q + 2)] = ret ? "ret" : wa::Fmt("a%d", ++idx);
    }
    for (int i = 0; i < np; ++i) {
        q = p + 6u * i; uint16_t at = m.u16(q); Param pa; pa.flags = at; pa.stackOff = m.u16(q + 2); pa.isRet = (at & 0x20) != 0; pa.base = (at & 0x40) != 0;
        std::vector<std::string> a;
        if (at & 8) a.push_back("in"); if (at & 0x10) a.push_back("out"); if (pa.isRet) a.push_back("retval");
        if (at & 4) a.push_back("pipe");
        TypeOut t;
        if (pa.base) { uint8_t b = m.u8(q + 4); const char* n = BaseName(b); if (n) t.text = n; else if (b == FC_BIND_PRIMITIVE) t.text = "handle_t"; else { t.bad = true; t.text = "void"; t.why = wa::Fmt("basetype 0x%02X", b); }
            if ((at & 0x100) && !t.bad) t.text += "*"; }
        else {
            pa.typeOff = m.u16(q + 4); t = td.decode(pa.typeOff);
            if ((at & 0x100) || t.arr) t.text += "*";
        }
        for (auto& x : t.attrs) a.push_back(x);
        pa.type = t.text; pa.attrs = wa::Join(a, ", "); pa.undecoded = t.bad; pa.note = t.why; pr.params.push_back(pa);
    }
    uint32_t need = 0; for (auto& pa : pr.params) need = std::max(need, pa.stackOff + 8);
    if (!pr.params.empty() && need != pr.stackSize && !pr.undecodable.size()) pr.handle += wa::Fmt("  [stack size 0x%X != last slot end 0x%X]", pr.stackSize, need);
    if (pr.nUndecoded() && pr.undecodable.empty()) pr.undecodable = wa::Fmt("%d parameter(s) not fully decoded", pr.nUndecoded());
    pr.ok = true; return true;
}

} // namespace rpcx
