// EmitBytesEh.cpp — unwind data of a function: which language handler it has, what that handler's
// data holds (C++ FuncInfo with its try/unwind/IP maps, SEH scope tables, /GS cookie words), the
// EH measurement behind `--bytes-eh`, and the data pieces a byte blob must carry with it.
#include "EmitBytes.h"
#include "dc/Image.h"
#include <capstone/capstone.h>
#include <algorithm>
#include <array>
#include <map>
#include <set>
#include <cstring>

namespace emitall {

namespace {

std::string HexS(uint32_t v) { char b[16]; snprintf(b, sizeof b, "%X", v); return b; }

struct UnwHdr {
    bool ok = false, chain = false, handler = false;
    uint8_t flags = 0, ncodes = 0;
    uint32_t after = 0;                 // first byte past the (even-padded) unwind codes
    uint32_t size() const { return after; }
};
UnwHdr ParseUnw(const dc::Image& im, uint32_t u) {
    UnwHdr h;
    if (u < 0x1000 || !im.valid(u, 8)) return h;
    uint8_t vf = im.u8(u);
    if ((vf & 7) != 1 && (vf & 7) != 2) return h;
    h.flags = vf >> 3; h.ncodes = im.u8(u + 2);
    h.after = u + 4 + ((h.ncodes + 1u) & ~1u) * 2;
    h.chain = (h.flags & 4) != 0;
    h.handler = (h.flags & 3) != 0 && !h.chain;
    h.ok = im.valid(h.after, h.chain ? 12 : h.handler ? 8 : 0);
    return h;
}

HandlerKind KindFromName(const std::string& n) {
    auto has = [&](const char* s) { return n.find(s) != std::string::npos; };
    if (has("GSHandlerCheck_SEH")) return HandlerKind::ScopeGs;
    if (has("GSHandlerCheck_EH4") || has("CxxFrameHandler4")) return HandlerKind::Unknown;
    if (has("GSHandlerCheck_EH")) return HandlerKind::FuncInfoGs;
    if (has("GSHandlerCheck")) return HandlerKind::Gs;
    if (has("C_specific_handler")) return HandlerKind::Scope;
    if (has("CxxFrameHandler")) return HandlerKind::FuncInfo;
    return HandlerKind::None;
}

} // namespace

bool IsFuncInfoAt(const dc::Image& im, uint32_t rva) {
    if (rva < 0x1000 || !im.valid(rva, 40)) return false;
    uint32_t m = im.u32(rva) & 0x1FFFFFFF;
    return m >= 0x19930520 && m <= 0x19930522;
}

EhScanner::EhScanner(const dc::Image& im, const Ctx& c) : im_(im), c_(c) {}

// What a language handler is. Order: a stored name, an import thunk (`jmp [__imp_X]`), then the
// calls its own body makes (a __GSHandlerCheck_SEH calls __C_specific_handler, a _EH one calls
// __CxxFrameHandler3, plain __GSHandlerCheck calls neither).
HandlerInfo EhScanner::handler(uint32_t h) {
    auto it = hcache_.find(h);
    if (it != hcache_.end()) return it->second;
    HandlerInfo hi;
    auto nameOf = [&](uint32_t r) -> std::string {
        auto n = c_.names.find(r);
        if (n != c_.names.end()) return n->second;
        auto e = im_.exports.find(r);
        if (e != im_.exports.end()) return e->second;
        if (im_.u8(r) == 0xFF && im_.u8(r + 1) == 0x25) {          // jmp [rip+slot]: the import's name
            auto s = im_.iat.find(r + 6 + (int32_t)im_.u32(r + 2));
            if (s != im_.iat.end()) return s->second;
        }
        return {};
    };
    std::string n = nameOf(h);
    HandlerKind k = KindFromName(n);
    if (k != HandlerKind::None) { hi.kind = k; hi.name = n; }
    else if (im_.isExec(h)) {
        csh cs;
        if (cs_open(CS_ARCH_X86, CS_MODE_64, &cs) == CS_ERR_OK) {
            cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON);
            cs_insn* ci = cs_malloc(cs);
            const uint8_t* p = im_.ptr(h); size_t left = std::min<size_t>(600, im_.img.size() - h);
            uint64_t addr = c_.base + h; bool seh = false, cxx = false, any = false, v4 = false;
            while (cs_disasm_iter(cs, &p, &left, &addr, ci)) {
                if (ci->id == X86_INS_RET || ci->id == X86_INS_INT3) break;
                if (ci->id == X86_INS_CALL && ci->detail->x86.op_count && ci->detail->x86.operands[0].type == X86_OP_IMM) {
                    any = true;
                    uint32_t t = (uint32_t)(ci->detail->x86.operands[0].imm - c_.base);
                    HandlerKind tk = KindFromName(nameOf(t));
                    if (tk == HandlerKind::Scope) seh = true;
                    if (tk == HandlerKind::FuncInfo) cxx = true;
                    if (nameOf(t).find("Handler4") != std::string::npos) v4 = true;
                }
                if (ci->id == X86_INS_JMP) break;
            }
            cs_free(ci, 1); cs_close(&cs);
            if (v4) hi.kind = HandlerKind::Unknown;
            else if (seh) hi.kind = HandlerKind::ScopeGs;
            else if (cxx) hi.kind = HandlerKind::FuncInfoGs;
            else if (any) hi.kind = HandlerKind::Gs;
        }
    }
    hcache_[h] = hi;
    return hi;
}

} // namespace emitall

namespace emitall {

namespace {

Fixup ImgFix(uint32_t off, uint32_t target, FixWhat w) {
    Fixup f; f.off = off; f.kind = FixKind::Imgrel32; f.target = target; f.what = w; return f;
}

// A data piece joins the plan unless it collides with another one (shared tables the linker folded
// show up as the same rva twice with one size; anything else is an error)
} // namespace

bool AddDataPiece(BytesPlan& plan, Piece p, std::string& err) {
    // byte index tables have no known length: they are cut at the next piece, and the longer of two copies wins
    auto it = plan.pieces.lower_bound(p.rva);
    if (it != plan.pieces.end() && it->first == p.rva) {
        Piece& e = it->second;
        if (e.size == p.size) return true;
        if (e.kind == "jumptable" && p.kind == "jumptable") { if (p.size > e.size) { e = std::move(p); } return true; }
        if (e.kind == "jumpbytes" && p.kind == "jumpbytes") {
            auto nx = std::next(it);
            e.size = std::max(e.size, nx != plan.pieces.end() ? std::min(p.size, nx->first - p.rva) : p.size);
            return true;
        }
        err = "data piece 0x" + HexS(p.rva) + " seen as " + e.kind + " (" + std::to_string(e.size) + " B) and as " + p.kind + " (" + std::to_string(p.size) + " B)"; return false;
    }
    if (it != plan.pieces.end() && it->first < p.rva + p.size) {
        if (p.kind == "jumptable" || p.kind == "jumpbytes") {   // adjacent tables: each ends where the next begins
            p.size = it->first - p.rva;
            p.fix.erase(std::remove_if(p.fix.begin(), p.fix.end(), [&](const Fixup& f) { return f.off >= p.size; }), p.fix.end());
        }
        else { err = "data piece 0x" + HexS(p.rva) + " overlaps 0x" + HexS(it->first); return false; }
    }
    if (it != plan.pieces.begin()) {
        auto pv = std::prev(it);
        if (pv->first + pv->second.size > p.rva) {
            if (pv->second.kind == "jumpbytes" || pv->second.kind == "jumptable") {
                Piece& e = pv->second; e.size = p.rva - e.rva;
                e.fix.erase(std::remove_if(e.fix.begin(), e.fix.end(), [&](const Fixup& f) { return f.off >= e.size; }), e.fix.end());
            }
            else { err = "data piece 0x" + HexS(p.rva) + " overlaps 0x" + HexS(pv->first); return false; }
        }
    }
    plan.pieces[p.rva] = std::move(p);
    return true;
}

Piece MakeDataPiece(uint32_t rva, uint32_t size, const char* kind, const char* sec) {
    Piece p; p.rva = rva; p.size = size; p.kind = kind; p.section = sec; p.sym = ".Lrmd_" + HexS(rva);
    return p;
}

// The FuncInfo of a __CxxFrameHandler and everything it points at (ehdata.h, x64: image-relative).
bool EhScanner::funcInfoPieces(uint32_t fi, BytesPlan& plan, std::vector<uint32_t>& entries, std::string& err) {
    if (plan.pieces.count(fi)) return true;
    if (!IsFuncInfoAt(im_, fi)) { err = "FuncInfo 0x" + HexS(fi) + " has no EH magic"; return false; }
    uint32_t maxState = im_.u32(fi + 4), unw = im_.u32(fi + 8), nTry = im_.u32(fi + 12), tryMap = im_.u32(fi + 16);
    uint32_t nIp = im_.u32(fi + 20), ipMap = im_.u32(fi + 24), esList = im_.u32(fi + 32);
    if (maxState > 100000 || nTry > 100000 || nIp > 1000000) { err = "FuncInfo 0x" + HexS(fi) + ": implausible counts"; return false; }
    Piece p = MakeDataPiece(fi, 40, "funcinfo", ".rdata");
    if (maxState) p.fix.push_back(ImgFix(8, unw, kEhTable));
    if (nTry) p.fix.push_back(ImgFix(16, tryMap, kEhTable));
    if (nIp) p.fix.push_back(ImgFix(24, ipMap, kEhTable));
    if (esList) p.fix.push_back(ImgFix(32, esList, kEhTable));
    if (!AddDataPiece(plan, std::move(p), err)) return false;
    if (maxState) {
        Piece u = MakeDataPiece(unw, maxState * 8, "unwindmap", ".rdata");
        for (uint32_t i = 0; i < maxState; ++i) if (uint32_t a = im_.u32(unw + i * 8 + 4)) { u.fix.push_back(ImgFix(i * 8 + 4, a, kEhTable)); entries.push_back(a); }
        if (!AddDataPiece(plan, std::move(u), err)) return false;
    }
    if (nTry) {
        Piece t = MakeDataPiece(tryMap, nTry * 20, "trymap", ".rdata");
        for (uint32_t i = 0; i < nTry; ++i) {
            uint32_t e = tryMap + i * 20, nc = im_.u32(e + 12), ha = im_.u32(e + 16);
            if (nc > 10000) { err = "try block with " + std::to_string(nc) + " handlers"; return false; }
            t.fix.push_back(ImgFix(i * 20 + 16, ha, kEhTable));
            Piece h = MakeDataPiece(ha, nc * 20, "handlers", ".rdata");
            for (uint32_t k = 0; k < nc; ++k) {
                uint32_t ty = im_.u32(ha + k * 20 + 4), code = im_.u32(ha + k * 20 + 12);
                if (ty) { h.fix.push_back(ImgFix(k * 20 + 4, ty, kEhTable)); plan.dataTargets[ty] = std::max<uint8_t>(plan.dataTargets[ty], 8); }
                if (code) { h.fix.push_back(ImgFix(k * 20 + 12, code, kEhTable)); entries.push_back(code); }
            }
            if (nc && !AddDataPiece(plan, std::move(h), err)) return false;
        }
        if (!AddDataPiece(plan, std::move(t), err)) return false;
    }
    if (nIp) {
        Piece m = MakeDataPiece(ipMap, nIp * 8, "ip2state", ".rdata");
        for (uint32_t i = 0; i < nIp; ++i) m.fix.push_back(ImgFix(i * 8, im_.u32(ipMap + i * 8), kEhTable));
        if (!AddDataPiece(plan, std::move(m), err)) return false;
    }
    if (esList) { err = "FuncInfo 0x" + HexS(fi) + " has an exception specification list"; return false; }
    return true;
}
} // namespace emitall

namespace emitall {

// SEH scope table at `at`: {count, count x {begin, end, handler|1, target|0}}. The fixups are relative to `at`.
bool EhScanner::scopeTablePiece(uint32_t at, uint32_t& size, std::vector<Fixup>& fix, std::vector<uint32_t>& entries) {
    uint32_t n = im_.u32(at);
    if (n == 0 || n > 10000 || !im_.valid(at, 4 + n * 16)) return false;
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t e = at + 4 + i * 16, b = im_.u32(e), en = im_.u32(e + 4), h = im_.u32(e + 8), t = im_.u32(e + 12);
        if (!im_.isExec(b) || en <= b || !im_.valid(en)) return false;
        fix.push_back(ImgFix(4 + i * 16, b, kUnwind)); fix.push_back(ImgFix(8 + i * 16, en, kUnwind)); fix.back().endRef = true;
        if (h >= 0x1000) { fix.push_back(ImgFix(12 + i * 16, h, kUnwind)); entries.push_back(h); }
        if (t) { fix.push_back(ImgFix(16 + i * 16, t, kUnwind)); entries.push_back(t); }
    }
    size = 4 + n * 16;
    return true;
}

bool EhScanner::unwindPieces(uint32_t u, BytesPlan& plan, std::vector<uint32_t>& entries, std::string& err) {
    if (plan.pieces.count(u)) return true;
    if (u & 1) { err = "indirect unwind info 0x" + HexS(u); return false; }
    UnwHdr h = ParseUnw(im_, u);
    if (!h.ok) { err = "unreadable unwind info 0x" + HexS(u); return false; }
    uint32_t sz = h.after - u;
    Piece p = MakeDataPiece(u, sz, "unwind", ".xdata");
    uint32_t parentUnwind = 0;
    if (h.chain) {
        p.size = sz + 12;
        p.fix.push_back(ImgFix(sz, im_.u32(h.after), kUnwind)); p.fix.push_back(ImgFix(sz + 4, im_.u32(h.after + 4), kUnwind)); p.fix.back().endRef = true;
        parentUnwind = im_.u32(h.after + 8);
        p.fix.push_back(ImgFix(sz + 8, parentUnwind, kUnwind));
    } else if (h.handler) {
        uint32_t hr = im_.u32(h.after), d = h.after + 4;
        plan.funcEntries.insert(hr);
        p.fix.push_back(ImgFix(sz, hr, kUnwind));
        HandlerInfo hi = handler(hr);
        HandlerKind k = hi.kind;
        if (k == HandlerKind::Unknown) {   // identity unknown: the data's shape decides, GS words are not guessed
            uint32_t d0 = im_.u32(d);
            if (IsFuncInfoAt(im_, d0)) k = HandlerKind::FuncInfo;
            else { uint32_t s = 0; std::vector<Fixup> tf; std::vector<uint32_t> te; if (scopeTablePiece(d, s, tf, te)) k = HandlerKind::Scope; }
            if (k == HandlerKind::Unknown) { err = "unknown language handler 0x" + HexS(hr) + " at unwind 0x" + HexS(u); return false; }
        }
        uint32_t extra = 0;
        if (k == HandlerKind::FuncInfo || k == HandlerKind::FuncInfoGs) {
            uint32_t fi = im_.u32(d);
            p.fix.push_back(ImgFix(sz + 4, fi, kUnwind));
            extra = 4 + (k == HandlerKind::FuncInfoGs ? 4 : 0);
            p.size = sz + 4 + extra;
            if (!funcInfoPieces(fi, plan, entries, err)) return false;
        } else if (k == HandlerKind::Scope || k == HandlerKind::ScopeGs) {
            uint32_t s = 0; std::vector<Fixup> tf;
            if (!scopeTablePiece(d, s, tf, entries)) { err = "scope table at 0x" + HexS(d) + " does not parse (unwind 0x" + HexS(u) + ")"; return false; }
            for (auto& f : tf) { f.off += sz + 4; p.fix.push_back(f); }
            p.size = sz + 4 + s + (k == HandlerKind::ScopeGs ? 4 : 0);
        } else {   // Gs: one cookie word
            p.size = sz + 4 + 4;
        }
    }
    if (!AddDataPiece(plan, std::move(p), err)) return false;
    return parentUnwind == 0 || unwindPieces(parentUnwind, plan, entries, err);
}

EhCount EhScanner::classify(uint32_t root) {
    auto cit = classCache_.find(root);
    if (cit != classCache_.end()) return cit->second;
    EhCount ec;
    for (auto& fr : im_.fragmentsOf(root)) {
        const dc::RuntimeFn* rf = im_.pdataAt(fr.first);
        if (!rf || !rf->unwind || (rf->unwind & 1)) continue;
        UnwHdr h = ParseUnw(im_, rf->unwind);
        if (!h.ok || !h.handler) continue;
        uint32_t hr = im_.u32(h.after), d = h.after + 4;
        HandlerKind k = handler(hr).kind;
        if (k == HandlerKind::Unknown) {
            if (IsFuncInfoAt(im_, im_.u32(d))) k = HandlerKind::FuncInfo;
            else { uint32_t s = 0; std::vector<Fixup> tf; std::vector<uint32_t> te; if (scopeTablePiece(d, s, tf, te)) k = HandlerKind::Scope; }
        }
        if (k == HandlerKind::Unknown) { ec.unknown = ec.handler = true; continue; }
        if (k == HandlerKind::Gs) { ec.gs = true; continue; }
        ec.handler = true;
        if (k == HandlerKind::FuncInfo || k == HandlerKind::FuncInfoGs) {
            uint32_t fi = im_.u32(d);
            ec.cxx = true; ec.gs |= k == HandlerKind::FuncInfoGs;
            if (!IsFuncInfoAt(im_, fi)) { ec.unknown = true; continue; }
            uint32_t ms = im_.u32(fi + 4), unw = im_.u32(fi + 8);
            if (im_.u32(fi + 12)) ec.cxxCatch = true;
            for (uint32_t i = 0; i < ms && i < 100000; ++i) if (im_.u32(unw + i * 8 + 4)) { ec.cxxCleanup = true; break; }
        } else {
            uint32_t n = im_.u32(d);
            ec.seh = true; ec.gs |= k == HandlerKind::ScopeGs;
            for (uint32_t i = 0; i < n && i < 10000; ++i) (im_.u32(d + 4 + i * 16 + 12) ? ec.sehExcept : ec.sehFinally) = true;
        }
    }
    classCache_[root] = ec;
    return ec;
}

} // namespace emitall

namespace emitall {

// The CRT language handlers of a static-CRT image (Halo Wars), told apart by what their users' unwind data holds and by
// who calls whom, so the link can bind the names cl writes into .xdata (__CxxFrameHandler3, __GSHandlerCheck_EH, ...) to
// the image's own copies. Names come from the store first; this is for an image whose handlers have none.
//   C++ (data = a FuncInfo rva): the one that calls another such handler is __GSHandlerCheck_EH, the callee
//   __CxxFrameHandler3. SEH (data = a scope table): the caller is __GSHandlerCheck_SEH, the callee __C_specific_handler.
//   /GS only (data = the GS word): a handler that calls the same helper as __GSHandlerCheck_EH (__GSHandlerCheckCommon).
std::map<std::string, uint32_t> IdentifyCrtHandlers(const dc::Image& im) {
    std::map<uint32_t, std::array<int, 3>> use;   // handler -> users whose data is FuncInfo / scope table / other
    for (const dc::RuntimeFn& rf : im.pdata) {
        UnwHdr h = ParseUnw(im, rf.unwind);
        if (!h.ok || !h.handler) continue;
        uint32_t H = im.u32(h.after), D = h.after + 4;
        if (!im.isExec(H) || !im.valid(D, 4)) continue;
        uint32_t d0 = im.u32(D);
        int k = 2;
        if (IsFuncInfoAt(im, d0)) k = 0;
        else if (d0 >= 1 && d0 <= 256 && im.valid(D + 4, 16) && im.isExec(im.u32(D + 4)) && im.u32(D + 8) > im.u32(D + 4)) k = 1;
        use[H][k]++;
    }
    auto calls = [&](uint32_t h) {   // direct call / jmp targets in the handler's first instructions
        std::vector<uint32_t> out;
        csh cs;
        if (cs_open(CS_ARCH_X86, CS_MODE_64, &cs) != CS_ERR_OK) return out;
        cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON);
        cs_insn* ci = cs_malloc(cs);
        const uint8_t* p = im.ptr(h); size_t left = std::min<size_t>(400, im.img.size() - h); uint64_t addr = im.base + h;
        for (int n = 0; n < 120 && cs_disasm_iter(cs, &p, &left, &addr, ci); ++n) {
            if (ci->id == X86_INS_RET || ci->id == X86_INS_INT3) break;
            bool cj = ci->id == X86_INS_CALL || ci->id == X86_INS_JMP;
            if (cj && ci->detail->x86.op_count == 1 && ci->detail->x86.operands[0].type == X86_OP_IMM) {
                uint32_t t = (uint32_t)(ci->detail->x86.operands[0].imm - im.base);
                if (t < h || t >= h + 400) out.push_back(t);   // not a branch inside the handler
            }
            if (ci->id == X86_INS_JMP && ci->detail->x86.op_count == 1 && ci->detail->x86.operands[0].type != X86_OP_IMM) break;
        }
        cs_free(ci, 1); cs_close(&cs);
        return out;
    };
    auto dom = [&](uint32_t h) { auto& u = use[h]; return u[0] >= u[1] && u[0] >= u[2] ? 0 : u[1] >= u[2] ? 1 : 2; };
    std::map<std::string, uint32_t> out;
    std::vector<uint32_t> cxx, seh, other;
    for (auto& [h, u] : use) (dom(h) == 0 ? cxx : dom(h) == 1 ? seh : other).push_back(h);
    auto pairUp = [&](const std::vector<uint32_t>& fam, const char* outer, const char* inner) {
        for (uint32_t h : fam) for (uint32_t t : calls(h))
            if (std::find(fam.begin(), fam.end(), t) != fam.end() && t != h) { out[outer] = h; out[inner] = t; return; }
        if (fam.size() == 1) out[inner] = fam[0];   // one handler of the family and it calls no other: the plain one
    };
    pairUp(cxx, "__GSHandlerCheck_EH", "__CxxFrameHandler3");
    pairUp(seh, "__GSHandlerCheck_SEH", "__C_specific_handler");
    std::set<uint32_t> common;   // what the GS-checking handlers call besides the plain handler (__GSHandlerCheckCommon)
    for (const char* g : { "__GSHandlerCheck_EH", "__GSHandlerCheck_SEH" })
        if (auto it = out.find(g); it != out.end()) for (uint32_t t : calls(it->second)) common.insert(t);
    for (const char* g : { "__CxxFrameHandler3", "__C_specific_handler" }) if (auto it = out.find(g); it != out.end()) common.erase(it->second);
    for (uint32_t h : other) {
        std::vector<uint32_t> c = calls(h);
        if (std::any_of(c.begin(), c.end(), [&](uint32_t t) { return common.count(t); })) { out["__GSHandlerCheck"] = h; break; }
    }
    // __GSHandlerCheck no function of the original names as its handler (cl picks it for a /GS frame with no other handler;
    // the rebuilt code may): the third caller of __GSHandlerCheckCommon besides the _EH and _SEH ones
    if (!out.count("__GSHandlerCheck") && common.size() == 1) {
        uint32_t cm = *common.begin();
        std::set<uint32_t> callers;
        for (auto& sec : im.secs) {
            if (!sec.exec()) continue;
            uint32_t end = sec.va + std::min(sec.vsize ? sec.vsize : sec.rawsize, sec.rawsize ? sec.rawsize : sec.vsize);
            for (uint32_t r = sec.va; r + 5 <= end; ++r)
                if (im.u8(r) == 0xE8 && r + 5 + (int32_t)im.u32(r + 1) == cm)
                    if (const dc::RuntimeFn* rf = im.pdataAt(r)) callers.insert(rf->root);
        }
        for (const char* g : { "__GSHandlerCheck_EH", "__GSHandlerCheck_SEH" }) if (auto it = out.find(g); it != out.end()) callers.erase(it->second);
        if (callers.size() == 1) out["__GSHandlerCheck"] = *callers.begin();
    }
    return out;
}

} // namespace emitall
