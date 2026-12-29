#include "PpcDiscover.h"

namespace ppc {

namespace {

bool CodePtr(const Image& im, uint32_t va, uint32_t& rva) { return im.rvaOfVa(va, rva) && !(rva & 3) && im.isExec(rva); }

// MSVC FuncInfo (x86-style layout on Xenon): magic, maxState, pUnwindMap, nTryBlocks, pTryBlockMap, ...
void ParseCxx(const Image& im, EhInfo& e, uint32_t fi) {
    uint32_t magic, maxState, pUnwind, nTry, pTry;
    if (!im.u32(fi, magic) || (magic & ~3u) != 0x19930520u) return;
    if (!im.u32(fi + 4, maxState) || !im.u32(fi + 8, pUnwind) || !im.u32(fi + 12, nTry) || !im.u32(fi + 16, pTry)) return;
    if (maxState > 4096 || nTry > 1024) return;
    e.kind = EH_CXX; e.maxState = maxState;
    uint32_t um;
    if (im.rvaOfVa(pUnwind, um))
        for (uint32_t i = 0; i < maxState; i++) {
            uint32_t act, r;
            if (im.u32(um + i * 8 + 4, act) && act && CodePtr(im, act, r)) e.funclets.push_back(r);
        }
    uint32_t tm;
    if (nTry && im.rvaOfVa(pTry, tm))
        for (uint32_t i = 0; i < nTry; i++) {           // TryBlockMapEntry: low, high, catchHigh, nCatches, pHandlerArray
            uint32_t nc, ph, hr;
            if (!im.u32(tm + i * 20 + 12, nc) || !im.u32(tm + i * 20 + 16, ph) || nc > 256 || !im.rvaOfVa(ph, hr)) continue;
            for (uint32_t k = 0; k < nc; k++) {         // HandlerType: adjectives, pType, dispCatchObj, addressOfHandler
                uint32_t ah, r;
                if (im.u32(hr + k * 16 + 12, ah) && CodePtr(im, ah, r)) e.funclets.push_back(r);
            }
        }
}

// SEH scope table: count, then {begin, end, handler|filter, target}
void ParseScope(const Image& im, EhInfo& e, uint32_t st, const RtFn& f) {
    uint32_t n;
    if (!im.u32(st, n) || n == 0 || n > 256) return;
    std::vector<uint32_t> fl;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t b, en, h, t, rb, re, rh, rt;
        if (!im.u32(st + 4 + i * 16, b) || !im.u32(st + 8 + i * 16, en) || !im.u32(st + 12 + i * 16, h) || !im.u32(st + 16 + i * 16, t)) return;
        if (!CodePtr(im, b, rb) || !CodePtr(im, en, re) || rb < f.begin || re > f.end() + 4 || rb >= re) return;
        if (CodePtr(im, h, rh) && (rh < f.begin || rh >= f.end())) fl.push_back(rh);
        (void)rt; (void)t;
    }
    e.kind = EH_SEH; e.funclets = fl;
}

}  // namespace

void ParseEhRecords(Analysis& A) {
    const Image& im = *A.img;
    for (auto& f : im.pdata) {
        if (!f.eh || f.begin < 8) continue;
        EhInfo e; e.fn = f.begin;
        uint32_t h, d, r;
        if (!im.u32(f.begin - 8, e.handler) || !im.u32(f.begin - 4, d)) continue;
        h = e.handler;
        if (!CodePtr(im, h, r) || !im.rvaOfVa(d, e.data)) continue;
        ParseCxx(im, e, e.data);
        if (e.kind == EH_UNKNOWN) ParseScope(im, e, e.data, f);
        A.eh.push_back(e);
    }
}

}  // namespace ppc
