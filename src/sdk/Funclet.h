#pragma once
// sdk/Funclet.h -- compiler-generated EH funclets (catch$ / dtor$ / unwind$ / filt$ / fin$) and the EH handlers.
// A funclet is a separate code range (own .pdata entry) that only exists because of its PARENT function: its
// address is stored in the parent's unwind data (the C++ FuncInfo unwind map and try/catch handler arrays, or the
// scope table of __C_specific_handler). It belongs to the parent's owner (the game or an SDK), never to the CRT
// just because it sits next to CRT code. The functions named as a HANDLER by many unwind infos are the EH runtime.
#include "Input.h"
#include <set>

namespace sdk {

struct FuncletMap {
    std::vector<std::vector<int>> parents;             // by function number: functions whose unwind data names this one as a funclet
    std::map<uint32_t, uint32_t> handlerUse;           // handler function rva -> number of unwind infos that name it
    size_t entries = 0, funclets = 0, chained = 0;
};

inline bool RdU32(const Input& I, uint32_t rva, uint32_t& v) { return I.rd(rva, &v, 4); }

// the entry points of the funclets one unwind info's handler data names (FuncInfo or scope table)
inline void FuncletsOfHandlerData(const Input& I, uint32_t data, uint32_t fb, uint32_t fe, std::vector<uint32_t>& out) {
    uint32_t d0 = 0; if (!RdU32(I, data, d0)) return;
    uint32_t magic = 0;
    if (d0 > 0xFF && RdU32(I, d0, magic) && (magic & 0x1FFFFFFFu) >= 0x19930520u && (magic & 0x1FFFFFFFu) <= 0x19930522u) {   // C++ FuncInfo
        uint32_t w[10]; if (!I.rd(d0, w, 40)) return;
        uint32_t maxState = w[1], uw = w[2], nTry = w[3], tb = w[4];
        for (uint32_t i = 0; i < maxState && i < 4096 && uw; ++i) { uint32_t a[2]; if (!I.rd(uw + i * 8, a, 8)) break; if (a[1] && I.isCode(a[1])) out.push_back(a[1]); }
        for (uint32_t t = 0; t < nTry && t < 1024 && tb; ++t) { uint32_t e[5]; if (!I.rd(tb + t * 20, e, 20)) break;
            for (uint32_t h = 0; h < e[3] && h < 64 && e[4]; ++h) { uint32_t hh[5]; if (!I.rd(e[4] + h * 20, hh, 20)) break; if (hh[3] && I.isCode(hh[3])) out.push_back(hh[3]); } }
        return;
    }
    if (d0 >= 1 && d0 <= 255) {                                                                           // SEH scope table
        for (uint32_t i = 0; i < d0; ++i) { uint32_t e[4]; if (!I.rd(data + 4 + i * 16, e, 16)) break;
            if (e[0] >= e[1] || e[0] < fb || e[1] > fe + 0x10000) return;                               // not a scope table
            if (e[2] > 1 && I.isCode(e[2])) out.push_back(e[2]); }
    }
}

inline FuncletMap FindFunclets(const Input& I) {
    FuncletMap M; M.parents.assign(I.n(), {});
    if (!I.excRva || I.excSize < 12 || !I.rd) return M;
    size_t n = I.excSize / 12; std::vector<uint32_t> rf(n * 3); if (!I.rd(I.excRva, rf.data(), n * 12)) return M;
    std::vector<uint32_t> fl;
    for (size_t k = 0; k < n; ++k) { uint32_t b = rf[k * 3], e = rf[k * 3 + 1], u = rf[k * 3 + 2]; if (!b || b >= e) continue; ++M.entries;
        int pf = I.fnAt(b); if (pf < 0) continue;
        uint8_t h[4]; if (!I.rd(u & ~1u, h, 4)) continue; unsigned flags = h[0] >> 3, codes = h[2];
        uint32_t off = (u & ~1u) + 4 + ((codes + 1) & ~1u) * 2;
        if (flags & 4) { uint32_t c = 0; if (RdU32(I, off, c)) { int cf = I.fnAt(c); if (cf >= 0 && cf != pf && I.fnStart(b) == pf) { M.parents[(size_t)pf].push_back(cf); ++M.chained; } } continue; }
        if (!(flags & 3)) continue;
        uint32_t hd = 0; if (!RdU32(I, off, hd) || !I.isCode(hd)) continue; ++M.handlerUse[hd];
        fl.clear(); FuncletsOfHandlerData(I, off + 4, b, e, fl);
        for (uint32_t r : fl) { int f = I.fnStart(r); if (f < 0 || f == pf) continue; auto& v = M.parents[(size_t)f];
            if (std::find(v.begin(), v.end(), pf) == v.end()) v.push_back(pf); } }
    for (auto& v : M.parents) if (!v.empty()) ++M.funclets;
    return M;
}

// The function whose owner a funclet shares: follow parents (a catch$ may sit under a dtor$); -1 if f is no funclet or its
// parents disagree (a folded identical funclet shared by unrelated functions).
inline int FuncletRoot(const FuncletMap& M, size_t f, int depth = 0) {
    if (M.parents[f].empty()) return (int)f;
    if (depth > 8) return -2;
    int r = -3; for (int p : M.parents[f]) { int q = FuncletRoot(M, (size_t)p, depth + 1); if (q < 0) return -2; if (r == -3) r = q; else if (r != q) return -2; }
    return r;
}

// every non-funclet function that (transitively) owns f as a funclet; ICF folds identical funclets, so there can be several
inline void FuncletRoots(const FuncletMap& M, size_t f, std::set<int>& out, int depth = 0) {
    if (M.parents[f].empty() || depth > 8) { out.insert((int)f); return; }
    for (int p : M.parents[f]) FuncletRoots(M, (size_t)p, out, depth + 1);
}

} // namespace sdk
