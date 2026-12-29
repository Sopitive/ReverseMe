#pragma once
// sdk/Xfer.h -- cross-binary name transfer. The same SDK is embedded in two binaries; one has names, the
// other does not. Functions are matched by structure (templ/Shape.h: mnemonics + operand kinds with registers
// renamed and constants / callees abstracted), anchored on the reflected class vtables both binaries carry,
// then extended along the call graph. Every match carries a tier and a similarity; names follow the matches.
#include "Verb.h"
#include "../templ/Shape.h"

namespace sdkverb {

struct XSide {
    Ctx* C = nullptr; libsig::Image im; std::vector<rmtempl::Fx> fx; std::vector<uint64_t> shapeConst; std::vector<std::vector<int>> calls;  // calls: callee function numbers in code order
    std::vector<uint64_t> strSet;                                       // hash of the referenced string set (0 = none)
};

inline uint64_t XH(uint64_t h, uint64_t v) { h ^= v + 0x9E3779B97F4A7C15ull + (h << 6) + (h >> 2); return h * 0x100000001B3ull; }

inline bool BuildSide(XSide& S, Ctx& C, const std::vector<uint8_t>& want) {
    const sdk::Input& I = C.L.in; S.C = &C; std::string err; if (!S.im.Load(C.L.path, err)) { std::cerr << "[ERROR] " << err << "\n"; return false; }
    rmtempl::Shaper sh; if (!sh.ok()) return false; size_t n = I.n();
    S.fx.assign(n, {}); S.shapeConst.assign(n, 0); S.calls.assign(n, {}); S.strSet.assign(n, 0);
    for (size_t f = 0; f < n; ++f) { if (!want[f]) continue;
        S.fx[f] = sh.Extract(S.im, I.fb[f], I.fe[f]); if (!S.fx[f].ok) continue;
        uint64_t h = S.fx[f].shape; for (int64_t c : S.fx[f].consts) h = XH(h, (uint64_t)c); S.shapeConst[f] = h;
        for (uint32_t c : S.fx[f].callees) { int t = I.fnStart(c); if (t >= 0) S.calls[f].push_back(t); }
        if (!I.strs[f].empty()) { uint64_t g = 7; for (uint32_t s : I.strs[f]) for (unsigned char ch : I.strText[s]) g = XH(g, ch); S.strSet[f] = g; } }
    return true;
}

// how alike two functions look, 0..1 (1 = identical shape and constants)
inline double Sim(const XSide& A, size_t a, const XSide& B, size_t b) {
    const rmtempl::Fx& x = A.fx[a]; const rmtempl::Fx& y = B.fx[b]; if (!x.ok || !y.ok) return 0;
    if (x.shape == y.shape) return x.consts == y.consts ? 1.0 : 0.92;
    double r = (double)std::min(x.ninsn, y.ninsn) / (double)std::max<uint32_t>(1, std::max(x.ninsn, y.ninsn));
    size_t cx = x.callees.size(), cy = y.callees.size(); double cc = 1.0 - (double)(cx > cy ? cx - cy : cy - cx) / (double)std::max<size_t>(1, std::max(cx, cy));
    std::set<int64_t> sx(x.consts.begin(), x.consts.end()), sy(y.consts.begin(), y.consts.end()); size_t both = 0; for (int64_t v : sx) if (sy.count(v)) ++both;
    double j = sx.empty() && sy.empty() ? 1.0 : (double)both / (double)std::max<size_t>(1, sx.size() + sy.size() - both);
    return 0.45 * r + 0.25 * cc + 0.30 * j;
}

} // namespace sdkverb
