// types/UserResolve.cpp — "what is at [struct + off]" over user types (printer, check, show).
#include "types/User.h"

namespace types {

static std::string Idx(const UMember& m, uint32_t i) {
    if (m.dims.size() == 2) return "[" + std::to_string(i / m.dims[1]) + "][" + std::to_string(i % m.dims[1]) + "]";
    if (m.dims.size() == 1) return "[" + std::to_string(i) + "]";
    return "";
}
static int Rank(const UHit& h) { return h.k == UHit::Exact ? 3 : h.k == UHit::Inside ? 2 : 1; }

// size 0 = an address query: any element start is exact.
UHit UResolve(const UserTypes& u, int sid, int64_t off, uint32_t size, bool fl, bool stop) {
    UHit best;
    if (sid < 0 || sid >= (int)u.structs.size()) return best;
    const UStruct& S = u.structs[sid];
    if (off < 0 || off >= (int64_t)S.size) { best.k = UHit::Past; return best; }
    for (auto& m : S.m) {
        if (off < m.off || off >= (int64_t)m.off + m.total()) continue;
        uint32_t es = m.elemSize ? m.elemSize : 1;
        uint32_t i = (uint32_t)((off - m.off) / es);
        int64_t rem = off - m.off - (int64_t)i * es;
        std::string here = m.anon >= 0 ? "" : m.name + Idx(m, i);
        UHit h;
        if (m.anon >= 0 || m.ty.isStructVal()) {
            int sub = m.anon >= 0 ? m.anon : m.ty.sid;
            if (stop && rem == 0 && m.anon < 0) {
                h.k = UHit::Exact; h.isStruct = true; h.ty = m.ty; h.path = here; h.leafOff = m.off + (int64_t)i * es; h.leafSize = es;
            } else {
                h = UResolve(u, sub, rem, size, fl, stop);
                if (h.k == UHit::Past) h.k = UHit::Gap;
                if (h.k != UHit::Gap) {
                    h.path = here + (here.empty() || h.path.empty() ? "" : ".") + h.path;
                    h.leafOff += m.off + (int64_t)i * es;
                }
                // a wide access at the start of a named struct member: a cast of the whole member
                if (m.anon < 0 && rem == 0 && size > 0 && h.k == UHit::Inside && h.inner == 0 && h.leafSize < size) {
                    h = UHit{}; h.k = UHit::Inside; h.isStruct = true; h.ty = m.ty; h.path = here;
                    h.leafOff = m.off + (int64_t)i * es; h.leafSize = es; h.inner = 0;
                }
            }
        } else {
            h.ty = m.ty; h.leafOff = m.off + (int64_t)i * es; h.leafSize = es; h.inner = rem; h.path = here;
            bool kindOk = size == 0 || fl == (m.ty.bfloat && !m.ty.isPtr());
            h.k = rem == 0 && (size == 0 || size == es) && kindOk ? UHit::Exact : UHit::Inside;
        }
        if (Rank(h) > Rank(best)) best = h;
        if (best.k == UHit::Exact) break;
    }
    return best;
}

bool UArrayAt(const UserTypes& u, int sid, int64_t off, uint32_t stride, std::string& path, UTy& elem, int64_t& inner) {
    if (sid < 0 || sid >= (int)u.structs.size() || stride == 0) return false;
    for (auto& m : u.structs[sid].m) {
        if (off < m.off || off >= (int64_t)m.off + m.total()) continue;
        if (m.dims.size() == 1 && m.elemSize == stride && off - m.off < stride) {
            path = m.name; elem = m.ty; inner = off - m.off; return true;
        }
        if ((m.anon >= 0 || m.ty.isStructVal()) && m.dims.empty()) {
            std::string sub;
            if (UArrayAt(u, m.anon >= 0 ? m.anon : m.ty.sid, off - m.off, stride, sub, elem, inner)) {
                path = (m.anon >= 0 ? "" : m.name + ".") + sub; return true;
            }
        }
    }
    return false;
}

} // namespace types
