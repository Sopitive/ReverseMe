// dc/EmitUser3.cpp — CPrinter::uResolve (which root, which index) and uText (the designator).
#include "dc/EmitC.h"
#include "types/Db.h"

namespace dc {

enum { P_UNARY = 14, P_POST = 15, P_PRIM = 16 };

void UserLinear(const EP& e, EP& x, int64_t& s);
void UserTerms(const EP& e, bool neg, std::vector<EP>& t, int64_t& k, bool& ok);
bool UserHasGlobal(const EP& e, uint32_t rva);
bool UserInStruct(const types::UserTypes& u, int sid, int64_t k, EP idx, int64_t scale, uint8_t size, bool fl,
                  bool address, CPrinter::UAcc& a);

bool CPrinter::uResolve(const EP& addr, uint8_t size, bool fl, bool address, UAcc& a) const {
    if (!tdb || !tdb->hasUser() || !addr) return false;
    const types::UserTypes& u = tdb->user()->t;
    a = UAcc{};
    // the TLS block pointer: *(T **)(__readgsqword(0x58) + index * 8)
    if (!address && size == 8 && !fl && tdb->userTls() >= 0 && addr->op == Op::Add) {
        for (int i = 0; i < 2; ++i) {
            const EP& g = addr->a[i];
            if (g->op == Op::Intrin && g->name == "__readgsqword" && g->a.size() == 1 && IsConst(g->a[0]) && g->a[0]->k == 0x58 &&
                UserHasGlobal(addr->a[1 - i], tdb->userTlsIndex())) {
                a.kind = 4; a.idx = addr->a[1 - i];
                a.leaf.sid = tdb->userSid(tdb->userTls()); a.leaf.ptr = 1; a.leaf.base = u.structs[a.leaf.sid].name;
                return true;
            }
        }
    }
    std::vector<EP> t; int64_t k = 0; bool ok = true;
    UserTerms(addr, false, t, k, ok);
    if (!ok || t.empty() || t.size() > 2) return false;
    for (size_t r = 0; r < t.size(); ++r) {
        EP idx; int64_t scale = 1;
        if (t.size() == 2) UserLinear(t[1 - r], idx, scale);
        EP root = UnwrapAddr32(t[r]);   // PPC: strip the ZExt8(Low4(p)) address masking off the root
        a = UAcc{};
        if (root->op == Op::Global) {   // inside a user-typed global
            uint32_t start = 0;
            const types::UTy* g = tdb->userGlobal((uint32_t)root->k, &start);
            if (!g) continue;
            int64_t off = (int64_t)root->k - start + k;
            a.kind = 2; a.global = start;
            if (g->isStructVal()) {
                if (idx && scale == (int64_t)u.structs[g->sid].size) continue;   // (&g)[i]: not a member
                if (UserInStruct(u, g->sid, off, idx, scale, size, fl, address, a)) { a.kind = 2; return true; }
                continue;
            }
            if (idx || off || address || size != u.sizeOf(*g)) continue;   // a scalar / pointer global, read whole
            a.leaf = *g; a.exact = fl == (g->bfloat && !g->isPtr());
            return true;
        }
        types::UTy p;
        if (!uPtr(root, p) || p.fnptr) continue;
        types::UTy pt = p; pt.ptr -= 1;
        a.base = root;
        if (pt.isStructVal()) {
            uint32_t ssz = u.structs[pt.sid].size;
            if (address && !idx && ssz && k % (int64_t)ssz == 0 && (k >= (int64_t)ssz || k < 0)) {   // p + n elements
                a.kind = 6; a.konst = k / (int64_t)ssz; a.leaf = pt; return true;
            }
            a.kind = 1;
            if (UserInStruct(u, pt.sid, k, idx, scale, size, fl, address, a)) return true;
            continue;
        }
        uint32_t es = u.sizeOf(pt);   // *p / p[i] of a scalar or pointer pointee
        if (!es || k % es || (idx && scale != (int64_t)es)) continue;
        a.kind = 3; a.idx = idx; a.konst = k / es; a.leaf = pt;
        if (address) { if (!idx && !k) continue; return true; }
        a.exact = size == es && fl == (pt.bfloat && !pt.isPtr());
        return true;
    }
    return false;
}

} // namespace dc
