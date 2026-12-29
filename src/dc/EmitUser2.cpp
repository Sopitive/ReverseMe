// dc/EmitUser2.cpp — resolving *(T *)addr / addresses against user layouts (CPrinter::uResolve).
#include "dc/EmitC.h"
#include "types/Db.h"

namespace dc {

void UserLinear(const EP& e, EP& x, int64_t& s);
void UserTerms(const EP& e, bool neg, std::vector<EP>& t, int64_t& k, bool& ok);
bool UserHasGlobal(const EP& e, uint32_t rva);

// the access/address inside struct sid at k (+ idx*scale), filling a.path / leaf / exact / inner
bool UserInStruct(const types::UserTypes& u, int sid, int64_t k, EP idx, int64_t scale, uint8_t size, bool fl,
                     bool address, CPrinter::UAcc& a) {
    uint32_t ssz = u.structs[sid].size;
    if (idx && scale == (int64_t)ssz && ssz) {   // base[i] (k inside one element)
        if (k < 0 || k >= (int64_t)ssz) return false;
        a.kind = 5; a.idx = idx;
        if (address && k == 0) { a.leaf = types::UTy{}; a.leaf.sid = sid; a.leaf.base = u.structs[sid].name; return true; }
        idx.reset();
    } else if (idx) {   // p->arr[i]
        std::string pre; types::UTy el; int64_t inner = 0;
        if (!types::UArrayAt(u, sid, k, (uint32_t)scale, pre, el, inner)) return false;
        a.kind = 1; a.idx = idx; a.path = pre;   // `path` holds the array; the element's part follows "[i]"
        if (el.isStructVal()) {
            if (address && inner == 0) { a.leaf = el; a.path += "[]"; return true; }
            types::UHit h = types::UResolve(u, el.sid, inner, size, fl, address);
            if (h.k != types::UHit::Exact && (address || h.k != types::UHit::Inside)) return false;
            a.path += "[]." + h.path; a.leaf = h.ty; a.exact = h.k == types::UHit::Exact; a.inner = h.inner;
            return true;
        }
        uint32_t es = u.sizeOf(el);
        a.path += "[]"; a.leaf = el;
        if (address) return inner == 0;
        a.exact = inner == 0 && size == es && fl == (el.bfloat && !el.isPtr()); a.inner = inner;
        return true;
    }
    if (address && k == 0 && a.kind != 5) return false;   // the pointer itself
    types::UHit h = types::UResolve(u, sid, k, address ? 0 : size, fl, address);
    if (h.k == types::UHit::Gap || h.k == types::UHit::Past) return false;
    if (address && h.k != types::UHit::Exact) return false;
    a.path = h.path; a.leaf = h.ty; a.exact = h.k == types::UHit::Exact; a.inner = h.inner;
    return true;
}

} // namespace dc
