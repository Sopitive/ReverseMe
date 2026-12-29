// dc/EmitUser4.cpp — printing user-typed accesses: designators, loads/stores, addresses, C types.
#include "dc/EmitC.h"
#include "types/Db.h"
#include <cstdlib>

namespace dc {

enum { P_ADD = 12, P_UNARY = 14, P_POST = 15, P_PRIM = 16 };

void UserLinear(const EP& e, EP& x, int64_t& s);

std::string CPrinter::uText(const UAcc& a, int& prec) {
    prec = P_POST;
    if (a.kind == 4) {   // the TLS block: `tls` (readable) / RM_TLS(index) (compilable; types.h defines it)
        if (!castArgs) { prec = P_PRIM; return "tls"; }
        EP x; int64_t s = 1; UserLinear(a.idx, x, s);
        return "RM_TLS(" + intExpr(s == 8 ? x : a.idx, 0) + ")";
    }
    if (a.kind == 3) {
        if (!a.idx && a.konst == 0) { prec = P_UNARY; return "*" + expr(a.base, P_UNARY); }
        std::string i = a.idx ? intExpr(a.idx, a.konst ? P_ADD + 1 : 0) : "";
        if (a.konst) i += (i.empty() ? "" : a.konst < 0 ? " - " : " + ") + std::to_string(i.empty() ? a.konst : std::llabs(a.konst));
        return expr(a.base, P_POST) + "[" + i + "]";
    }
    if (a.kind == 2 && a.path.empty()) {   // a scalar / pointer global, whole
        prec = P_PRIM; return dataName(a.global, (uint8_t)tdb->user()->t.sizeOf(a.leaf), a.leaf.bfloat && !a.leaf.isPtr());
    }
    std::string root = a.kind == 2 ? dataName(a.global, 0) : expr(a.base, P_POST);
    if (a.kind == 5) return root + "[" + intExpr(a.idx, 0) + "]" + (a.path.empty() ? "" : "." + a.path);
    std::string p = a.path;
    size_t q = p.find("[]");
    if (q != std::string::npos && a.idx) p.replace(q, 2, "[" + intExpr(a.idx, 0) + "]");
    return root + (a.kind == 2 ? "." : "->") + p;
}

static std::string SignedName(uint8_t size) { return size == 1 ? "char" : size == 2 ? "__int16" : size == 4 ? "int" : "__int64"; }

int CPrinter::userLoadSign(const EP& x) const {
    UAcc a;
    if (x->op != Op::Load || x->ty == Ty::Float || !uResolve(x->a[0], x->size, false, false, a) || !a.exact) return 0;
    if (a.leaf.isPtr() || a.leaf.sid >= 0 || a.leaf.bfloat || a.leaf.bsize != x->size) return 0;
    return a.leaf.bsigned ? 1 : 2;
}

bool CPrinter::userMemRef(const EP& addr, uint8_t size, bool fl, bool sgn, std::string& out, int& prec, bool sgnExplicit) {
    UAcc a;
    if (!uResolve(addr, size, fl, false, a)) return false;
    std::string d = uText(a, prec);
    if (a.exact) {   // the member itself; a cast only where the caller needs the other signedness
        out = d;
        bool isInt = !a.leaf.isPtr() && a.leaf.sid < 0 && !a.leaf.bfloat;
        bool leafSigned = isInt && a.leaf.bsigned && a.leaf.bsize == size;
        if (sgn && !fl && !leafSigned) { out = "(" + SignedName(size) + ")" + d; prec = P_UNARY; }
        else if (sgnExplicit && !sgn && !fl && leafSigned) { out = "(" + typeName(size, false, true) + ")" + d; prec = P_UNARY; }
        return true;
    }
    std::string t = memType(size, fl);
    if (sgn && !fl) t = SignedName(size);
    if (size == 16 && !fl) t = "_UOWORD";   // packed layouts: no alignment promise
    std::string at = a.kind == 3 && !a.idx && !a.konst ? expr(a.base, P_UNARY) : "&" + d;
    out = a.inner ? "*(" + t + " *)((char *)" + at + " + " + constant((uint64_t)a.inner, 8) + ")" : "*(" + t + " *)" + at;
    prec = P_UNARY;
    return true;
}

bool CPrinter::userAddr(const EP& e, std::string* out, int* prec) {
    UAcc a;
    if (!uResolve(e, 0, false, true, a)) return false;
    if (!out) return true;
    if (a.kind == 6 || a.kind == 3) {   // p + n / p + i: C pointer arithmetic in elements
        std::string s = expr(a.base, P_ADD);
        if (a.idx) s += " + " + intExpr(a.idx, P_ADD + 1);
        if (a.konst) s += (a.konst < 0 ? " - " : " + ") + std::to_string(std::llabs(a.konst));
        *out = s; *prec = P_ADD;
        return true;
    }
    int p = 0; std::string d = uText(a, p);
    *out = "&" + d; *prec = P_UNARY;
    return true;
}

std::string CPrinter::userPtrCType(const EP& e) const {
    types::UTy t;
    if (!uPtr(e, t)) return "";
    return tdb->userSpell(t);
}

// `types <m> set-local <fn> <vN> "<type>"`: the named variable takes the type (pointers through webCT,
// scalars as the declared type when the width agrees)
// `localname <m> <fn> <vN|aN> <name>`: rename a local/argument. Keyed by the decompiler's auto name, so it
// runs AFTER typeUserVars (which looks types up by that same auto name) -- renaming first would break that
// lookup. Covers webs (locals + register params) and escaped stack slots.
void CPrinter::nameUserVars() {
    if (!tdb->hasLocalNames()) return;
    for (auto& [w, wi] : webs) if (!wi.name.empty()) { std::string un = tdb->userLocalName(fn.rva, wi.name); if (!un.empty()) wi.name = un; }
    for (auto& sv : stackVars) if (!sv.name.empty()) { std::string un = tdb->userLocalName(fn.rva, sv.name); if (!un.empty()) sv.name = un; }
}

void CPrinter::typeUserVars(std::set<int>& fixed) {
    for (auto& [w, wi] : webs) {
        if (wi.name.empty() || wi.isParam) continue;
        const types::UTy* t = tdb->userLocal(fn.rva, wi.name);
        if (!t) continue;
        if (t->isPtr()) {
            if (!IsPtrSize(wi.width) || wi.isFloat) continue;
            webCT[w] = tdb->userSpell(*t);
            if (t->ptr == 1 && t->sid >= 0 && !t->fnptr) webTy[w] = tdb->userTid(t->sid);
            fixed.insert(w);
        } else if (t->sid < 0 && t->bsize == wi.width && t->bfloat == wi.isFloat) {
            wi.type = tdb->userSpell(*t); fixed.insert(w);
        }
    }
}

} // namespace dc
