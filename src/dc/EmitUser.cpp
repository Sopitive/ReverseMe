// dc/EmitUser.cpp — user-supplied types in the C printer (docs/TYPES.md "User-supplied types").
//
// The user's layouts are closed: an access that lands exactly on a declared member prints as that
// member (p->a.b[3].x), one inside a member as a cast of it (*(_WORD *)((char *)&p->x + 2)), and
// one in padding or past the end keeps the raw form through the still-typed pointer. Variable
// indexes print as array subscripts: base + i*sizeof(T) -> base[i], p + k + i*stride -> p->arr[i].
// Only printing changes; everything here is inert unless the DB carries user types.
#include "dc/EmitC.h"
#include "types/Db.h"

namespace dc {

enum { P_UNARY = 14, P_POST = 15, P_PRIM = 16 };   // EmitExpr.cpp precedences

// e == x * s (Mul / Shl by constants, x + x*c, sums of those over one x)
void UserLinear(const EP& e, EP& x, int64_t& s) {
    uint64_t c = 0;
    if ((e->op == Op::Mul) && (IsConst(e->a[1], &c) || IsConst(e->a[0], &c))) {
        const EP& o = IsConst(e->a[1]) ? e->a[0] : e->a[1];
        UserLinear(o, x, s); s *= (int64_t)c; return;
    }
    if (e->op == Op::Shl && IsConst(e->a[1], &c) && c < 32) { UserLinear(e->a[0], x, s); s <<= c; return; }
    if (e->op == Op::Add) {
        EP xa, xb; int64_t sa = 1, sb = 1;
        UserLinear(e->a[0], xa, sa); UserLinear(e->a[1], xb, sb);
        if (ExprEq(xa, xb)) { x = xa; s = sa + sb; return; }
    }
    x = e; s = 1;
}
// addr = sum of terms (constants folded into k); false when a term is not an Add/Sub operand
void UserTerms(const EP& e, bool neg, std::vector<EP>& t, int64_t& k, bool& ok) {
    uint64_t c = 0;
    if (IsConst(e, &c)) { k += neg ? -SignExt(c, e->size) : SignExt(c, e->size); return; }
    if (e->op == Op::Add) { UserTerms(e->a[0], neg, t, k, ok); UserTerms(e->a[1], neg, t, k, ok); return; }
    if (e->op == Op::Sub) { UserTerms(e->a[0], neg, t, k, ok); UserTerms(e->a[1], !neg, t, k, ok); return; }
    if (neg) ok = false;
    t.push_back(e);
}
bool UserHasGlobal(const EP& e, uint32_t rva) {
    if (!e) return false;
    if (e->op == Op::Global) return e->k == rva;
    for (auto& x : e->a) if (UserHasGlobal(x, rva)) return true;
    return false;
}

bool CPrinter::uPtr(const EP& e0, types::UTy& t) const {
    EP e = UnwrapAddr32(e0);   // PPC: a pointer base reaches here as ZExt8(Low4(p)); unwrap to the Var/Global
    if (!tdb || !tdb->hasUser() || !e || !IsPtrSize(e->size) || e->ty == Ty::Float) return false;   // 4-byte pointers on a 32-bit-address image
    const types::UTy* u = nullptr;
    switch (e->op) {
    case Op::Var: u = tdb->userParse(webCType((int)e->k)); break;
    case Op::Call:
        if (e->name.empty() && e->a[0]->op == Op::Global) u = tdb->userParse(dec.ptrTypeName(dec.typedRet((uint32_t)e->a[0]->k)));
        break;
    case Op::Load: {
        UAcc a;
        if (!uResolve(e->a[0], e->size, false, false, a) || !a.exact || !a.leaf.isPtr()) return false;   // load the pointer field at its own width
        t = a.leaf; return true;
    }
    case Op::Add: case Op::Sub: case Op::Global: {
        UAcc a;
        if (!uResolve(e, 0, false, true, a)) return false;
        t = a.leaf; t.ptr += 1; return true;
    }
    default: return false;
    }
    if (!u || !u->isPtr()) return false;
    t = *u; return true;
}

} // namespace dc
