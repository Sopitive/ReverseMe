// types/Extract.cpp — dc IR -> FnFacts (see Facts.h).
//
// Works on the final SSA form dc::Decompiler::analyze produces (expressions are
// propagated, calls are `Op::Call` nodes with resolved arguments). Every address
// expression is reduced to (term, delta) or (array-element term, delta):
//   p + 0x10                       -> (p, 0x10)
//   [p + 0x18] + 0x50              -> (Load(p,0x18), 0x50)
//   base + idx*0x490 + 0x28        -> (Elem(base, 0, 0x490), 0x28)
// Var nodes are followed to their single SSA definition; phis of the same value
// collapse, phis of `p` and `p + k` (pointer walks) become array elements of stride k,
// and phis of different pointers are recorded as Eq facts (same type).
#include "types/Facts.h"
#include "dc/Dc.h"
#include <map>
#include <set>
#include <tuple>
#include <numeric>

namespace types {
using namespace dc;

namespace {

struct Desc { int32_t term = -1; int64_t delta = 0; bool ok() const { return term >= 0; } };

struct X {
    Function& fn; FnFacts& F; const Image& im;
    std::vector<std::pair<int, int>> def;           // var -> (block, stmt) ; (-1,-1) live-in
    std::vector<int> paramOf;                       // var -> param slot, -1
    std::vector<int8_t> state;                      // var desc memo state: 0 new, 1 busy, 2 done
    std::vector<Desc> memo;
    std::map<std::tuple<int, uint32_t, int64_t, uint32_t>, uint32_t> termIdx;
    std::map<const Expr*, uint32_t> siteOf;
    std::set<std::tuple<uint32_t, int32_t, uint8_t, uint8_t, uint8_t>> accSeen;
    std::set<std::tuple<uint32_t, uint32_t, int32_t>> eqSeen;

    X(Function& f, FnFacts& o, const Image& i) : fn(f), F(o), im(i) {}

    uint32_t term(TK k, uint32_t a, int64_t b = 0, uint32_t c = 0) {
        auto key = std::make_tuple((int)k, a, b, c);
        auto it = termIdx.find(key); if (it != termIdx.end()) return it->second;
        Term t; t.k = k; t.a = a; t.b = b; t.c = c;
        F.terms.push_back(t);
        uint32_t i = (uint32_t)F.terms.size() - 1; termIdx[key] = i; return i;
    }

    void index() {
        def.assign(fn.vars.size(), { -1, -1 });
        for (size_t bi = 0; bi < fn.b.size(); ++bi) {
            auto& B = fn.b[bi]; if (B.dead) continue;
            for (size_t si = 0; si < B.st.size(); ++si) {
                auto& s = B.st[si];
                if (s.dst >= 0 && s.dst < (int)def.size()) def[s.dst] = { (int)bi, (int)si };
            }
        }
        paramOf.assign(fn.vars.size(), -1);
        for (size_t i = 0; i < fn.params.size(); ++i) {
            int v = fn.params[i].var; if (v >= 0 && v < (int)paramOf.size()) paramOf[v] = (int)i;
        }
        // live-in registers that still name a parameter slot after later narrowing
        static const int slotReg[4] = { RCX, RDX, R8, R9 };
        for (size_t v = 0; v < fn.vars.size(); ++v) {
            if (paramOf[v] >= 0 || fn.vars[v].version != 0) continue;
            const Loc& l = fn.locs[fn.vars[v].loc];
            for (int i = 0; i < 4 && i < (int)fn.params.size(); ++i)
                if (!fn.params[i].isFloat && l.kind == LocKind::Reg && l.idx == slotReg[i]) paramOf[v] = i;
                else if (fn.params[i].isFloat && l.kind == LocKind::Xmm && l.idx == i) paramOf[v] = i;
            if (paramOf[v] < 0 && l.kind == LocKind::Stack && l.idx >= 0x28 && (l.idx - 0x28) % 8 == 0) {
                int i = 4 + (int)((l.idx - 0x28) / 8); if (i < (int)fn.params.size()) paramOf[v] = i; }
        }
        state.assign(fn.vars.size(), 0); memo.assign(fn.vars.size(), Desc{});
    }

    const EP* defVal(int v) {
        if (v < 0 || v >= (int)def.size() || def[v].first < 0) return nullptr;
        auto& s = fn.b[def[v].first].st[def[v].second];
        if ((s.k == SK::Assign || s.k == SK::Call) && s.val) return &s.val;
        return nullptr;
    }
    const Stmt* defStmt(int v) { if (v < 0 || v >= (int)def.size() || def[v].first < 0) return nullptr; return &fn.b[def[v].first].st[def[v].second]; }
    bool isXmm(int v) { return v >= 0 && v < (int)fn.vars.size() && fn.locs[fn.vars[v].loc].kind == LocKind::Xmm; }

    // ---- array index stride: linear coefficient of one index leaf --------------
    bool lin(const EP& e, EP& leaf, int64_t& coef, int depth) {
        if (depth > 8) { leaf = e; coef = 1; return true; }
        uint64_t k;
        switch (e->op) {
        case Op::Mul:
            if (IsConst(e->a[1], &k)) { if (!lin(e->a[0], leaf, coef, depth + 1)) return false; coef *= (int64_t)k; return true; }
            if (IsConst(e->a[0], &k)) { if (!lin(e->a[1], leaf, coef, depth + 1)) return false; coef *= (int64_t)k; return true; }
            break;
        case Op::Shl:
            if (IsConst(e->a[1], &k) && k < 32) { if (!lin(e->a[0], leaf, coef, depth + 1)) return false; coef <<= k; return true; }
            break;
        case Op::Add: {
            EP l1, l2; int64_t c1, c2;
            if (lin(e->a[0], l1, c1, depth + 1) && lin(e->a[1], l2, c2, depth + 1) && ExprEq(l1, l2)) { leaf = l1; coef = c1 + c2; return true; }
            return false; }
        case Op::ZExt: case Op::SExt: case Op::Low: return lin(e->a[0], leaf, coef, depth + 1);
        case Op::Var: { const EP* d = defVal((int)e->k);
            if (d && ((*d)->op == Op::Mul || (*d)->op == Op::Shl || (*d)->op == Op::Add || (*d)->op == Op::ZExt || (*d)->op == Op::SExt)) {
                EP l; int64_t c; if (lin(*d, l, c, depth + 1)) { leaf = l; coef = c; return true; } }
            break; }
        default: break;
        }
        leaf = e; coef = 1; return true;
    }

    void flatten(const EP& e, std::vector<EP>& parts, int64_t& c, int depth) {
        uint64_t k;
        if (e->op == Op::Add && depth < 12) { flatten(e->a[0], parts, c, depth + 1); flatten(e->a[1], parts, c, depth + 1); return; }
        if (e->op == Op::Sub && IsConst(e->a[1], &k)) { flatten(e->a[0], parts, c, depth + 1); c -= (int64_t)k; return; }
        if (IsConst(e, &k)) { c += (int64_t)k; return; }
        if (e->op == Op::Var && depth < 12) {   // look through `v = a + b` (not through pointer loads/phis)
            const EP* d = defVal((int)e->k);
            if (d && ((*d)->op == Op::Add || ((*d)->op == Op::Sub && IsConst((*d)->a[1])))) { flatten(*d, parts, c, depth + 1); return; }
        }
        parts.push_back(e);
    }

    bool isTlsBase(const EP& e) {   // __readgsqword(0x58) + idx*8
        std::vector<EP> parts; int64_t c = 0; flatten(e, parts, c, 0);
        for (auto& p : parts) if (p->op == Op::Intrin && p->name == "__readgsqword" && p->a.size() == 1 && IsConst(p->a[0], nullptr) && p->a[0]->k == 0x58) return true;
        return false;
    }

    // ---- pointer value of an expression ------------------------------------------
    Desc desc(const EP& e, int depth = 0) {
        Desc r; if (!e || depth > 40) return r;
        switch (e->op) {
        case Op::Var: return varDesc((int)e->k, depth);
        case Op::Global: {
            uint32_t rva = (uint32_t)e->k;
            if (im.isExec(rva)) return r;
            r.term = (int32_t)term(TK::Global, rva); return r; }
        case Op::StackAddr: r.term = (int32_t)term(TK::Stack, 0, (int64_t)e->k); return r;
        case Op::Const: {
            uint64_t va = e->k; if (e->size != 8 || va < im.base || va - im.base >= im.sizeOfImage) return r;
            uint32_t rva = (uint32_t)(va - im.base); if (im.isExec(rva) || !im.sectionOf(rva)) return r;
            r.term = (int32_t)term(TK::Global, rva); return r; }
        case Op::Load: {
            if (e->size != 8) return r;
            if (isTlsBase(e->a[0])) { r.term = (int32_t)term(TK::Tls, 0); return r; }
            Desc a = addr(e->a[0], depth + 1); if (!a.ok()) return r;
            F.terms[a.term].use |= U_DEREF;
            r.term = (int32_t)term(TK::Load, (uint32_t)a.term, a.delta); return r; }
        case Op::Call: r.term = (int32_t)term(TK::CallRet, site(e)); return r;
        case Op::Add: case Op::Sub: return addr(e, depth + 1, /*needBase*/true);
        default: return r;
        }
    }

    // An address (or pointer arithmetic): one pointer base + constant + optional index*stride.
    Desc addr(const EP& e, int depth, bool needBase = true) {
        Desc r; if (depth > 40) return r;
        if (e->op != Op::Add && e->op != Op::Sub) return desc(e, depth + 1);
        std::vector<EP> parts; int64_t c = 0; flatten(e, parts, c, 0);
        Desc base; int nbase = 0; std::vector<EP> idx;
        for (auto& p : parts) {
            Desc d = desc(p, depth + 1);
            if (d.ok()) { base = d; ++nbase; } else idx.push_back(p);
        }
        if (nbase != 1) return r;
        if (idx.empty()) { r.term = base.term; r.delta = base.delta + c; return r; }
        int64_t stride = 0;
        for (auto& p : idx) { EP leaf; int64_t k = 1; if (!lin(p, leaf, k, 0)) k = 1; if (k < 0) k = -k; stride = stride ? std::gcd(stride, k) : k; }
        if (stride <= 0 || stride > 0x100000) stride = 1;
        int64_t within = c % stride; if (within < 0) within += stride;
        int64_t arrOff = base.delta + (c - within);
        F.terms[base.term].use |= U_DEREF;
        r.term = (int32_t)term(TK::Elem, (uint32_t)base.term, arrOff, (uint32_t)stride);
        r.delta = within;
        return r;
    }

    Desc varDesc(int v, int depth) {
        Desc r; if (v < 0 || v >= (int)state.size()) return r;
        if (state[v] == 2) return memo[v];
        if (state[v] == 1) return r;
        state[v] = 1;
        if (def[v].first < 0) {
            if (paramOf[v] >= 0) r.term = (int32_t)term(TK::Param, (uint32_t)paramOf[v]);
        } else {
            const Stmt& s = fn.b[def[v].first].st[def[v].second];
            if ((s.k == SK::Assign || s.k == SK::Call) && s.val) r = desc(s.val, depth + 1);
            else if (s.k == SK::Phi) r = phiDesc(v, s, depth);
        }
        state[v] = 2; memo[v] = r; return r;
    }

    Desc phiDesc(int v, const Stmt& s, int depth) {
        std::vector<Desc> ds; int64_t stride = 0;
        for (int a : s.phi) {
            if (a < 0) continue;
            // loop-carried pointer walk: a = v + k
            const EP* d = defVal(a);
            if (d) { std::vector<EP> parts; int64_t c = 0; flatten(*d, parts, c, 0);
                if (parts.size() == 1 && parts[0]->op == Op::Var && (int)parts[0]->k == v && c) { int64_t k = c < 0 ? -c : c; stride = stride ? std::gcd(stride, k) : k; continue; } }
            Desc x = varDesc(a, depth + 1);
            if (x.ok()) ds.push_back(x);
        }
        if (ds.empty()) return Desc{};
        Desc first = ds[0];
        for (size_t i = 1; i < ds.size(); ++i)
            if (ds[i].term != first.term || ds[i].delta != first.delta) eq((uint32_t)first.term, (uint32_t)ds[i].term, ds[i].delta - first.delta);
        if (stride > 0 && stride <= 0x100000) {
            F.terms[first.term].use |= U_DEREF;
            Desc r; r.term = (int32_t)term(TK::Elem, (uint32_t)first.term, first.delta, (uint32_t)stride); r.delta = 0; return r;
        }
        return first;
    }

    void eq(uint32_t a, uint32_t b, int64_t delta) {
        if (a == b && delta == 0) return;
        auto key = std::make_tuple(a, b, (int32_t)delta);
        if (!eqSeen.insert(key).second) return;
        F.eqs.push_back(Eq{ a, b, (int32_t)delta });
    }

    uint32_t site(const EP& e) {
        auto it = siteOf.find(e.get()); if (it != siteOf.end()) return it->second;
        Site s; s.target = (uint32_t)e->k; s.ip = e->ip ? im.vaToRva(e->ip) : 0; s.nargs = (uint8_t)std::min<size_t>(255, e->a.size() - 1);
        const EP& tgt = e->a[0];
        if (!s.target && tgt->op == Op::Load && tgt->a[0]->op == Op::Global && !e->name.empty()) s.import = (uint32_t)tgt->a[0]->k;
        else if (!s.target && tgt->op == Op::Load) {
            Desc d = addr(tgt->a[0], 0);
            if (d.ok() && F.terms[d.term].k == TK::Load) {
                const Term& vt = F.terms[d.term];
                s.vtTerm = (int32_t)vt.a; s.vtOff = (int32_t)vt.b; s.vslot = (int32_t)d.delta;
                F.terms[vt.a].use |= U_CALLED;
            }
        }
        if (s.target && !im.isExec(s.target)) s.target = 0;
        uint32_t i = (uint32_t)F.sites.size(); F.sites.push_back(s); siteOf[e.get()] = i;
        return i;
    }

    void access(const EP& addrE, uint8_t size, uint8_t kind, bool write) {
        Desc d = addr(addrE, 0);
        if (!d.ok() || d.delta < INT32_MIN || d.delta > INT32_MAX) return;
        F.terms[d.term].use |= U_DEREF;
        auto key = std::make_tuple((uint32_t)d.term, (int32_t)d.delta, size, kind, (uint8_t)write);
        if (!accSeen.insert(key).second) return;
        F.acc.push_back(Access{ (uint32_t)d.term, (int32_t)d.delta, size, kind, (uint8_t)write });
    }

    static uint8_t ctxOf(Op parent) {
        if (IsFloatOp(parent) && parent != Op::IToF && parent != Op::UToF) return K_FLOAT;
        switch (parent) {
        case Op::IToF: case Op::UToF: return K_INT;
        case Op::Mul: case Op::UDiv: case Op::SDiv: case Op::URem: case Op::SRem: case Op::Shl: case Op::Shr: case Op::Sar:
        case Op::And: case Op::Or: case Op::Xor: case Op::Slt: case Op::Sle: case Op::Sgt: case Op::Sge:
        case Op::Ult: case Op::Ule: case Op::Ugt: case Op::Uge: case Op::Neg: case Op::Not: return K_INT;
        case Op::SExt: return K_INT | K_SIGNED;
        case Op::ZExt: return K_INT;
        default: return 0;
        }
    }

    void markParamUse(const EP& e, Op parent) {
        if (e->op != Op::Var) return;
        int v = (int)e->k; if (v < 0 || v >= (int)paramOf.size() || paramOf[v] < 0 || def[v].first >= 0) return;
        uint8_t u = 0;
        switch (parent) {
        case Op::Mul: case Op::UDiv: case Op::SDiv: case Op::URem: case Op::SRem: case Op::Shl: case Op::Shr: case Op::Sar:
        case Op::And: case Op::Or: case Op::Xor: case Op::Low: case Op::IToF: case Op::UToF: case Op::Neg: case Op::Not: u = U_ARITH; break;
        case Op::Slt: case Op::Sle: case Op::Sgt: case Op::Sge: case Op::Ult: case Op::Ule: case Op::Ugt: case Op::Uge: u = U_CMPK; break;
        default: break;
        }
        if (u) F.terms[term(TK::Param, (uint32_t)paramOf[v])].use |= u;
    }

    // Walk an expression: record loads (with the kind their consumer implies), calls.
    void visit(const EP& e, uint8_t ctx, int depth = 0) {
        if (!e || depth > 64) return;
        switch (e->op) {
        case Op::Load: {
            uint8_t k = ctx; if (e->size == 16) k |= K_VEC;
            access(e->a[0], e->size, k, false);
            visitAddr(e->a[0], depth + 1);
            return; }
        case Op::Call: { callFacts(e, depth); return; }
        case Op::Eq: case Op::Ne: {   // comparison with a non-zero constant = integer use
            uint64_t k;
            for (int i = 0; i < 2; ++i) if (IsConst(e->a[1 - i], &k) && k != 0 && e->a[i]->op == Op::Var) markParamUseCmp(e->a[i]);
            break; }
        default: break;
        }
        uint8_t sub = ctxOf(e->op);
        for (auto& a : e->a) { markParamUse(a, e->op); visit(a, sub ? sub : (e->op == Op::Ite ? ctx : 0), depth + 1); }
    }
    void markParamUseCmp(const EP& e) {
        int v = (int)e->k; if (v < 0 || v >= (int)paramOf.size() || paramOf[v] < 0 || def[v].first >= 0) return;
        F.terms[term(TK::Param, (uint32_t)paramOf[v])].use |= U_CMPK;
    }
    void visitAddr(const EP& a, int depth) {
        // loads inside an address: the base chain is pointers (kind decided by the solver), indices are ints
        if (a->op == Op::Add || a->op == Op::Sub) { for (auto& x : a->a) visitAddr(x, depth + 1); return; }
        if (a->op == Op::Mul || a->op == Op::Shl) { visit(a, K_INT, depth + 1); return; }
        visit(a, 0, depth + 1);
    }

    void callFacts(const EP& e, int depth) {
        uint32_t si = site(e);
        const EP& tgt = e->a[0];
        if (tgt->op == Op::Load) visitAddr(tgt->a[0], depth + 1);
        for (size_t i = 1; i < e->a.size(); ++i) {
            const EP& a = e->a[i];
            uint8_t k = 0;
            if (a->op == Op::Var && isXmm((int)a->k)) k = a->size == 16 ? K_VEC : K_FLOAT;
            else if (IsFloatOp(a->op) || a->op == Op::FConst) k = K_FLOAT;
            visit(a, k, depth + 1);
            if (k & (K_FLOAT | K_VEC)) continue;
            Desc d = desc(a);
            { uint64_t cv; if (!d.ok() && i <= 4 && IsConst(a, &cv)) { F.cargs.push_back(CArg{ si, (uint8_t)(i - 1), cv }); continue; } }
            if (d.ok() && a->size == 8 && d.delta >= INT32_MIN && d.delta <= INT32_MAX) {
                F.terms[d.term].use |= U_PASSED;
                F.args.push_back(Arg{ si, (uint8_t)(i - 1), k, (uint32_t)d.term, (int32_t)d.delta });
            } else if (a->op == Op::Var) markParamUse(a, Op::Low /*passed as a narrow int*/ ), (void)0;
        }
    }

    void run() {
        for (auto& B : fn.b) {
            if (B.dead) continue;
            for (auto& s : B.st) {
                switch (s.k) {
                case SK::Assign: case SK::Call: {
                    if (!s.val) break;
                    uint8_t k = 0;
                    if (s.dst >= 0 && isXmm(s.dst)) k = s.val->size == 16 ? K_VEC : K_FLOAT;
                    visit(s.val, k);
                    if (s.val->op == Op::Var) markParamUse(s.val, Op::Var);
                    break; }
                case SK::Store: {
                    if (!s.addr || !s.val) break;
                    uint8_t k = 0;
                    const EP& v = s.val;
                    if ((v->op == Op::Var && isXmm((int)v->k)) || IsFloatOp(v->op) || v->op == Op::FConst) k = s.size == 16 ? K_VEC : K_FLOAT;
                    else if (s.size == 16) k = K_VEC;
                    Desc vd = (s.size == 8 && !k) ? desc(v) : Desc{};
                    if (vd.ok()) k |= K_PTR;
                    else if (v->op == Op::Const && s.size != 8) k |= K_INT;
                    access(s.addr, s.size, k, true);
                    visitAddr(s.addr, 0);
                    visit(v, k & (K_FLOAT | K_VEC));
                    if (vd.ok()) {
                        Desc ad = addr(s.addr, 0);
                        if (ad.ok() && ad.delta >= INT32_MIN && ad.delta <= INT32_MAX) {
                            uint32_t slot = term(TK::Load, (uint32_t)ad.term, ad.delta);
                            F.terms[vd.term].use |= U_STORED;
                            const Term& vt = F.terms[vd.term];
                            if (vt.k == TK::Global && vd.delta == 0) F.cst.push_back(CStore{ (uint32_t)ad.term, (int32_t)ad.delta, vt.a });
                            eq(slot, (uint32_t)vd.term, vd.delta);
                        }
                    }
                    break; }
                case SK::Phi: {
                    if (s.dst >= 0) varDesc(s.dst, 0);   // records Eq facts between merged pointers
                    break; }
                default: break;
                }
            }
            if (B.t.k == dc::TK::Br && B.t.cond) visit(B.t.cond, 0);
            if (B.t.k == dc::TK::Switch && B.t.idx) visit(B.t.idx, K_INT);
            if (B.t.k == dc::TK::Ret && B.t.retVal) {
                visit(B.t.retVal, 0);
                if (fn.retSize == 8 && !fn.retFloat) {
                    Desc d = desc(B.t.retVal);
                    if (d.ok() && d.delta >= INT32_MIN && d.delta <= INT32_MAX) { F.terms[d.term].use |= U_RETURNED; F.rets.push_back(Ret{ (uint32_t)d.term, (int32_t)d.delta }); }
                }
            }
            if ((B.t.k == dc::TK::Ret) && B.t.retXmm) visit(B.t.retXmm, K_FLOAT);
            if (B.t.k == dc::TK::IndirJmp || B.t.k == dc::TK::TailCall) { /* targets carry no type facts */ }
        }
    }
};

} // namespace

bool ExtractFacts(dc::Decompiler& d, uint32_t rva, FnFacts& out, std::string& err, dc::Summary* sum) {
    out = FnFacts{}; out.rva = rva;
    Function fn;
    if (!d.analyze(rva, fn, err, d.maxDepth)) return false;
    out.ok = 1;
    {   // the function's own summary (as dc's summary() would cache it)
        Summary s; s.known = true; s.params = fn.params; s.retSize = fn.retSize; s.retFloat = fn.retFloat;
        s.noReturn = fn.noReturn; s.clobbers = fn.clobberMask; s.variadic = fn.variadic;
        if (sum) *sum = s;
    }
    out.retSize = fn.retSize; out.retFloat = fn.retFloat; out.variadic = fn.variadic;
    out.ninsns = (uint32_t)fn.ninsns;
    for (auto& p : fn.params) { ParamKind k; k.size = p.size; k.isFloat = p.isFloat; out.params.push_back(k); }
    X x(fn, out, d.image());
    x.index();
    // every parameter gets a term (so "param i is never dereferenced" is visible)
    for (size_t i = 0; i < fn.params.size(); ++i) x.term(TK::Param, (uint32_t)i);
    x.run();
    return true;
}

} // namespace types
