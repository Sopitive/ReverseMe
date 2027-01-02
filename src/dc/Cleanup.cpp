// dc/Cleanup.cpp — idiom removal and variable narrowing.
//
//  * /GS cookie: the cookie store and the __security_check_cookie(cookie ^ rsp)
//    call are compiler plumbing; Hex-Rays hides both, so do we.
//  * Narrowing: a variable whose every use reads only its low n bytes (and the
//    phi web it belongs to agrees) becomes an n-byte variable; the partial
//    register merges that defined it collapse to plain n-byte values.
#include "dc/Passes.h"
#include <algorithm>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <numeric>

namespace dc {

static bool HasCookie(const EP& e) {
    if (!e) return false;
    if (e->op == Op::Intrin && e->name == "__cookie") return true;
    for (auto& k : e->a) if (HasCookie(k)) return true;
    return false;
}

void RemoveCookie(Function& fn) {
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) {
            // callee-saved register spill (its incoming value means nothing to this function)
            if (s.k == SK::Store && s.val && s.val->op == Op::Var && fn.vars[(int)s.val->k].version == 0) {
                const Loc& l = fn.locs[fn.vars[(int)s.val->k].loc];
                if ((l.kind == LocKind::Reg && (l.idx == RBX || l.idx == RBP || (!fn.sysv && (l.idx == RSI || l.idx == RDI)) || l.idx >= R12)) ||
                    (l.kind == LocKind::Xmm && !fn.sysv && l.idx >= 6 && l.idx < 16)) { s.k = SK::Nop; s.val = s.addr = nullptr; continue; }
            }
            if (s.k == SK::Store && HasCookie(s.val)) { s.k = SK::Nop; s.val = s.addr = nullptr; continue; }
            if (s.k == SK::Call && s.val && s.val->op == Op::Call && s.val->a.size() == 2 && HasCookie(s.val->a[1]) && s.dst < 0) {
                s.k = SK::Nop; s.val = nullptr; s.defs.clear(); continue;
            }
            if (HasCookie(s.val) || HasCookie(s.addr)) {
                // anything else that still reads the cookie (it is left in rax, `xor al, al` merges into it):
                // inert, Undef, not 0, so a path that returns with the cookie still in rax doesn't make a void
                // function return a value
                auto inert = [](EP& e) { e = Subst(e, [](const EP& x) -> EP {
                    return x->op == Op::Intrin && x->name == "__cookie" ? UndefE(x->size) : nullptr; }); };
                if (s.val) inert(s.val);
                if (s.addr) inert(s.addr);
            }
        }
        ForEachExpr(B.t, [](EP& e) { if (HasCookie(e)) e = Subst(e, [](const EP& x) -> EP {
            return x->op == Op::Intrin && x->name == "__cookie" ? UndefE(x->size) : nullptr; }); });
    }
}

namespace {
int Find(std::vector<int>& p, int x) { while (p[x] != x) { p[x] = p[p[x]]; x = p[x]; } return x; }
}

// `xorps xmm0, [__xmm@80000000...]` negates all four lanes; the lifter keeps it a vector op so a later
// shuffle sees every lane. When the result's web (through phis) is only ever read in lane 0, it is the
// scalar `-x` (fabs for an andps abs mask), and x itself is then only read in lane 0 (float parameters).
void NarrowSignMasks(Function& fn) {
    size_t n = fn.vars.size();
    std::vector<int> parent(n); std::iota(parent.begin(), parent.end(), 0);
    std::vector<uint8_t> demand(n, 0);
    std::function<void(const EP&, uint8_t)> scan = [&](const EP& e, uint8_t ctx) {
        if (e->op == Op::Var) { demand[e->k] = std::max<uint8_t>(demand[e->k], ctx ? ctx : 16); return; }
        if (e->op == Op::Low && (e->size == 4 || e->size == 8)) { scan(e->a[0], e->size); return; }
        for (auto& k : e->a) scan(k, 0);
    };
    // candidates: `v = xorps/andps(x, sign/abs mask)`; x is read the way v's web is read
    auto isMask = [](const EP& v) {
        if (!v || v->op != Op::Intrin || v->size != 16 || v->a.size() != 2) return false;
        const std::string& nm = v->name;
        if (nm != "_mm_xorps" && nm != "_mm_xorpd" && nm != "_mm_andps" && nm != "_mm_andpd") return false;
        EP l4 = Simplify(Mk(Op::Low, nm.back() == 's' ? 4 : 8, { v }));
        return l4->op == Op::FNeg || l4->op == Op::FAbs;
    };
    std::vector<Stmt*> cand;
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) {
            if (s.k == SK::Phi) { for (int a : s.phi) { int x = Find(parent, a), y = Find(parent, s.dst); if (x != y) parent[x] = y; } continue; }
            if (s.k == SK::Assign && s.dst >= 0 && isMask(s.val)) { cand.push_back(&s); continue; }
            ForEachExpr(s, [&](EP& e) { scan(e, 0); });
        }
        ForEachExpr(B.t, [&](EP& e) { scan(e, 0); });
    }
    if (cand.empty()) return;
    std::vector<uint8_t> web(n, 0);
    for (bool ch = true; ch;) {
        ch = false;
        std::fill(web.begin(), web.end(), 0);
        for (size_t v = 0; v < n; ++v) { int r = Find(parent, (int)v); web[r] = std::max(web[r], demand[v]); }
        for (Stmt* s : cand) {
            uint8_t w = web[Find(parent, s->dst)];
            uint8_t lane = s->val->name.back() == 's' ? 4 : 8;
            uint8_t need = w == 0 ? 0 : w <= lane ? lane : 16;
            for (auto& k : s->val->a) {
                std::vector<uint8_t> before = demand;
                scan(k, need == 16 ? 0 : need);
                if (!need) demand = before;
                if (demand != before) ch = true;
            }
        }
    }
    for (Stmt* s : cand) {
        uint8_t w = web[Find(parent, s->dst)];
        uint8_t lane = s->val->name.back() == 's' ? 4 : 8;
        if (w && w <= lane) s->val = Simplify(Mk(Op::Low, lane, { s->val }));
    }
}

// A partial-register merge `dst = (src & ~mask_m) | x` whose result is never read above its low m bytes -- through
// phis and later merges, value by value (not web by web: a register reused for a pointer and then for a `mov bl, 1`
// result joins both in one web) -- does not need src: the merge is `dst = x`. dc printed `v1 = v1 & 0xFF..00 | 1`
// on every path of 685 Reach functions (sub_1800EACDC: 1,169 of them, ten minutes in cl /O1).
static void DropDeadMergeHighs(Function& fn) {
    size_t n = fn.vars.size();
    struct M { Stmt* s; int dst, src; uint8_t m; EP lo; };
    std::vector<M> ms;
    auto mergeOf = [&](Stmt& s, M& out) {
        if (s.k != SK::Assign || s.dst < 0 || !s.val) return false;
        const EP& v = s.val;
        const EP* andp = nullptr; EP lo;
        if (v->op == Op::Or && v->a[0]->op == Op::And) { andp = &v->a[0]; lo = v->a[1]; }
        else if (v->op == Op::And) { andp = &v; lo = Cst(0, v->size); }
        if (!andp || (*andp)->a[0]->op != Op::Var || (*andp)->a[1]->op != Op::Const) return false;
        uint64_t c = (*andp)->a[1]->k; uint8_t m = 0;
        for (uint8_t k : { 1, 2, 4 }) if (c == (~MaskOf(k) & MaskOf(v->size))) m = k;
        if (!m) return false;
        bool fits = (lo->op == Op::ZExt && lo->a[0]->size <= m) || (lo->op == Op::Const && lo->k <= MaskOf(m));
        if (!fits) return false;
        out = { &s, s.dst, (int)(*andp)->a[0]->k, m, lo };
        return true;
    };
    std::vector<uint8_t> dem(n, 0);
    std::function<void(const EP&)> scan = [&](const EP& e) {
        if (e->op == Op::Low && e->a[0]->op == Op::Var) { int v = (int)e->a[0]->k; dem[v] = std::max(dem[v], e->size); return; }
        if (e->op == Op::Var) { int v = (int)e->k; dem[v] = std::max<uint8_t>(dem[v], std::max(e->size, fn.vars[v].size)); return; }
        for (auto& k : e->a) scan(k);
    };
    std::vector<std::pair<int, int>> phiEdges;   // (dst, input)
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) {
            if (s.k == SK::Phi) { for (int a : s.phi) phiEdges.push_back({ s.dst, a }); continue; }
            M mg;
            if (mergeOf(s, mg)) { ms.push_back(mg); scan(mg.lo); continue; }
            ForEachExpr(s, [&](EP& e) { scan(e); });
        }
        ForEachExpr(B.t, [&](EP& e) { scan(e); });
    }
    if (ms.empty()) return;
    for (bool ch = true; ch;) {
        ch = false;
        for (auto [d, a] : phiEdges) if (dem[d] > dem[a]) { dem[a] = dem[d]; ch = true; }
        for (auto& mg : ms) if (dem[mg.dst] > mg.m && dem[mg.dst] > dem[mg.src]) { dem[mg.src] = dem[mg.dst]; ch = true; }
    }
    for (auto& mg : ms)
        if (dem[mg.dst] <= mg.m) {
            uint8_t sz = mg.s->val->size;
            mg.s->val = mg.lo->op == Op::Const ? Cst(mg.lo->k, sz) : Simplify(Mk(Op::ZExt, sz, { mg.lo->a[0] }));
        }
}

void NarrowVars(Function& fn) {
    DropDeadMergeHighs(fn);
    size_t n = fn.vars.size();
    std::vector<uint8_t> demand(n, 0);
    std::vector<char> pinned(n, 0);
    std::function<void(const EP&)> scan = [&](const EP& e) {
        if (e->op == Op::Low && e->a[0]->op == Op::Var) { int v = (int)e->a[0]->k; demand[v] = std::max(demand[v], e->size); return; }
        if (e->op == Op::Var) { int v = (int)e->k; demand[v] = std::max(demand[v], e->size); return; }
        for (auto& k : e->a) scan(k);
    };
    std::vector<int> parent(n); std::iota(parent.begin(), parent.end(), 0);
    struct Merge { int dst, src; uint8_t m; };
    std::vector<Merge> merges;
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) {
            if (s.k == SK::Phi) { for (int a : s.phi) { int x = Find(parent, a), y = Find(parent, s.dst); if (x != y) parent[x] = y; } continue; }
            // partial-register merge: dst = (v & ~mask_m) | ZExt(x). v's high bits only matter
            // when dst's do, so it demands whatever dst demands (resolved below).
            if (s.k == SK::Assign && s.dst >= 0 && s.val->op == Op::Or && s.val->a[0]->op == Op::And &&
                s.val->a[0]->a[0]->op == Op::Var && s.val->a[0]->a[1]->op == Op::Const) {
                uint64_t c = s.val->a[0]->a[1]->k; uint8_t m = 0;
                for (uint8_t n : { 1, 2, 4 }) if (c == (~MaskOf(n) & MaskOf(s.val->size))) m = n;
                const EP& lo = s.val->a[1];
                bool fits = m && ((lo->op == Op::ZExt && lo->a[0]->size <= m) || (lo->op == Op::Const && lo->k <= MaskOf(m)));
                if (fits) {
                    merges.push_back({ s.dst, (int)s.val->a[0]->a[0]->k, m });
                    scan(lo);
                    continue;
                }
            }
            if (s.k == SK::Assign && s.dst >= 0 && s.val->op == Op::And && s.val->a[0]->op == Op::Var && s.val->a[1]->op == Op::Const) {
                bool hit = false;
                for (uint8_t m : { 1, 2, 4 }) if (s.val->a[1]->k == (~MaskOf(m) & MaskOf(s.val->size))) { merges.push_back({ s.dst, (int)s.val->a[0]->k, m }); hit = true; break; }
                if (hit) continue;
            }
            ForEachExpr(s, [&](EP& e) { scan(e); });
            // a call result stays full width, unless the callee returns less (a summary's int, an import prototype's
            // BOOL): the register's upper half is then not the callee's, and the variable is as narrow as its reads
            if (s.k == SK::Call && s.dst >= 0 && !(s.val && s.val->op == Op::Call && s.val->size < fn.vars[s.dst].size)) pinned[s.dst] = 1;
        }
        // a returned variable is read as wide as the function returns: `return v` of a char function demands one byte
        // (a register reused for a pointer then for the `mov bl, 1` result merged its high bits into every return path)
        if (B.t.k == TK::Ret && B.t.retVal && B.t.retVal->op == Op::Var && !fn.retFloat && (fn.retSize == 1 || fn.retSize == 2 || fn.retSize == 4)
            && B.t.retVal->size > fn.retSize) {
            int v = (int)B.t.retVal->k; demand[v] = std::max(demand[v], fn.retSize);
            EP keep = B.t.retVal; B.t.retVal = nullptr;
            ForEachExpr(B.t, [&](EP& e) { scan(e); });
            B.t.retVal = keep;
        } else
            ForEachExpr(B.t, [&](EP& e) { scan(e); });
    }
    std::vector<uint8_t> webDemand(n, 0); std::vector<char> webPinned(n, 0); std::vector<uint8_t> webSize(n, 0);
    for (size_t v = 0; v < n; ++v) {
        int r = Find(parent, (int)v);
        webDemand[r] = std::max(webDemand[r], demand[v]);
        webPinned[r] |= pinned[v];
        webSize[r] = std::max(webSize[r], fn.vars[v].size);
        const Loc& l = fn.locs[fn.vars[v].loc];
        if (l.kind == LocKind::Xmm || l.kind == LocKind::Flags) webPinned[r] = 1;
    }
    for (auto& mg : merges) { int r = Find(parent, mg.src); webDemand[r] = std::max(webDemand[r], mg.m); }
    // an incoming argument register stays an int at least: the C parameter is (ParamInfo::cw), and a body that
    // reads `movsx rax, cx` is `(__int16)a1` over it -- a narrower variable under an `int a1` would drop the cast
    for (size_t v = 0; v < n; ++v) {
        const VarInfo& vi = fn.vars[v]; const Loc& l = fn.locs[vi.loc];
        if (vi.version == 0 && l.kind == LocKind::Reg && (l.idx == RCX || l.idx == RDX || l.idx == R8 || l.idx == R9)) {
            int r = Find(parent, (int)v);
            if (webDemand[r] && webDemand[r] < 4) webDemand[r] = 4;
        }
    }
    for (bool ch = true; ch;) {
        ch = false;
        for (auto& mg : merges) {
            int rd = Find(parent, mg.dst), rs = Find(parent, mg.src);
            if (webDemand[rd] > webDemand[rs]) { webDemand[rs] = webDemand[rd]; ch = true; }
        }
    }
    std::vector<uint8_t> newSize(n, 0);
    for (size_t v = 0; v < n; ++v) {
        int r = Find(parent, (int)v);
        uint8_t d = webDemand[r];
        if (webPinned[r] || d == 0 || d >= fn.vars[v].size || d >= webSize[r]) continue;
        if (d != 1 && d != 2 && d != 4) continue;
        newSize[v] = d;
    }
    auto rw = [&](const EP& e) -> EP {
        if (e->op == Op::Var && newSize[e->k]) {
            uint8_t w = newSize[e->k];
            if (e->size == w) return nullptr;
            return VarE((int)e->k, w);   // only Low(n<=w, v) uses exist; Low over it re-simplifies
        }
        return nullptr;
    };
    // narrowing `(f() & ~0xFF) | 1` keeps only the low byte: the call becomes its own statement
    auto hoistHigh = [&](Stmt& s, uint8_t w, std::vector<Stmt>& pre) {
        EP v = s.val;
        EP* hi = nullptr; EP and_;
        if (v->op == Op::Or && v->a[0]->op == Op::And && v->a[0]->a[1]->op == Op::Const) and_ = v->a[0];
        else if (v->op == Op::And && v->a[1]->op == Op::Const) and_ = v;
        if (!and_ || (and_->a[1]->k & MaskOf(w)) != 0) return;   // the mask must clear every kept byte
        (void)hi;
        EP x = and_->a[0];
        if (!HasSideEffects(x)) return;
        EP c = x; while (c->op == Op::Low || c->op == Op::ZExt || c->op == Op::SExt) c = c->a[0];
        if (c->op != Op::Call) return;
        Stmt cs; cs.k = SK::Call; cs.val = c; cs.ip = c->ip; cs.dst = -1;
        pre.push_back(cs);
        EP nand = Mk(Op::And, and_->size, { Cst(0, x->size), and_->a[1] });
        s.val = v == and_ ? nand : Mk(v->op, v->size, { nand, v->a[1] });
    };
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (size_t i = 0; i < B.st.size(); ++i) {
            Stmt& s = B.st[i];
            if (s.k != SK::Phi) ForEachExpr(s, [&](EP& e) { e = Simplify(Subst(e, rw)); });
            if (s.dst >= 0 && newSize[s.dst] && s.k == SK::Assign) {
                std::vector<Stmt> pre;
                hoistHigh(s, newSize[s.dst], pre);
                B.st[i].val = Simplify(Mk(Op::Low, newSize[s.dst], { B.st[i].val }));
                if (!pre.empty()) { B.st.insert(B.st.begin() + (std::ptrdiff_t)i, pre.begin(), pre.end()); i += pre.size(); }
                continue;
            }
            if (s.k == SK::Phi && s.dst >= 0 && newSize[s.dst]) s.size = newSize[s.dst];
        }
        ForEachExpr(B.t, [&](EP& e) { e = Simplify(Subst(e, rw)); });
    }
    for (size_t v = 0; v < n; ++v) if (newSize[v]) fn.vars[v].size = newSize[v];
}

} // namespace dc

namespace dc {

// A register that carries no argument (rax, r10, r11, the callee-saved registers, xmm4..xmm15) holds
// the caller's leftovers at entry: reading it is reading garbage (`mov al, 1` merging into rax's
// unknown upper bytes, a path that returns without setting rax, the /GS cookie spill). Its entry
// value becomes an explicit Undef, defined at the top of the function, so the C reads a defined
// placeholder instead of an uninitialised variable and the semantic gate treats it as "any value".
// Runs after RemoveCookie (which recognises callee-saved spills by their live-in values).
// afterSig: once the signature is known, an argument register of a slot that is not a parameter of
// its kind (xmm0 when parameter 1 is an integer, r9 of a 2-parameter function) is garbage too.
void UndefGarbageLiveIns(Function& fn, bool afterSig) {
    std::vector<int> repl(fn.vars.size(), -1);
    std::vector<Stmt> defs;
    static const int argRegs[4] = { RCX, RDX, R8, R9 };
    for (size_t v = 0; v < fn.vars.size(); ++v) {
        const VarInfo& vi = fn.vars[v];
        if (vi.version != 0 || vi.loc < 0) continue;
        const Loc& l = fn.locs[vi.loc];
        if (afterSig) {
            int slot = -1;
            for (int i = 0; i < 4; ++i) if (l.kind == LocKind::Reg && l.idx == argRegs[i]) slot = i;
            if (l.kind == LocKind::Xmm && l.idx < 4) slot = (int)l.idx;
            if (slot < 0 || (fn.variadic && slot >= (int)fn.params.size())) continue;
            bool isParam = slot < (int)fn.params.size() && fn.params[slot].isFloat == (l.kind == LocKind::Xmm);
            if (fn.hvaRowVar.count((int)v)) isParam = true;   // a row of the __vectorcall HVA parameter (Calls.cpp)
            if (!isParam) repl[v] = -2;
            continue;
        }
        // ... and a frame slot read before anything wrote it: a local (the high half of an 8-byte outgoing
        // argument slot written as a dword) or a register's home slot (the caller's shadow space)
        bool garbage = (l.kind == LocKind::Reg && (l.idx == RAX || l.idx == R10 || l.idx == R11 || l.idx == RBX ||
                                                   l.idx == RBP || l.idx == RSI || l.idx == RDI || l.idx >= R12)) ||
                       (l.kind == LocKind::Xmm && l.idx >= 4) ||
                       (l.kind == LocKind::Stack && (l.idx < 0 || (l.idx >= 8 && l.idx < 0x28)));
        if (!garbage) continue;
        repl[v] = -2;
    }
    bool any = false;
    for (size_t v = 0; v < repl.size(); ++v) if (repl[v] == -2) any = true;
    if (!any) return;
    // only variables something still reads
    std::vector<char> used(fn.vars.size(), 0);
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) {
            ForEachExpr(s, [&](EP& e) { ForEachVar(e, [&](int x) { used[x] = 1; }); });
            if (s.k == SK::Phi) for (int a : s.phi) if (a >= 0) used[a] = 1;
        }
        ForEachExpr(B.t, [&](EP& e) { ForEachVar(e, [&](int x) { used[x] = 1; }); });
    }
    for (size_t v = 0; v < repl.size(); ++v) {
        if (repl[v] != -2) continue;
        if (!used[v]) { repl[v] = -1; continue; }
        int nv = fn.newVar(fn.vars[v].loc, 1000000 + (int)v, fn.vars[v].size);
        repl[v] = nv;
        Stmt s; s.k = SK::Assign; s.dst = nv; s.val = UndefE(fn.vars[v].size); s.ip = fn.b[fn.entry].start;
        defs.push_back(s);
    }
    repl.resize(fn.vars.size(), -1);
    auto sub = [&](EP& e) {
        e = Subst(e, [&](const EP& x) -> EP {
            if (x->op == Op::Var && repl[(int)x->k] >= 0) return VarE(repl[(int)x->k], x->size);
            return nullptr;
        });
    };
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) {
            ForEachExpr(s, sub);
            if (s.k == SK::Phi) for (int& a : s.phi) if (a >= 0 && repl[a] >= 0) a = repl[a];
        }
        ForEachExpr(B.t, sub);
    }
    Block& E = fn.b[fn.entry];
    size_t at = 0;
    while (at < E.st.size() && E.st[at].k == SK::Phi) ++at;
    E.st.insert(E.st.begin() + (long)at, defs.begin(), defs.end());
}

// A register a call clobbers holds whatever the callee left in it (its summary says it may write it):
// a read of it after the call (rax after a void callee returned as this function's value, the upper
// bytes under `mov dl, 1`, xmm0 after an integer callee) reads garbage. Each such use reads an explicit
// Undef defined right after the call. Runs after ResolveCalls (which moves the return value to dst).
void UndefCallClobbers(Function& fn) {
    std::vector<char> used(fn.vars.size(), 0);
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) {
            ForEachExpr(s, [&](EP& e) { ForEachVar(e, [&](int x) { used[x] = 1; }); });
            if (s.k == SK::Phi) for (int a : s.phi) if (a >= 0) used[a] = 1;
        }
        ForEachExpr(B.t, [&](EP& e) { ForEachVar(e, [&](int x) { used[x] = 1; }); });
    }
    std::vector<int> repl(fn.vars.size(), -1);
    bool any = false;
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (size_t i = 0; i < B.st.size(); ++i) {
            Stmt& s = B.st[i];
            if (s.k != SK::Call) continue;
            std::vector<Stmt> after;
            for (int d : s.defs) {
                if (d < 0 || d == s.dst || !used[d]) continue;
                if (d == s.rowDst[0] || d == s.rowDst[1] || d == s.rowDst[2]) continue;   // an HVA result row: defined by the call
                const Loc& l = fn.locs[fn.vars[d].loc];
                if (l.kind != LocKind::Reg && l.kind != LocKind::Xmm) continue;
                int nv = fn.newVar(fn.vars[d].loc, 2000000 + d, fn.vars[d].size);
                repl.resize(fn.vars.size(), -1);
                repl[d] = nv; any = true;
                Stmt a; a.k = SK::Assign; a.dst = nv; a.val = UndefE(fn.vars[d].size); a.ip = s.ip;
                after.push_back(a);
            }
            if (!after.empty()) { B.st.insert(B.st.begin() + (long)i + 1, after.begin(), after.end()); i += after.size(); }
        }
    }
    if (!any) return;
    repl.resize(fn.vars.size(), -1);
    auto sub = [&](EP& e) {
        e = Subst(e, [&](const EP& x) -> EP {
            if (x->op == Op::Var && repl[(int)x->k] >= 0) return VarE(repl[(int)x->k], x->size);
            return nullptr;
        });
    };
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) {
            if (s.k == SK::Assign && s.val && s.val->op == Op::Undef) continue;
            ForEachExpr(s, sub);
            if (s.k == SK::Phi) for (int& a : s.phi) if (a >= 0 && repl[a] >= 0) a = repl[a];
        }
        ForEachExpr(B.t, sub);
    }

}


// A store to an address-taken frame slot that every path overwrites before anything can read it. MSVC packs short-lived
// locals into one slot: webrtc CreatePeerConnection homes its result pointer (rdx) in [rbp-79h] and reuses the slot for
// each `new` temporary, so the decompiled text began `v19 = a2;` -- never read as a2. The slot's address is taken later
// (`&v19`), which keeps it in memory and out of SSA dead-code elimination.
// Read: a load overlapping the bytes, an Asm statement, or -- once a frame address at or below the slot's end has been
// materialised (an object passed by pointer reaches upward from it) -- any call. Killed: a store covering all the bytes.
// Frame locals only (offset < 0); the incoming-argument area belongs to the caller. A call in an EH state whose cleanup funclets
// read the bytes is a read (`eh`); a function whose handler is not followed (EhFrameReads false) is not passed here at all.
int DropDeadFrameStores(Function& fn, const Image& im, const EhFrame& eh) {
    const int nb = (int)fn.b.size();
    // the lowest frame offset each statement / terminator materialises as an address (not as a direct load / store address)
    auto lowestTaken = [](const EP& e0) {
        int64_t lo = INT64_MAX;
        std::function<void(const EP&, bool)> walk = [&](const EP& e, bool direct) {
            if (!e) return;
            if (e->op == Op::StackAddr) { if (!direct) lo = std::min(lo, (int64_t)e->k); return; }
            if (e->op == Op::Load) { walk(e->a[0], true); return; }
            for (auto& a : e->a) walk(a, false);
        };
        walk(e0, false);
        return lo;
    };
    auto stmtTaken = [&](Stmt& s) {
        int64_t lo = INT64_MAX;
        if (s.k == SK::Store && s.addr && s.addr->op == Op::StackAddr) { if (s.val) lo = std::min(lo, lowestTaken(s.val)); for (auto& u : s.uses) lo = std::min(lo, lowestTaken(u)); return lo; }
        ForEachExpr(s, [&](EP& e) { lo = std::min(lo, lowestTaken(e)); });
        return lo;
    };
    auto termTaken = [&](Term& t) { int64_t lo = INT64_MAX; ForEachExpr(t, [&](EP& e) { lo = std::min(lo, lowestTaken(e)); }); return lo; };
    auto readsBytes = [](const EP& e0, int64_t x, int64_t w) {
        bool r = false;
        std::function<void(const EP&)> walk = [&](const EP& e) {
            if (!e || r) return;
            if (e->op == Op::Load && e->a[0]->op == Op::StackAddr) { int64_t o = (int64_t)e->a[0]->k; if (o < x + w && x < o + e->size) r = true; return; }
            for (auto& a : e->a) walk(a);
        };
        walk(e0);
        return r;
    };
    struct Pt { int b, i; int64_t lo; };
    std::vector<Pt> takenAt;   // where frame addresses are materialised
    for (int b = 0; b < nb; ++b) {
        if (fn.b[b].dead) continue;
        for (int i = 0; i < (int)fn.b[b].st.size(); ++i) { int64_t lo = stmtTaken(fn.b[b].st[i]); if (lo != INT64_MAX) takenAt.push_back({ b, i, lo }); }
        int64_t lo = termTaken(fn.b[b].t); if (lo != INT64_MAX) takenAt.push_back({ b, (int)fn.b[b].st.size(), lo });
    }
    // blocks reachable from the start of block b (b itself only through a cycle)
    std::vector<std::vector<char>> reachMemo(nb);
    auto reachFrom = [&](int b) -> const std::vector<char>& {
        auto& r = reachMemo[b];
        if (!r.empty()) return r;
        r.assign(nb, 0);
        std::vector<int> work(fn.b[b].succ.begin(), fn.b[b].succ.end());
        while (!work.empty()) { int x = work.back(); work.pop_back(); if (x < 0 || x >= nb || r[x] || fn.b[x].dead) continue; r[x] = 1; for (int y : fn.b[x].succ) work.push_back(y); }
        return r;
    };
    // a frame address that can reach [x, x+w) is live at (b, i): materialised before it on some path
    auto escapedBefore = [&](int b, int i, int64_t x, int64_t w) {
        for (auto& p : takenAt) {
            if (p.lo >= x + w) continue;
            if (p.b == b && p.i <= i) return true;   // (the call itself passing &slot counts)
            if (reachFrom(p.b)[b]) return true;
        }
        return false;
    };
    // a call anywhere in it: a Call statement, or (after ResolveCalls) a call expression in an assignment, a store, a condition
    // or a returned value (`return f(a1, &buf)`)
    auto hasCallExpr = [](const EP& e0) {
        bool c = false;
        std::function<void(const EP&)> walk = [&](const EP& e) { if (!e || c) return; if (e->op == Op::Call) { c = true; return; } for (auto& a : e->a) walk(a); };
        walk(e0);
        return c;
    };
    auto stmtCalls = [&](Stmt& t) {
        if (t.k == SK::Call) return true;
        bool c = false; ForEachExpr(t, [&](EP& e) { if (!c && hasCallExpr(e)) c = true; });
        return c;
    };
    auto termCalls = [&](Term& t) { bool c = false; ForEachExpr(t, [&](EP& e) { if (!c && hasCallExpr(e)) c = true; }); return c; };
    // an exception in any call of the statement / terminator unwinds through funclets that read [x, x+w)
    auto ehReadAt = [&](uint64_t fallbackIp, const std::function<void(const std::function<void(EP&)>&)>& each, bool isCallStmt, int64_t x, int64_t w) {
        if (isCallStmt && eh.readsAtCall(im, fallbackIp, x, w)) return true;
        bool r = false;
        std::function<void(const EP&)> walk = [&](const EP& e) {
            if (!e || r) return;
            if (e->op == Op::Call && eh.readsAtCall(im, e->ip ? e->ip : fallbackIp, x, w)) { r = true; return; }
            for (auto& a : e->a) walk(a);
        };
        each([&](EP& e) { walk(e); });
        return r;
    };
    int dropped = 0;
    for (int b0 = 0; b0 < nb; ++b0) {
        if (fn.b[b0].dead) continue;
        for (int i0 = 0; i0 < (int)fn.b[b0].st.size(); ++i0) {
            Stmt& s = fn.b[b0].st[i0];
            if (s.k != SK::Store || !s.addr || s.addr->op != Op::StackAddr || !s.val || s.ehDtor || s.ehOpen || s.ehClose) continue;
            int64_t x = (int64_t)s.addr->k, w = s.size;
            if (x >= 0 || x + w > 0 || x == fn.ehUnwindHelp) continue;
            bool live = false;
            std::vector<char> seen(nb, 0);
            std::vector<std::pair<int, int>> work{ { b0, i0 + 1 } };
            while (!work.empty() && !live) {
                auto [b, i] = work.back(); work.pop_back();
                Block& B = fn.b[b];
                bool killed = false;
                for (; i < (int)B.st.size() && !live; ++i) {
                    Stmt& t = B.st[i];
                    if (t.k == SK::Asm) { live = true; break; }
                    bool rd = false;
                    ForEachExpr(t, [&](EP& e) { if (readsBytes(e, x, w)) rd = true; });
                    if (rd) { live = true; break; }
                    if (stmtCalls(t)) {
                        if (escapedBefore(b, i, x, w)) { live = true; break; }
                        // a call that can throw in an EH state whose cleanup funclets read the bytes: `T *tmp = new T; tmp->T(..)`
                        // keeps tmp in the frame for the funclet that deletes it when the constructor throws
                        if (ehReadAt(t.ip, [&](const std::function<void(EP&)>& f) { ForEachExpr(t, f); }, t.k == SK::Call, x, w)) { live = true; break; }
                    }
                    if (t.k == SK::Store && t.addr && t.addr->op == Op::StackAddr) {
                        int64_t y = (int64_t)t.addr->k;
                        if (y <= x && y + t.size >= x + w) { killed = true; break; }
                    }
                }
                if (live || killed) continue;
                bool rd = false;
                ForEachExpr(B.t, [&](EP& e) { if (readsBytes(e, x, w)) rd = true; });
                if (rd) { live = true; break; }
                if (termCalls(B.t) && (escapedBefore(b, (int)B.st.size(), x, w) || ehReadAt(B.t.ip, [&](const std::function<void(EP&)>& f) { ForEachExpr(B.t, f); }, false, x, w))) { live = true; break; }
                if (B.t.k == TK::TailCall || B.t.k == TK::IndirJmp) { live = true; break; }
                if (B.succ.empty() && B.t.k != TK::Ret) { live = true; break; }   // (a noreturn exit: an unwind may still read the frame)
                for (int sb : B.succ) if (sb >= 0 && sb < nb && !fn.b[sb].dead && !seen[sb]) { seen[sb] = 1; work.push_back({ sb, 0 }); }
            }
            if (live) continue;
            s.k = SK::Nop; s.addr = nullptr; s.val = nullptr; s.uses.clear();
            ++dropped;
        }
    }
    if (dropped && getenv("REVERSEME_DC_TRACE")) fprintf(stderr, "[dc] dead frame stores 0x%X: %d\n", fn.rva, dropped);
    return dropped;
}

} // namespace dc
