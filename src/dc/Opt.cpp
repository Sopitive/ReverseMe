// dc/Opt.cpp — use counts, expression propagation, dead-code elimination.
//
// Propagation rules (SSA, so a value's operands never change):
//  * pure expressions (no load / call / volatile intrinsic) move to every use
//    when single-use or cheap; flags always move (they are never printed);
//  * expressions with loads or calls move only to a single use later in the
//    same block with no memory-writing / side-effecting statement in between
//    (calls additionally may not jump over loads);
//  * plain var-to-var copies also rewrite phi operands.
#include "dc/Passes.h"
#include "dc/Image.h"
#include <algorithm>
#include <map>
#include <functional>

namespace dc {

UseInfo ComputeUses(const Function& fn) {
    UseInfo u;
    u.uses.assign(fn.vars.size(), 0);
    u.sites.assign(fn.vars.size(), {});
    auto& F = const_cast<Function&>(fn);
    for (int b = 0; b < (int)fn.b.size(); ++b) {
        auto& B = F.b[b];
        if (B.dead) continue;
        for (int i = 0; i < (int)B.st.size(); ++i) {
            auto& s = B.st[i];
            if (s.k == SK::Nop) continue;
            if (s.k == SK::Phi) {
                for (int a : s.phi) { u.uses[a]++; u.sites[a].push_back({ b, -2 - i }); }
                continue;
            }
            ForEachExpr(s, [&](EP& e) { ForEachVar(e, [&](int v) { u.uses[v]++; u.sites[v].push_back({ b, i }); }); });
        }
        ForEachExpr(B.t, [&](EP& e) { ForEachVar(e, [&](int v) { u.uses[v]++; u.sites[v].push_back({ b, -1 }); }); });
    }
    for (auto& v : u.sites) { std::sort(v.begin(), v.end()); v.erase(std::unique(v.begin(), v.end()), v.end()); }
    return u;
}

void SimplifyAll(Function& fn) {
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) if (s.k != SK::Phi && s.k != SK::Nop) ForEachExpr(s, [&](EP& e) { e = Simplify(e); });
        ForEachExpr(B.t, [&](EP& e) { e = Simplify(e); });
        // constant branch conditions fold to jumps
        uint64_t c;
        if (B.t.k == TK::Br && IsConst(B.t.cond, &c) && B.succ.size() == 2) {
            int keep = c ? B.succ[0] : B.succ[1], drop = c ? B.succ[1] : B.succ[0];
            if (keep != drop) {
                auto& P = fn.b[drop].pred;
                for (size_t i = 0; i < P.size(); ++i) if (P[i] == (int)(&B - &fn.b[0])) {
                    P.erase(P.begin() + i);
                    for (auto& s : fn.b[drop].st) if (s.k == SK::Phi && i < s.phi.size()) s.phi.erase(s.phi.begin() + i);
                    break;
                }
            }
            B.t.k = TK::Jmp; B.t.cond = nullptr; B.succ = { keep };
        }
    }
}

namespace {

// HasLoad, ignoring loads of read-only data (constants)
bool HasMutableLoad(const EP& e) {
    if (!e) return false;
    if (e->op == Op::Call) return true;
    if (e->op == Op::Load && !IsReadOnlyLoad(e)) return true;
    for (auto& k : e->a) if (HasMutableLoad(k)) return true;
    return false;
}

bool IsCheap(const EP& e, int depth = 0) {
    if (IsReadOnlyLoad(e)) return true;
    switch (e->op) {
    case Op::Var: case Op::Const: case Op::StackAddr: case Op::Global: case Op::FConst: case Op::Undef: return true;
    case Op::Low: case Op::ZExt: case Op::SExt: return depth < 2 && IsCheap(e->a[0], depth + 1);
    case Op::Add: return depth < 1 && IsCheap(e->a[0], depth + 1) && e->a[1]->op == Op::Const;
    default: return false;
    }
}
bool IsFlagsLike(const EP& e) { return e->op == Op::Flags; }

// statement writes memory / has side effects (a barrier for moving loads)
bool Barrier(const Stmt& s) {
    if (s.k == SK::Store || s.k == SK::Asm || s.k == SK::Call) return true;
    if (s.k == SK::Assign && HasSideEffects(s.val)) return true;
    return false;
}
bool TouchesMemory(const Stmt& s) {
    if (Barrier(s)) return true;
    if (s.k == SK::Assign && HasLoad(s.val)) return true;
    return false;
}

EP Fit(const EP& e, uint8_t size) {
    if (e->size == size || e->op == Op::Flags) return e;
    if (e->size > size) return Mk(Op::Low, size, { e });
    return Mk(Op::ZExt, size, { e });
}

// Flags with a load that several branches read may be copied into each of them
// when no store can intervene: every use is the defining block's terminator
// (no barrier after the def) or the terminator of a statement-free block whose
// only way in is from such a block (cmp [m],x; jl A; jg B).
bool FlagsDuplicable(const Function& fn, const UseInfo& U, int b, int i, int v) {
    const Block& D = fn.b[b];
    for (int k = i + 1; k < (int)D.st.size(); ++k) if (Barrier(D.st[k])) return false;
    for (auto& st : U.sites[v]) {
        if (st.second <= -2) return false;
        if (st.first == b) { if (st.second != -1) return false; continue; }
        if (st.second != -1) return false;
        int x = st.first;
        for (int hops = 0; hops < 4 && x != b; ++hops) {
            const Block& X = fn.b[x];
            if (!X.st.empty() || X.pred.size() != 1) return false;
            x = X.pred[0];
        }
        if (x != b) return false;
    }
    return true;
}

// Can a value with a call/load replace var v in a statement without reordering
// side effects? Walk the target in C evaluation order (operands left to right,
// a call's arguments before the call): every occurrence of v must be evaluated
// before any call in the target has run. `v = f(); w = g() - v` would otherwise
// print as `g() - f()` and call g first; `return h(v)` is fine.
bool VarBeforeEffects(const EP& e, int v, bool& done) {
    if (!e) return true;
    if (e->op == Op::Var) return !((int)e->k == v && done);
    for (auto& k : e->a) if (!VarBeforeEffects(k, v, done)) return false;
    if (e->op == Op::Call || (e->op == Op::Intrin && !e->name.empty() && e->name[0] == '!')) done = true;
    return true;
}
// C leaves the order of a call's arguments (and of the operands of `+`) unspecified, and MSVC / clang for
// Windows evaluate them right to left. `v` (a call or a load) may therefore only be substituted where no
// sibling subtree holds a call: `f(g(), h())` would print the two calls in the opposite order of the machine's.
static bool HasCallIn(const EP& e) {
    if (!e) return false;
    if (e->op == Op::Call || (e->op == Op::Intrin && !e->name.empty() && e->name[0] == '!')) return true;
    for (auto& k : e->a) if (HasCallIn(k)) return true;
    return false;
}
static bool HasVarIn(const EP& e, int v) {
    if (!e) return false;
    if (e->op == Op::Var) return (int)e->k == v;
    for (auto& k : e->a) if (HasVarIn(k, v)) return true;
    return false;
}
static bool SiblingsFree(const std::vector<EP>& kids, int v) {
    int withV = -1;
    for (size_t i = 0; i < kids.size(); ++i) if (HasVarIn(kids[i], v)) { if (withV >= 0) return true; withV = (int)i; }   // (v used twice: not a single-use inline)
    if (withV < 0) return true;
    for (size_t i = 0; i < kids.size(); ++i) if ((int)i != withV && HasCallIn(kids[i])) return false;
    for (auto& k : kids) if (HasVarIn(k, v) && !SiblingsFree(k->a, v)) return false;
    return true;
}
// Is a use of v in an operand C evaluates only conditionally (`c ? a : b`, `a && b`, `a || b`)? A call there would run on
// fewer paths than the machine's (`cmove` over a call's result: the call ran either way).
static bool InCondArm(const EP& e, int v, bool inArm) {
    if (!e) return false;
    if (e->op == Op::Var) return inArm && (int)e->k == v;
    for (size_t i = 0; i < e->a.size(); ++i) {
        bool arm = inArm || ((e->op == Op::Ite && i >= 1) || ((e->op == Op::LAnd || e->op == Op::LOr) && i >= 1));
        if (InCondArm(e->a[i], v, arm)) return true;
    }
    return false;
}
bool OrderSafeTarget(Stmt& T, int v, bool effects) {
    std::vector<EP> top;
    if (T.addr) top.push_back(T.addr);
    if (T.val) top.push_back(T.val);
    for (auto& u : T.uses) top.push_back(u);
    if (!SiblingsFree(top, v)) return false;
    if (effects) for (auto& e : top) if (InCondArm(e, v, false)) return false;
    bool done = false, ok = true;
    if (T.addr) ok = VarBeforeEffects(T.addr, v, done);
    if (ok && T.val) ok = VarBeforeEffects(T.val, v, done);
    for (auto& u : T.uses) if (ok) ok = VarBeforeEffects(u, v, done);
    return ok;
}
bool OrderSafeTerm(Term& t, int v, bool effects) {
    std::vector<EP> top; ForEachExpr(t, [&](EP& e) { top.push_back(e); });
    if (!SiblingsFree(top, v)) return false;
    if (effects) for (auto& e : top) if (InCondArm(e, v, false)) return false;
    bool done = false, ok = true; ForEachExpr(t, [&](EP& e) { if (ok) ok = VarBeforeEffects(e, v, done); }); return ok; }

} // namespace

// One propagation round; returns the number of substitutions.
// `v = f(a1); g(v, a2, 7);` and `g(f(a1), a2, 7)` compile differently: MSVC moves a NESTED call's result into its
// argument register right after the call (`call f; mov rcx, rax; mov r8d, 7; mov rdx, rbx`), a variable's only once the
// other arguments are set (`call f; mov r8b, 7; mov rdx, rbx; mov rcx, rax`, sub_1409D9B20). The original's own order says
// which the source had: the call result v used directly as register argument k of the call in T keeps its variable unless
// the instruction after the inner call (E's ip) is `mov <arg k>, rax / eax`.
static bool CallResultMovedLate(const Function& fn, const EP& E, const Stmt& T, int v) {
    const Image* im = SimplifyImage();
    if (!im || E->op != Op::Call || !E->ip || E->ip < fn.base || !T.val) return false;
    const EP* outer = &T.val;
    if ((*outer)->op != Op::Call) return false;
    int k = -1;
    for (size_t i = 1; i < (*outer)->a.size() && i <= 4; ++i)
        if ((*outer)->a[i]->op == Op::Var && (int)(*outer)->a[i]->k == v) { k = (int)i - 1; break; }
    if (k < 0) return false;
    uint64_t rva = E->ip - fn.base;
    if (rva > 0xFFFFFFF0ull || !im->valid((uint32_t)rva, 8)) return false;
    const uint8_t* b = im->ptr((uint32_t)rva);
    int len = b[0] == 0xE8 ? 5 : (b[0] == 0xFF && b[1] == 0x15) ? 6 : 0;
    if (!len) return false;
    const uint8_t* n = b + len;
    // mov rcx/rdx/r8/r9, rax  and  mov ecx/edx/r8d/r9d, eax  (MSVC's 8B /r form)
    static const uint8_t modrm[4] = { 0xC8, 0xD0, 0xC0, 0xC8 };
    bool hi = k >= 2;
    if (n[0] == (hi ? 0x4C : 0x48) && n[1] == 0x8B && n[2] == modrm[k]) return false;
    if (!hi && n[0] == 0x8B && n[1] == modrm[k]) return false;
    if (hi && n[0] == 0x44 && n[1] == 0x8B && n[2] == modrm[k]) return false;
    return true;
}

static int PropagateRound(Function& fn) {
    UseInfo U = ComputeUses(fn);
    std::vector<char> dirty(fn.vars.size(), 0);
    int changes = 0;
    for (int b = 0; b < (int)fn.b.size(); ++b) {
        auto& B = fn.b[b];
        if (B.dead) continue;
        for (int i = 0; i < (int)B.st.size(); ++i) {
            Stmt& d = B.st[i];
            if ((d.k != SK::Assign && d.k != SK::Call) || d.dst < 0 || !d.val) continue;
            int v = d.dst;
            if (dirty[v] || U.uses[v] == 0) continue;
            const EP E = d.val;
            bool sidefx = HasSideEffects(E), load = HasMutableLoad(E);
            if (d.k == SK::Call && !d.defs.empty()) continue;   // clobbers still live: keep the call statement
            auto& sites = U.sites[v];
            bool phiUse = false; for (auto& st : sites) if (st.second <= -2) phiUse = true;
            bool keepDef = false;
            if (phiUse && !(E->op == Op::Var && E->size == fn.vars[v].size && !sidefx)) {
                // pure flags still reach their branches; the def stays for the phi -- and so does a CONSTANT: a value the
                // phi also takes (a shared result variable, DuplicateReturns keepCallResults) still folds into its other
                // uses (`and [rsp+X], rbx` with rbx = 0 printed `v4 = v4 & v1`: an uninitialised read, 0x1804D7768)
                if (E->op != Op::Const && (!IsFlagsLike(E) || load || sidefx)) continue;
                keepDef = true;
            }
            bool dupFlags = load && !sidefx && IsFlagsLike(E) && FlagsDuplicable(fn, U, b, i, v);
            if (dupFlags) {
            } else if (sidefx || load) {
                if (U.uses[v] != 1 || sites.size() != 1 || sites[0].first != b) continue;
                int j = sites[0].second;
                if (j >= 0 && j <= i) continue;
                int end = j < 0 ? (int)B.st.size() : j;
                bool ok = true;
                for (int k = i + 1; k < end && ok; ++k) {
                    const Stmt& m = B.st[k];
                    if (m.k == SK::Nop || m.k == SK::Phi) continue;
                    if (sidefx ? TouchesMemory(m) : Barrier(m)) ok = false;
                }
                if (!ok) continue;
                if (j >= 0 ? !OrderSafeTarget(B.st[j], v, sidefx) : !OrderSafeTerm(B.t, v, sidefx)) continue;
                if (j >= 0 && !DcVariant("no-calltemp") && CallResultMovedLate(fn, E, B.st[j], v)) continue;   // the source's own temporary
                // keep loads out of flags that several branches read (SplitFlagLoads made them temps)
                if (j >= 0 && B.st[j].k == SK::Assign && B.st[j].val && B.st[j].val->op == Op::Flags && B.st[j].dst >= 0) {
                    int fd = B.st[j].dst; auto& fs = U.sites[fd];
                    bool localOk = U.uses[fd] == 1 && fs.size() == 1 && fs[0].first == b && fs[0].second >= -1;
                    if (localOk) {
                        int jj = fs[0].second < 0 ? (int)B.st.size() : fs[0].second;
                        for (int k = j + 1; k < jj; ++k) if (sidefx ? TouchesMemory(B.st[k]) : Barrier(B.st[k])) localOk = false;
                    }
                    if (!localOk && (sidefx || !FlagsDuplicable(fn, U, b, j, fd))) continue;
                }
            } else if (!(U.uses[v] == 1 || IsCheap(E) || IsFlagsLike(E))) continue;
            // substitute
            auto rewrite = [&](EP& e) {
                e = Subst(e, [&](const EP& x) -> EP { return (x->op == Op::Var && (int)x->k == v) ? Fit(E, x->size) : nullptr; });
            };
            for (auto& st : sites) {
                if (st.second == -1) { Term& tt = fn.b[st.first].t; ForEachExpr(tt, rewrite); ProvAdd(tt.src, d.ip); ProvMerge(tt.src, d.src); }
                else if (st.second >= 0) { Stmt& us = fn.b[st.first].st[st.second]; ForEachExpr(us, rewrite); ProvAdd(us.src, d.ip); ProvMerge(us.src, d.src); }
                else if (!keepDef) {
                    auto& ps = fn.b[st.first].st[-2 - st.second];
                    for (auto& a : ps.phi) if (a == v) a = (int)E->k;
                }
            }
            ForEachVar(E, [&](int w) { dirty[w] = 1; });
            if (keepDef) { dirty[v] = 1; ++changes; continue; }
            d.k = SK::Nop; d.val = nullptr; d.dst = -1; d.call = nullptr;
            U.uses[v] = 0;
            ++changes;
        }
    }
    return changes;
}

// Mark-and-sweep (so dead phi cycles die too): roots are stores, calls, asm,
// side-effecting assignments and terminators; liveness flows to definitions.
int DeadCodeElim(Function& fn) {
    size_t n = fn.vars.size();
    std::vector<std::pair<int, int>> where(n, { -1, -1 });
    for (int b = 0; b < (int)fn.b.size(); ++b) {
        if (fn.b[b].dead) continue;
        for (int i = 0; i < (int)fn.b[b].st.size(); ++i) for (int d : StmtDefs(fn.b[b].st[i])) where[d] = { b, i };
    }
    std::vector<char> live(n, 0);
    std::vector<int> work;
    auto useExpr = [&](const EP& e) { ForEachVar(e, [&](int v) { if (!live[v]) { live[v] = 1; work.push_back(v); } }); };
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) {
            bool root = s.k == SK::Store || s.k == SK::Call || s.k == SK::Asm || (s.k == SK::Assign && HasSideEffects(s.val));
            if (root) ForEachExpr(s, [&](EP& e) { useExpr(e); });
        }
        ForEachExpr(B.t, [&](EP& e) { useExpr(e); });
    }
    while (!work.empty()) {
        int v = work.back(); work.pop_back();
        auto [b, i] = where[v];
        if (b < 0) continue;
        Stmt& s = fn.b[b].st[i];
        if (s.k == SK::Phi) { for (int a : s.phi) if (!live[a]) { live[a] = 1; work.push_back(a); } }
        else if (s.k == SK::Assign) ForEachExpr(s, [&](EP& e) { useExpr(e); });
    }
    int removed = 0;
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) {
            if ((s.k == SK::Assign || s.k == SK::Phi) && s.dst >= 0 && !live[s.dst]) {
                if (s.k == SK::Assign && HasSideEffects(s.val)) { s.k = SK::Call; s.dst = -1; continue; }
                s.k = SK::Nop; s.val = nullptr; s.phi.clear(); s.dst = -1; ++removed; continue;
            }
            if (s.k == SK::Call) {
                if (s.dst >= 0 && !live[s.dst]) s.dst = -1;
                size_t before = s.defs.size();
                s.defs.erase(std::remove_if(s.defs.begin(), s.defs.end(), [&](int d) { return !live[d]; }), s.defs.end());
                removed += (int)(before - s.defs.size());
            }
        }
        B.st.erase(std::remove_if(B.st.begin(), B.st.end(), [](const Stmt& s) { return s.k == SK::Nop; }), B.st.end());
    }
    return removed;
}

// phi(x, x, self, ...) -> x, repeated until none is left.
static int RemoveTrivialPhis(Function& fn) {
    std::vector<int> repl(fn.vars.size(), -1);
    auto R = [&](int v) { while (v >= 0 && repl[v] >= 0) v = repl[v]; return v; };
    int removed = 0;
    for (bool ch = true; ch;) {
        ch = false;
        for (auto& B : fn.b) {
            if (B.dead) continue;
            for (auto& s : B.st) {
                if (s.k != SK::Phi || s.dst < 0 || repl[s.dst] >= 0) continue;
                int same = -1; bool trivial = true;
                for (int a : s.phi) {
                    int x = R(a);
                    if (x == s.dst || x == same) continue;
                    if (same >= 0) { trivial = false; break; }
                    same = x;
                }
                if (!trivial || same < 0) continue;
                if (fn.vars[same].size != fn.vars[s.dst].size) continue;
                repl[s.dst] = same; ch = true; ++removed;
            }
        }
    }
    if (!removed) return 0;
    auto rw = [&](const EP& e) -> EP {
        if (e->op != Op::Var) return nullptr;
        int v = R((int)e->k);
        return v == (int)e->k ? nullptr : VarE(v, e->size);
    };
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) {
            if (s.k == SK::Phi) {
                if (s.dst >= 0 && repl[s.dst] >= 0) { s.k = SK::Nop; s.phi.clear(); s.dst = -1; continue; }
                for (auto& a : s.phi) a = R(a);
                continue;
            }
            ForEachExpr(s, [&](EP& e) { e = Subst(e, rw); });
        }
        ForEachExpr(B.t, [&](EP& e) { e = Subst(e, rw); });
        B.st.erase(std::remove_if(B.st.begin(), B.st.end(), [](const Stmt& s) { return s.k == SK::Nop; }), B.st.end());
    }
    return removed;
}

// phi(a, b, ...) whose every input is the same constant (or the phi itself) -> that constant
// (`xor r15d, r15d` on both sides of an if: the join is still known zero).
static int ConstantPhis(Function& fn) {
    std::vector<EP> cval(fn.vars.size());
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) if (s.k == SK::Assign && s.dst >= 0 && s.val && s.val->op == Op::Const && s.val->size == fn.vars[s.dst].size) cval[s.dst] = s.val;
    }
    int n = 0;
    for (bool ch = true; ch;) {
        ch = false;
        for (auto& B : fn.b) {
            if (B.dead) continue;
            for (auto& s : B.st) {
                if (s.k != SK::Phi || s.dst < 0 || cval[s.dst]) continue;
                EP c; bool ok = !s.phi.empty();
                for (int a : s.phi) {
                    if (a == s.dst) continue;
                    if (!cval[a]) { ok = false; break; }
                    if (c && !ExprEq(c, cval[a])) { ok = false; break; }
                    c = cval[a];
                }
                if (!ok || !c || c->size != fn.vars[s.dst].size) continue;
                s.k = SK::Assign; s.val = c; s.phi.clear();
                cval[s.dst] = c; ch = true; ++n;
            }
        }
    }
    // phis must stay at the top of their block
    if (n) for (auto& B : fn.b) std::stable_partition(B.st.begin(), B.st.end(), [](const Stmt& s) { return s.k == SK::Phi; });
    return n;
}

// Flags that several branches (or another block) read must be pure to be
// propagated to each of them: their loaded operands move into temporaries.
static void SplitFlagLoads(Function& fn) {
    UseInfo U = ComputeUses(fn);
    for (int b = 0; b < (int)fn.b.size(); ++b) {
        auto& B = fn.b[b];
        if (B.dead) continue;
        for (size_t i = 0; i < B.st.size(); ++i) {
            Stmt& s = B.st[i];
            if (s.k != SK::Assign || !s.val || s.val->op != Op::Flags || s.dst < 0 || !HasLoad(s.val)) continue;
            auto& sites = U.sites[s.dst];
            bool local = U.uses[s.dst] == 1 && sites.size() == 1 && sites[0].first == b && sites[0].second >= -1;
            if (FlagsDuplicable(fn, U, b, (int)i, s.dst)) continue;
            if (local) {   // same-block single use: only a store/call in between forces the split
                int j = sites[0].second < 0 ? (int)B.st.size() : sites[0].second;
                bool blocked = false;
                bool fx = HasSideEffects(s.val);
                for (int k = (int)i + 1; k < j; ++k) if (fx ? TouchesMemory(B.st[k]) : Barrier(B.st[k])) blocked = true;
                if (!blocked) continue;
            }
            std::vector<Stmt> pre;
            auto e = std::const_pointer_cast<Expr>(s.val);
            auto ne = std::make_shared<Expr>(*e);
            for (size_t k = 0; k < ne->a.size() && k < 3; ++k) {
                if (!HasLoad(ne->a[k])) continue;
                Loc l; l.kind = LocKind::Tmp; l.idx = (int64_t)((1ull << 40) + fn.vars.size()); l.size = ne->a[k]->size;
                int t = fn.newVar(fn.locOf(l), 1, l.size);
                Stmt a; a.k = SK::Assign; a.dst = t; a.val = ne->a[k]; a.ip = s.ip;
                pre.push_back(a);
                ne->a[k] = VarE(t, l.size);
            }
            s.val = ne;
            B.st.insert(B.st.begin() + i, pre.begin(), pre.end());
            i += pre.size();
        }
    }
}

// CC(cc, phi(f1..fn)) -> phi(CC(cc, f1)..CC(cc, fn)): each predecessor
// computes the condition from its own flags, the join merges booleans.
static bool ResolveFlagPhis(Function& fn) {
    std::vector<std::pair<int, int>> where(fn.vars.size(), { -1, -1 });
    for (int b = 0; b < (int)fn.b.size(); ++b) {
        if (fn.b[b].dead) continue;
        for (int i = 0; i < (int)fn.b[b].st.size(); ++i) if (fn.b[b].st[i].k == SK::Phi) where[fn.b[b].st[i].dst] = { b, i };
    }
    std::map<std::pair<int, int>, int> made;   // (phi var, cc) -> bool phi var
    struct Pending { int block; Stmt phi; std::vector<std::pair<int, Stmt>> preds; };
    std::vector<Pending> todo;
    auto rw = [&](const EP& e) -> EP {
        if (e->op != Op::CC || e->a[0]->op != Op::Var) return nullptr;
        int p = (int)e->a[0]->k;
        if (p >= (int)where.size() || where[p].first < 0) return nullptr;
        auto key = std::make_pair(p, (int)e->k);
        auto it = made.find(key);
        if (it != made.end()) return VarE(it->second, 1);
        auto [pb, pi] = where[p];
        const Stmt& ph = fn.b[pb].st[pi];
        Loc l; l.kind = LocKind::Tmp; l.idx = (int64_t)((1ull << 41) + fn.vars.size()); l.size = 1;
        int q = fn.newVar(fn.locOf(l), 1, 1);
        Pending pd; pd.block = pb; pd.phi.k = SK::Phi; pd.phi.dst = q; pd.phi.size = 1; pd.phi.ip = fn.b[pb].start;
        for (size_t k = 0; k < ph.phi.size() && k < fn.b[pb].pred.size(); ++k) {
            Loc lt = l; lt.idx = (int64_t)((1ull << 41) + fn.vars.size());
            int t = fn.newVar(fn.locOf(lt), 1, 1);
            Stmt a; a.k = SK::Assign; a.dst = t; a.val = Mk(Op::CC, 1, { VarE(ph.phi[k], 1) }, e->k); a.ip = fn.b[fn.b[pb].pred[k]].t.ip;
            pd.preds.push_back({ fn.b[pb].pred[k], a });
            pd.phi.phi.push_back(t);
        }
        made[key] = q;
        todo.push_back(pd);
        return VarE(q, 1);
    };
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) if (s.k != SK::Phi) ForEachExpr(s, [&](EP& e) { e = Subst(e, rw); });
        ForEachExpr(B.t, [&](EP& e) { e = Subst(e, rw); });
    }
    for (auto& pd : todo) {
        for (auto& [pb, a] : pd.preds) fn.b[pb].st.push_back(a);
        auto& st = fn.b[pd.block].st;
        st.insert(st.begin(), pd.phi);
    }
    return !todo.empty();
}

// `y = x + c; if (x != K)` -> `if (y != K + c)` (Eq/Ne only: exact modulo 2^n).
// A decrement-and-test loop then no longer keeps the pre-decrement value alive
// across its redefinition (which out-of-SSA would have to copy).
static void RebaseBranchConds(Function& fn) {
    for (auto& B : fn.b) {
        if (B.dead || B.t.k != TK::Br || !B.t.cond) continue;
        const EP& c = B.t.cond;
        if ((c->op != Op::Eq && c->op != Op::Ne) || c->a.size() != 2) continue;
        const EP& x = c->a[0]; uint64_t K;
        if (x->op != Op::Var || !IsConst(c->a[1], &K)) continue;
        for (auto it = B.st.rbegin(); it != B.st.rend(); ++it) {
            const Stmt& s = *it;
            if (s.k != SK::Assign || s.dst < 0 || !s.val || s.val->op != Op::Add || s.val->size != x->size) continue;
            const EP& v = s.val; uint64_t a;
            if (v->a[0]->op != Op::Var || v->a[0]->k != x->k || !IsConst(v->a[1], &a)) continue;
            if (fn.vars[s.dst].size != x->size) continue;
            B.t.cond = Mk(c->op, 1, { VarE(s.dst, x->size), Cst((K + a) & MaskOf(x->size), x->size) });
            break;
        }
    }
}

// `test rax, rax; jne L` ... `and [m], rax`: on the fall-through rax is 0. A block S entered only from a
// branch on `v == c` (or the else edge of `v != c`) and everything S dominates read v as c. Without it
// `and qword [rsp+68h], rax` (zeroing an out-value) printed as a read of an uninitialised local.
static int EqualityFacts(Function& fn) {
    struct Fact { int block, var; uint64_t c; };
    std::vector<Fact> facts;
    for (int b = 0; b < (int)fn.b.size(); ++b) {
        const Block& B = fn.b[b];
        if (B.dead || B.t.k != TK::Br || !B.t.cond || B.succ.size() != 2 || B.succ[0] == B.succ[1]) continue;
        const EP& c = B.t.cond;
        if ((c->op != Op::Eq && c->op != Op::Ne) || c->a[0]->op != Op::Var || c->a[1]->op != Op::Const) continue;
        int s = B.succ[c->op == Op::Eq ? 0 : 1];
        if (s == b || fn.b[s].dead || fn.b[s].pred.size() != 1) continue;
        facts.push_back({ s, (int)c->a[0]->k, c->a[1]->k });
    }
    if (facts.empty()) return 0;
    DomInfo D = ComputeDom(fn);
    int changes = 0;
    for (auto& f : facts) {
        auto sub = [&](EP& e) {
            EP n = Subst(e, [&](const EP& x) -> EP { return x->op == Op::Var && (int)x->k == f.var ? Cst(f.c, x->size) : nullptr; });
            // never a constant zero divisor (`1000.0 / (int)0` on a path the code reaches only when the value is 0:
            // IEEE gives inf, but C compilers reject the constant expression)
            std::function<bool(const EP&)> zdiv = [&](const EP& x) -> bool {
                if ((x->op == Op::FDiv || x->op == Op::SDiv || x->op == Op::UDiv || x->op == Op::SRem || x->op == Op::URem) && x->a.size() == 2) {
                    EP d = x->a[1]; while (d->op == Op::IToF || d->op == Op::UToF || d->op == Op::ZExt || d->op == Op::SExt || d->op == Op::Low) d = d->a[0];
                    if (d->op == Op::Const && (d->k & MaskOf(d->size)) == 0) return true;
                }
                for (auto& k : x->a) if (zdiv(k)) return true;
                return false;
            };
            if (n != e && !zdiv(n)) { e = n; ++changes; }
        };
        for (std::vector<int> below{ f.block }; !below.empty();) {   // the block and all it dominates
            const int d = below.back(); below.pop_back();
            below.insert(below.end(), D.kids[d].begin(), D.kids[d].end());
            if (fn.b[d].dead) continue;
            for (auto& st : fn.b[d].st) if (st.k != SK::Phi) ForEachExpr(st, sub);
            ForEachExpr(fn.b[d].t, sub);
        }
    }
    return changes;
}

// cqo/cdq before idiv: Concat(hi, lo) with hi = lo >> (bits-1) held in a variable (it is also read by the
// remainder, so it was not inlined) is the sign extension of lo, a plain W-bit signed division in C
static int FoldSignConcat(Function& fn) {
    bool any = false;
    std::function<void(const EP&)> scan = [&](const EP& e) { if (e->op == Op::Concat) any = true; for (auto& k : e->a) scan(k); };
    for (auto& B : fn.b) { if (B.dead) continue; for (auto& s : B.st) ForEachExpr(s, [&](EP& e) { scan(e); }); }
    if (!any) return 0;
    std::vector<const Stmt*> def(fn.vars.size(), nullptr);
    for (auto& B : fn.b) { if (B.dead) continue; for (auto& s : B.st) if (s.k == SK::Assign && s.dst >= 0 && s.val) def[s.dst] = &s; }
    int n = 0;
    auto f = [&](const EP& e) -> EP {
        if (e->op != Op::Concat || e->a[0]->op != Op::Var) return nullptr;
        const Stmt* ds = def[(int)e->a[0]->k];
        const EP& v = ds ? ds->val : nullptr;
        if (v && v->op == Op::Sar && v->a[1]->op == Op::Const && v->a[1]->k == (uint64_t)e->a[1]->size * 8 - 1 && ExprEq(v->a[0], e->a[1])) {
            ++n; return Mk(Op::SExt, e->size, { e->a[1] });
        }
        return nullptr;
    };
    for (auto& B : fn.b) { if (B.dead) continue; for (auto& s : B.st) ForEachExpr(s, [&](EP& e) { e = Subst(e, f); }); }
    return n;
}

// Rematerialize &__ImageBase (a Global at rva 0) into its use expressions. MSVC loads the image base once
// (`lea r,[__ImageBase]`) and reuses it for every base-relative table access (`[r + idx*8 + RVA]`), so it
// becomes a variable -- often phi-fed across a loop -- which CopyProp won't inline (phi args hold var ids, not
// a Global expression) and which hides the Global from Simplify's re-symbolization (Simplify.cpp: `&base + RVA`
// -> the real global). Left as `&__ImageBase + RVA`, the access only works while the rebuilt image keeps the
// original layout; once lld repacks .rdata/.data the RVA points at the wrong bytes (the CRT apiset/CFG tables
// break this way). Replacing every non-phi use of an image-base var with Global(0) exposes the pattern; the
// following SimplifyAll folds `Global(0) + RVA (+ idx*scale)` to the real global, and dead image-base
// defs/phis are then swept. Semantically a no-op (the base is a fixed symbol), so safe everywhere.
static int RematImageBase(Function& fn) {
    // Classify vars that hold &__ImageBase. A phi/copy passes its sources' value through, and these form cycles
    // (a loop-carried phi references itself through another phi), so a monotone "all args already IB" fixpoint
    // stalls. Classify optimistically instead: concrete `&g_0` defs are IB, concrete non-global defs are not,
    // and pass-through vars (phi/copy) start IB and are knocked down only when a source is provably not IB.
    size_t nv = fn.vars.size();
    std::vector<char> isIB(nv, 0), pass(nv, 0);
    std::vector<std::vector<int>> srcs(nv);
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) {
            if (s.dst < 0 || (size_t)s.dst >= nv) continue;
            if (s.k == SK::Assign && s.val && s.val->op == Op::Global && s.val->k == 0) isIB[s.dst] = 1;          // lea r, __ImageBase
            else if (s.k == SK::Assign && s.val && s.val->op == Op::Var) { pass[s.dst] = 1; srcs[s.dst] = { (int)s.val->k }; }   // copy
            else if (s.k == SK::Phi) { pass[s.dst] = 1; for (int a : s.phi) if (a != s.dst) srcs[s.dst].push_back(a); }
            // any other concrete def leaves isIB=0 (not image base); params/live-ins have no def and stay 0
        }
    }
    for (size_t v = 0; v < nv; ++v) if (pass[v]) isIB[v] = 1;   // optimistic
    for (bool ch = true; ch;) {   // propagate falseness: a pass-through var is not IB if any source is not IB
        ch = false;
        for (size_t v = 0; v < nv; ++v) {
            if (!pass[v] || !isIB[v]) continue;
            for (int a : srcs[v]) if ((size_t)a >= nv || !isIB[a]) { isIB[v] = 0; ch = true; break; }
        }
    }
    int n = 0;
    auto rw = [&](EP& e) {
        e = Subst(e, [&](const EP& x) -> EP {
            if (x->op == Op::Var && (size_t)x->k < isIB.size() && isIB[x->k]) { ++n; return Fit(GlobalE(0), x->size); }
            return nullptr;
        });
    };
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) if (s.k != SK::Phi) ForEachExpr(s, rw);   // phi args are var ids, not expressions -- leave them
        ForEachExpr(B.t, rw);
    }
    return n;
}

// An image-relative address split across a variable: MSVC computes the RVA into its own register
// (`lea rdx,[r8*4 + 4E307B8h]` ... `[rdx + r14]`, r14 = __ImageBase), so the constant and the base never meet in
// one expression and Simplify's `&__ImageBase + RVA` -> global fold cannot see them. The constant is still a
// global's RVA -- fixed at the ORIGINAL layout, so once the rebuilt .text grows and .data moves, the access hits
// the wrong bytes. Every var added to the image base is traced back (copies, phis, extensions) to its concrete
// defs, and a section-landing constant there becomes `&global - &__ImageBase`: the same RVA, but computed by the
// linker for the image it builds. (Where the use then inlines the def, Simplify cancels the two bases.)
static int RelinkSplitRvas(Function& fn) {
    const Image* im = SimplifyImage();
    if (!im) return 0;
    size_t nv = fn.vars.size();
    std::vector<Stmt*> def(nv, nullptr);
    for (auto& B : fn.b) { if (B.dead) continue; for (auto& s : B.st) if (s.dst >= 0 && (size_t)s.dst < nv) def[s.dst] = &s; }
    auto isBase = [&](const EP& x) { return x->op == Op::Global && !im->sectionOf((uint32_t)x->k); };
    std::vector<char> seen(nv, 0);
    std::vector<int> work;
    std::function<void(const EP&, int)> flat = [&](const EP& x, int d) {   // the terms of an add chain beside a base
        if (d > 8) return;
        if (x->op == Op::Add && x->a.size() == 2) { flat(x->a[0], d + 1); flat(x->a[1], d + 1); return; }
        if ((x->op == Op::ZExt || x->op == Op::SExt) && x->a.size() == 1) { flat(x->a[0], d + 1); return; }
        if (x->op == Op::Var && (size_t)x->k < nv && !seen[x->k]) { seen[x->k] = 1; work.push_back((int)x->k); }
    };
    // a sum that already holds its RVA (`[rcx + r15 + 4072B28h]`, r15 = __ImageBase: the constant, or the global it folded
    // to) has only INDEX vars beside it -- a byte offset, a loop stride (`add rcx, 1688h`) -- never another RVA to relink
    std::function<bool(const EP&, int)> hasRva = [&](const EP& x, int d) -> bool {
        if (d > 8) return false;
        if (x->op == Op::Add && x->a.size() == 2) return hasRva(x->a[0], d + 1) || hasRva(x->a[1], d + 1);
        if ((x->op == Op::ZExt || x->op == Op::SExt) && x->a.size() == 1) return hasRva(x->a[0], d + 1);
        if (x->op == Op::Global) return im->sectionOf((uint32_t)x->k) != nullptr;
        if (x->op != Op::Const || x->size < 4) return false;
        uint64_t c = x->k & MaskOf(x->size);
        return c >= 0x1000 && c < 0x40000000 && im->sectionOf((uint32_t)c) != nullptr;
    };
    auto scan = [&](const EP& root) {
        std::function<void(const EP&, bool)> go = [&](const EP& e, bool rvaAbove) {
            bool here = rvaAbove;
            if (e->op == Op::Add && e->size == 8 && !rvaAbove) here = hasRva(e, 0);
            if (e->op == Op::Add && e->size == 8 && e->a.size() == 2 && (isBase(e->a[0]) || isBase(e->a[1])) && !here) flat(isBase(e->a[0]) ? e->a[1] : e->a[0], 0);
            for (auto& k : e->a) go(k, e->op == Op::Add ? here : false);
        };
        go(root, false);
    };
    for (auto& B : fn.b) { if (B.dead) continue; for (auto& s : B.st) ForEachExpr(s, [&](EP& e) { scan(e); }); ForEachExpr(B.t, [&](EP& e) { scan(e); }); }
    int n = 0;
    while (!work.empty()) {
        int v = work.back(); work.pop_back();
        Stmt* s = def[v];
        if (!s) continue;
        if (s->k == SK::Phi) { for (int a : s->phi) if ((size_t)a < nv && !seen[a]) { seen[a] = 1; work.push_back(a); } continue; }
        if (s->k != SK::Assign || !s->val) continue;
        // the def's own add chain holds the RVA as its one section-landing constant: rewrite it, and the other
        // terms are the index; with no such constant the RVA is further up, so its vars are traced on
        auto isRva = [&](const EP& x) {
            if (x->op != Op::Const || x->size < 4) return false;
            uint64_t c = x->k & MaskOf(x->size);
            return c >= 0x1000 && c < 0x40000000 && im->sectionOf((uint32_t)c) != nullptr;
        };
        int consts = 0;
        std::vector<int> vars;
        std::function<void(const EP&, int)> count = [&](const EP& x, int d) {
            if (d > 8) return;
            if (x->op == Op::Add && x->a.size() == 2) { count(x->a[0], d + 1); count(x->a[1], d + 1); return; }
            if ((x->op == Op::ZExt || x->op == Op::SExt) && x->a.size() == 1) { count(x->a[0], d + 1); return; }
            if (isRva(x)) ++consts;
            else if (x->op == Op::Var && (size_t)x->k < nv) vars.push_back((int)x->k);
        };
        count(s->val, 0);
        if (consts == 0) { for (int a : vars) if (!seen[a]) { seen[a] = 1; work.push_back(a); } continue; }
        if (consts > 1) continue;   // two RVAs in one sum is no address: leave it
        std::function<EP(const EP&, int)> rw = [&](const EP& x, int d) -> EP {
            if (d > 8) return x;
            if (isRva(x)) { ++n; return Fit(Mk(Op::Sub, 8, { GlobalE((uint32_t)(x->k & MaskOf(x->size))), GlobalE(0) }), x->size); }
            if (x->op == Op::Add && x->a.size() == 2) {
                EP a = rw(x->a[0], d + 1), b = rw(x->a[1], d + 1);
                return a == x->a[0] && b == x->a[1] ? x : Mk(Op::Add, x->size, { a, b });
            }
            if ((x->op == Op::ZExt || x->op == Op::SExt) && x->a.size() == 1) { EP a = rw(x->a[0], d + 1); return a == x->a[0] ? x : Mk(x->op, x->size, { a }); }
            return x;
        };
        s->val = rw(s->val, 0);
    }
    return n;
}

int UndefLiveInMerges(Function& fn) {
    std::vector<char> defd(fn.vars.size(), 0);
    auto mark = [&](int v) { if (v >= 0 && (size_t)v < defd.size()) defd[v] = 1; };
    for (auto& B : fn.b) { if (B.dead) continue; for (auto& s : B.st) { mark(s.dst); for (int d : s.defs) mark(d); } }
    int n = 0;
    auto rw = [&](EP& e) {
        e = Subst(e, [&](const EP& x) -> EP {
            if (x->op != Op::Intrin || x->size != 16 || x->a.size() != 2 || (x->name != "_mm_movss" && x->name != "_mm_movsd")) return nullptr;
            const EP& old = x->a[0];
            if (old->op != Op::Var || (size_t)old->k >= defd.size() || defd[old->k]) return nullptr;
            ++n;
            return IntrinE(x->name, 16, { UndefE(16), x->a[1] }, Ty::Vec);
        });
    };
    for (auto& B : fn.b) { if (B.dead) continue; for (auto& s : B.st) ForEachExpr(s, rw); ForEachExpr(B.t, rw); }
    return n;
}

// A scalar SSE op lifts as a lane-0 merge (`_mm_movss(old, ZExt(f))`, Lift.cpp scalarMerge: the upper lanes are kept, as the
// machine does). Where nothing reads more than that lane -- every use of the register, through the phis of a loop
// accumulator too, is a Low of at most the scalar's width -- the merge is just the scalar: the value goes back to `f`,
// the shape the scalar code had before (and prints as plain C). A whole-register use keeps the merge (sub_1808EEEC0:
// `addss` into a broadcast register, then a 16-byte store).
int NarrowScalarMerges(Function& fn) {
    size_t nv = fn.vars.size();
    std::vector<uint8_t> maxRead(nv, 0);   // widest read of the var (16 = whole register)
    std::vector<int> parent(nv); for (size_t i = 0; i < nv; ++i) parent[i] = (int)i;
    std::function<int(int)> find = [&](int x) { while (parent[x] != x) x = parent[x] = parent[parent[x]]; return x; };
    auto unite = [&](int a, int b) { a = find(a); b = find(b); if (a != b) parent[a] = b; };
    std::function<void(const EP&, uint8_t)> walk = [&](const EP& e, uint8_t ctx) {
        if (!e) return;
        if (e->op == Op::Var) { if ((size_t)e->k < nv) maxRead[e->k] = std::max<uint8_t>(maxRead[e->k], ctx ? ctx : 16); return; }
        if (e->op == Op::Low && e->a.size() == 1 && e->a[0]->op == Op::Var) { walk(e->a[0], e->size); return; }
        for (auto& k : e->a) walk(k, 0);
    };
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& st : B.st) {
            if (st.k == SK::Phi) { for (int a : st.phi) if (a >= 0 && st.dst >= 0) unite(a, st.dst); continue; }
            ForEachExpr(const_cast<Stmt&>(st), [&](EP& e) { walk(e, 0); });
        }
        ForEachExpr(B.t, [&](EP& e) { walk(e, 0); });
    }
    // per class: the widest read and the merges defining it (all one width)
    std::vector<uint8_t> clsRead(nv, 0), clsW(nv, 0); std::vector<char> clsMixed(nv, 0);
    for (size_t v = 0; v < nv; ++v) { int c = find((int)v); clsRead[c] = std::max(clsRead[c], maxRead[v]); }
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& st : B.st) {
            if (st.k != SK::Assign || st.dst < 0 || !st.val) continue;
            const EP& x = st.val;
            if (x->op != Op::Intrin || x->size != 16 || x->a.size() != 2 || (x->name != "_mm_movss" && x->name != "_mm_movsd")) continue;
            uint8_t w = x->name == "_mm_movss" ? 4 : 8; int c = find(st.dst);
            if (clsW[c] && clsW[c] != w) clsMixed[c] = 1;
            clsW[c] = w;
        }
    }
    int n = 0;
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& st : B.st) {
            if (st.k != SK::Assign || st.dst < 0 || !st.val) continue;
            const EP& x = st.val;
            if (x->op != Op::Intrin || x->size != 16 || x->a.size() != 2 || (x->name != "_mm_movss" && x->name != "_mm_movsd")) continue;
            int c = find(st.dst); uint8_t w = clsW[c];
            if (clsMixed[c] || !w || clsRead[c] > w) continue;
            st.val = Simplify(Mk(Op::Low, w, { x->a[1] }));
            ++n;
        }
    }
    return n;
}

// `*(gs:[58h] + _tls_index * 8)` (or the var it is held in, through plain copies): the thread-local block pointer. Only the
// compiler's TLS access sequence makes this value -- no C expression of the source yields it -- so a function "returning"
// it left it in rax from a TLS variable access (sub_1800321C0: `tls_298 = a1;`), it did not return it (Calls.cpp).
bool IsTlsBlockPointer(const Function& fn, EP e) {
    const Image* im = SimplifyImage();
    if (!im || !im->tlsIndexRva || !e) return false;
    std::vector<const Stmt*> def(fn.vars.size(), nullptr);
    for (auto& B : fn.b) { if (B.dead) continue; for (auto& s : B.st) if (s.k == SK::Assign && s.dst >= 0 && (size_t)s.dst < def.size() && s.val) def[s.dst] = &s; }
    auto look = [&](EP x) { for (int hop = 0; hop < 8 && x && x->op == Op::Var && (size_t)x->k < def.size() && def[x->k]; ++hop) x = def[x->k]->val; return x; };
    std::function<bool(const EP&)> isIdx = [&](const EP& x0) -> bool {
        EP x = look(x0);
        if (x->op == Op::Load && x->a.size() == 1 && x->a[0]->op == Op::Global && x->a[0]->k == im->tlsIndexRva) return true;
        if ((x->op == Op::ZExt || x->op == Op::SExt || x->op == Op::Low) && x->a.size() == 1) return isIdx(x->a[0]);
        uint64_t c;
        if ((x->op == Op::Mul || x->op == Op::Shl) && x->a.size() == 2) return (isIdx(x->a[0]) && IsConst(x->a[1], &c)) || (x->op == Op::Mul && isIdx(x->a[1]) && IsConst(x->a[0], &c));
        return false;
    };
    auto isBase = [&](const EP& x0) { EP x = look(x0); uint64_t c; return x->op == Op::Intrin && x->name == "__readgsqword" && x->a.size() == 1 && IsConst(x->a[0], &c) && c == 0x58; };
    e = look(e);
    if (e->op == Op::ZExt && e->a.size() == 1) e = look(e->a[0]);
    if (e->op != Op::Load || e->size != 8 || e->a.size() != 1) return false;
    EP ad = look(e->a[0]);
    return ad->op == Op::Add && ad->a.size() == 2 && ((isBase(ad->a[0]) && isIdx(ad->a[1])) || (isIdx(ad->a[0]) && isBase(ad->a[1])));
}

// The thread-local block pointer, rematerialised into its uses. MSVC compiles a `__declspec(thread)` variable access to
// `mov ecx,[_tls_index]; mov rax,gs:[58h]; mov rax,[rax+rcx*8]; ... [rax+OFF]`, and when one function touches several
// TLS variables it keeps the block pointer (or the index) in a register -- so dc printed `v3 = *(gs + idx*8); ... v3 + 0x28`
// and the variable access was lost (the msvc emit only recognises the access written whole, EmitMsvc.cpp MsvcTls: 2,126
// functions compiled to a different addressing form). Within one thread the block pointer is a fixed value: gs:[58h] is
// the TEB's TLS array, and _tls_index (PE TLS directory AddressOfIndex) is written once by the loader. So a var defined
// only from those, constants, and arithmetic/loads over them recomputes to the same value anywhere: substituting the
// definition into each (non-phi) use is exact, and gives back the per-access shape the source had.
// Readable output keeps the TLS block pointer as ONE shared local rather than rematerialising the whole
// gs:[58h]+index*8 load into every use. Default false = rematerialise (what the compilable rebuild's MSVC-TLS
// recognizer needs, and what typed TLS-struct rendering needs). Set true only for readable output with no TLS
// struct type configured -- exactly the case where the raw idiom would otherwise repeat verbatim many times.
static bool g_tlsKeepBlockLocal = false;
void SetTlsKeepBlockLocal(bool on) { g_tlsKeepBlockLocal = on; }

static int RematTlsBlock(Function& fn) {
    const Image* im = SimplifyImage();
    if (!im || !im->tlsIndexRva) return 0;
    const uint64_t idx = im->tlsIndexRva;
    size_t nv = fn.vars.size();
    std::vector<EP> defv(nv);
    for (auto& B : fn.b) { if (B.dead) continue; for (auto& s : B.st) if (s.k == SK::Assign && s.dst >= 0 && (size_t)s.dst < nv && s.val) defv[s.dst] = s.val; }
    // ONLY three values are thread-invariant: the index (`_tls_index`, widened or scaled by a constant), the TLS array
    // base gs:[58h], and the block pointer = a load of exactly base + index. A load at block + OFF is the thread-local
    // VARIABLE's value -- code writes it -- and must stay where it was (moving it past a store changes the program).
    enum : char { kNo = 0, kIdx = 1, kBase = 2, kBlock = 3 };
    std::vector<char> tls(nv, kNo);
    std::function<char(const EP&)> kind = [&](const EP& e) -> char {
        switch (e->op) {
        case Op::Var: return (size_t)e->k < nv ? tls[e->k] : kNo;
        case Op::Intrin: { uint64_t c; return e->name == "__readgsqword" && e->a.size() == 1 && IsConst(e->a[0], &c) && c == 0x58 ? kBase : kNo; }
        case Op::ZExt: case Op::SExt: case Op::Low: return e->a.size() == 1 && kind(e->a[0]) == kIdx ? kIdx : kNo;
        case Op::Mul: case Op::Shl: {
            if (e->a.size() != 2) return kNo;
            uint64_t c;
            if (kind(e->a[0]) == kIdx && IsConst(e->a[1], &c)) return kIdx;
            if (e->op == Op::Mul && kind(e->a[1]) == kIdx && IsConst(e->a[0], &c)) return kIdx;
            return kNo;
        }
        case Op::Load: {
            if (e->a.size() != 1) return kNo;
            const EP& ad = e->a[0];
            if (ad->op == Op::Global && ad->k == idx) return kIdx;                       // _tls_index
            if (e->size == 8 && ad->op == Op::Add && ad->a.size() == 2) {                 // [gs:58h + index*8]
                char k0 = kind(ad->a[0]), k1 = kind(ad->a[1]);
                if ((k0 == kBase && k1 == kIdx) || (k0 == kIdx && k1 == kBase)) return kBlock;
            }
            return kNo;
        }
        default: return kNo;
        }
    };
    for (bool ch = true; ch;) {
        ch = false;
        for (size_t v = 0; v < nv; ++v) if (!tls[v] && defv[v]) { char k = kind(defv[v]); if (k) { tls[v] = k; ch = true; } }
    }
    bool any = false; for (char c : tls) if (c) { any = true; break; }
    if (!any) return 0;
    // Readable mode (g_tlsKeepBlockLocal): still inline the index and the gs base into the block pointer's own
    // definition, but leave the BLOCK pointer itself as the shared local it already was -- so `v = *(gs+idx*8)`
    // prints once and every access reads `*(v + OFF)`, instead of the whole load repeating at each access.
    const bool keepBlock = g_tlsKeepBlockLocal;
    int n = 0;
    std::function<EP(const EP&)> inl = [&](const EP& x) -> EP {
        if (x->op == Op::Var && (size_t)x->k < nv && tls[x->k] && !(keepBlock && tls[x->k] == kBlock)) { ++n; return Subst(defv[x->k], inl); }
        return nullptr;
    };
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) if (s.k != SK::Phi) ForEachExpr(s, [&](EP& e) { e = Subst(e, inl); });
        ForEachExpr(B.t, [&](EP& e) { e = Subst(e, inl); });
    }
    return n;
}

// Division by a constant, recovered from the multiply-by-reciprocal the compiler emitted (MSVC, like every x64
// compiler, never emits idiv/div for `x / 30`: it multiplies by a "magic" reciprocal and shifts). Printed literally
// (`(int)(((__int64)(int)0x88888889 * (int)v1) >> 32) + v1) >> 4`, then `(v2 >> 31) + v2`) the C is unreadable and
// MSVC compiles that text differently (a 64-bit imul) from the `x / 30` the original was built from. Every rewrite is
// PROVEN, not guessed:
//   signed   q + (q >>u W-1), q = (SMulHi(x, M) [+ x]) >>s s      -> x / d   only when (M, s, add) is the canonical
//            Granlund-Montgomery magic for d (Hacker's Delight `magic`, what MSVC/clang/gcc emit); W = 32 or 64
//   unsigned UMulHi(x, M) >>u s, or ((x - t) >>u 1) + t) >>u (s-1) with t = UMulHi(x, M)   -> x / d   only when
//            m = M (+ 2^W for the add form) satisfies m = ceil(2^N / d) and (2^W - 1)(m d - 2^N) < 2^N, N = W + s --
//            the exactness bound: then floor(x m / 2^N) = floor(x / d) for every W-bit x
// x is read at the use site, so it must be a pure expression of SSA values (no load, no call).
#if defined(_WIN32) && defined(__clang__)
// clang-cl lowers 128-bit `/` and `%` to compiler-rt's __udivti3 / __umodti3, which the MSVC libraries the Windows
// build links against do not have (lld-link: undefined symbol __udivti3, from magicdiv below). Restoring division
// by shift and subtract: only the magic-number checks below divide 128-bit values, a few times per recognised site.
static unsigned __int128 RmUDivMod128(unsigned __int128 n, unsigned __int128 d, unsigned __int128* rem) {
    unsigned __int128 q = 0, r = 0;
    if (d == 0) { if (rem) *rem = 0; return 0; }
    for (int i = 127; i >= 0; --i) {
        r = (r << 1) | ((n >> i) & 1);
        if (r >= d) { r -= d; q |= (unsigned __int128)1 << i; }
    }
    if (rem) *rem = r;
    return q;
}
extern "C" unsigned __int128 __udivti3(unsigned __int128 n, unsigned __int128 d) { return RmUDivMod128(n, d, nullptr); }
extern "C" unsigned __int128 __umodti3(unsigned __int128 n, unsigned __int128 d) { unsigned __int128 r; RmUDivMod128(n, d, &r); return r; }
#endif
namespace magicdiv {
using u128 = unsigned __int128;
// canonical signed magic (Hacker's Delight 10-1) for d >= 2, W bits: multiplier (W-bit pattern) and shift
static bool SignedMagic(uint64_t d, int W, uint64_t& M, int& s) {
    const u128 two = (u128)1 << (W - 1);
    const u128 ad = d;
    u128 anc = two - 1 - two % ad;
    int p = W - 1;
    u128 q1 = two / anc, r1 = two - q1 * anc, q2 = two / ad, r2 = two - q2 * ad, delta;
    do {
        ++p;
        q1 <<= 1; r1 <<= 1; if (r1 >= anc) { ++q1; r1 -= anc; }
        q2 <<= 1; r2 <<= 1; if (r2 >= ad) { ++q2; r2 -= ad; }
        delta = ad - r2;
        if (p > 2 * W) return false;
    } while (q1 < delta || (q1 == delta && r1 == 0));
    u128 mask = W == 64 ? ~(u128)0 >> 64 : (((u128)1 << W) - 1);
    M = (uint64_t)((q2 + 1) & mask); s = p - W;
    return true;
}
// m * x / 2^N == x / d for every W-bit x (m may exceed W bits: the add form)
static bool UnsignedExact(u128 m, uint64_t d, int W, int N) {
    if (N >= 127 || d < 2) return false;
    const u128 pN = (u128)1 << N;
    if (m * d < pN) return false;
    u128 e = m * d - pN;
    if (e >= m) return false;                                   // m is not ceil(2^N / d)
    const u128 xmax = W == 64 ? ~(u128)0 >> 64 : (((u128)1 << W) - 1);
    if (e != 0 && xmax > (pN - 1) / e) return false;            // (2^W - 1) e < 2^N
    return true;
}
static uint64_t RoundDiv(u128 num, u128 den) { return den ? (uint64_t)((num + den / 2) / den) : 0; }
}  // namespace magicdiv

static int MagicDivision(Function& fn) {
    bool any = false;
    std::function<void(const EP&)> scan = [&](const EP& e) { if (e->op == Op::SMulHi || e->op == Op::UMulHi) any = true; for (auto& k : e->a) scan(k); };
    for (auto& B : fn.b) { if (B.dead) continue; for (auto& s : B.st) ForEachExpr(s, [&](EP& e) { scan(e); }); ForEachExpr(B.t, [&](EP& e) { scan(e); }); }
    if (!any) return 0;
    std::vector<const Stmt*> def(fn.vars.size(), nullptr);
    for (auto& B : fn.b) { if (B.dead) continue; for (auto& s : B.st) if (s.k == SK::Assign && s.dst >= 0 && s.val) def[s.dst] = &s; }
    auto look = [&](const EP& e) -> EP {
        if (e && e->op == Op::Var && (size_t)e->k < def.size() && def[e->k]) return def[e->k]->val;
        return e;
    };
    std::function<bool(const EP&)> pure = [&](const EP& e) {
        if (e->op == Op::Load || e->op == Op::Call || e->op == Op::Intrin || e->op == Op::Flags || e->op == Op::CC) return false;
        for (auto& k : e->a) if (!pure(k)) return false;
        return true;
    };
    auto cst = [](const EP& e, uint64_t& v) { return IsConst(e, &v); };
    // MulHi(x, C) in either order -> (x, C)
    auto mulhi = [&](const EP& e, Op op, EP& x, uint64_t& M) {
        if (!e || e->op != op || e->a.size() != 2) return false;
        if (cst(e->a[1], M)) { x = e->a[0]; return true; }
        if (cst(e->a[0], M)) { x = e->a[1]; return true; }
        return false;
    };
    int n = 0;
    // x is only MOVED when the match looked through a variable's definition (q or t defined in an earlier statement):
    // then it must be a pure expression of SSA values. Matched within one expression, x stays where it was.
    bool moved = false;
    auto lk = [&](const EP& e) { EP r = look(e); if (r != e) moved = true; return r; };
    auto f = [&](const EP& e) -> EP {
        // ---- signed: q + (q >>u W-1), or that sum narrowed: Low(q) + Low(q >>u W-1) (only the low bits used)
        if (e->op == Op::Add && e->a.size() == 2) {
            for (int o = 0; o < 2; ++o) {
                moved = false;
                EP qa = e->a[o], sb = e->a[1 - o];
                bool narrow = false;
                if (qa->op == Op::Low && sb->op == Op::Low && qa->a.size() == 1 && sb->a.size() == 1) { qa = qa->a[0]; sb = sb->a[0]; narrow = true; }
                const int W = qa->size * 8;
                if ((W != 32 && W != 64) || (!narrow && qa->size != e->size) || (narrow && e->size >= qa->size)) continue;
                const uint64_t mask = W == 64 ? ~0ull : 0xFFFFFFFFull;
                uint64_t sh;
                if (sb->op != Op::Shr || sb->a.size() != 2 || !cst(sb->a[1], sh) || sh != (uint64_t)W - 1 || !ExprEq(sb->a[0], qa)) continue;
                EP q = lk(qa), t = q; uint64_t s = 0;
                if (q->op == Op::Sar && q->a.size() == 2 && cst(q->a[1], s)) t = lk(q->a[0]);
                bool add = false; EP x; uint64_t M = 0;
                if (!mulhi(t, Op::SMulHi, x, M)) {
                    if (t->op != Op::Add || t->a.size() != 2) continue;
                    bool ok = false;
                    for (int k = 0; k < 2 && !ok; ++k) {
                        EP hi = lk(t->a[k]);
                        if (mulhi(hi, Op::SMulHi, x, M) && ExprEq(x, t->a[1 - k])) ok = true;
                    }
                    if (!ok) continue;
                    add = true;
                }
                M &= mask;
                if (x->size != qa->size || (moved && !pure(x)) || s >= (uint64_t)W) continue;
                uint64_t d = magicdiv::RoundDiv((magicdiv::u128)1 << (W + s), M);
                uint64_t Mc; int sc;
                if (d < 2 || !magicdiv::SignedMagic(d, W, Mc, sc) || Mc != M || sc != (int)s) continue;
                if (add != (M >> (W - 1) != 0)) continue;   // the add-back belongs to exactly the multipliers >= 2^(W-1)
                ++n;
                EP div = Mk(Op::SDiv, qa->size, { x, Cst(d, qa->size) });
                return narrow ? Mk(Op::Low, e->size, { div }) : div;
            }
        }
        const int W = e->size * 8;
        if (W != 32 && W != 64) return nullptr;
        const uint64_t mask = W == 64 ? ~0ull : 0xFFFFFFFFull;
        // ---- unsigned: UMulHi(x, M) >>u s   |   (((x - t) >>u 1) + t) >>u (s-1), t = UMulHi(x, M)
        {
            moved = false;
            EP inner = e; uint64_t s = 0;
            if (e->op == Op::Shr && e->a.size() == 2 && cst(e->a[1], s)) inner = lk(e->a[0]);
            else if (e->op != Op::UMulHi) inner = nullptr;
            if (inner) {
                EP x; uint64_t M = 0;
                magicdiv::u128 m = 0; int N = 0; bool ok = false;
                if (mulhi(inner, Op::UMulHi, x, M)) { m = M & mask; N = W + (int)s; ok = true; }
                else if (inner->op == Op::Add && inner->a.size() == 2) {
                    for (int k = 0; k < 2 && !ok; ++k) {
                        EP h = lk(inner->a[k]); EP tv = inner->a[1 - k];
                        uint64_t one;
                        if (h->op != Op::Shr || h->a.size() != 2 || !cst(h->a[1], one) || one != 1) continue;
                        EP sub = lk(h->a[0]);
                        if (sub->op != Op::Sub || sub->a.size() != 2 || !ExprEq(sub->a[1], tv)) continue;
                        if (!mulhi(lk(tv), Op::UMulHi, x, M) || !ExprEq(x, sub->a[0])) continue;
                        m = ((magicdiv::u128)1 << W) + (M & mask); N = W + (int)s + 1; ok = true;
                    }
                }
                if (ok && x->size == e->size && (!moved || pure(x)) && m) {
                    uint64_t d = (uint64_t)((((magicdiv::u128)1 << N) + m - 1) / m);
                    for (uint64_t dd : { d, d - 1, d + 1 })
                        if (dd >= 2 && magicdiv::UnsignedExact(m, dd, W, N)) { ++n; return Mk(Op::UDiv, e->size, { x, Cst(dd, e->size) }); }
                }
            }
        }
        return nullptr;
    };
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) if (s.k != SK::Phi && s.k != SK::Nop) ForEachExpr(s, [&](EP& e) { e = Subst(e, f); });
        ForEachExpr(B.t, [&](EP& e) { e = Subst(e, f); });
    }
    return n;
}

int Optimize(Function& fn) {
    int total = 0;
    DeadCodeElim(fn);
    SplitFlagLoads(fn);
    for (int i = 0; i < 4 && ResolveFlagPhis(fn); ++i) {}
    for (int round = 0; round < 12; ++round) {
        if (round) SplitFlagLoads(fn);
        SimplifyAll(fn);
        int c = RemoveTrivialPhis(fn) + ConstantPhis(fn);
        c += RematImageBase(fn);
        c += RelinkSplitRvas(fn);
        c += PropagateRound(fn);
        c += EqualityFacts(fn);
        c += FoldSignConcat(fn);
        c += NarrowScalarMerges(fn);
        c += MagicDivision(fn);
        c += RematTlsBlock(fn);
        c += DeadCodeElim(fn);
        total += c;
        if (!c) break;
    }
    SimplifyAll(fn);
    RebaseBranchConds(fn);
    return total;
}

} // namespace dc
