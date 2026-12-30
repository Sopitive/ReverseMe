// dc/PtrParams.cpp — which integer parameters are pointers (ParamInfo::ptr), and to what scalar.
//
// The IR types nothing: every value is an integer of some width. A parameter is a pointer when the
// function (a) addresses memory through it (`*(T *)(a1 + k)`, `*(T *)(a1 + i * 8)`), (b) passes it where
// a direct callee's summary says a pointer is expected, or (c) copies it (copies, phis, `a1 + k`) into
// a value that is. One positive use is enough: an integer is never a memory base. The scalar it points
// to is the element type whose accesses print without a cast (`a1[2]`, `*a3`): _BYTE .. _QWORD, float,
// double; `void *` (kind 7) when the pointer is stepped (`a1 += 8`), has arithmetic outside an address, or its accesses disagree.
// One scalar type per pointer means two typed functions only meet at a cast when the same memory is read as different widths.
// Printing only (EmitTypes.cpp); the IR and the semantic gate never see it.
#include "dc/Passes.h"
#include <functional>
#include <map>
#include <string>
#include <numeric>
#include <cstdio>
#include <cstdlib>

namespace dc {

namespace {
// an operand scaled or widened like an index, never a base: `i * 8`, `i << 3`, `(unsigned)i`, `(int)i`
bool IndexLike(const EP& e) {
    switch (e->op) {
    case Op::Mul: case Op::Shl: case Op::ZExt: case Op::SExt: case Op::Low: return true;
    default: return false;
    }
}
struct Acc { int64_t off; uint8_t size; bool fl; int scale; bool lea = false; };   // scale 0: p + off, else p + i * scale + off; lea: the address p + off itself
} // namespace

std::string PtrElemName(int k) {
    static const char* n[] = { "void", "_BYTE", "_WORD", "_DWORD", "_QWORD", "float", "double", "void" };
    return n[k >= 1 && k <= 7 ? k : 0];
}

bool IndexedBase(const EP& e, EP& p, EP& i) {
    if (e->op != Op::Add || e->a.size() != 2) return false;
    for (int j = 0; j < 2; ++j) {
        const EP &x = e->a[j], &y = e->a[1 - j];
        if (x->op != Op::Var || x->size != 8 || IsConst(y)) continue;
        uint64_t c = 0;
        if (y->op == Op::Mul && IsConst(y->a[1], &c) && (c == 1 || c == 2 || c == 4 || c == 8)) { p = x; i = y->a[0]; return true; }
        if (y->op == Op::Shl && IsConst(y->a[1], &c) && c < 4) { p = x; i = y->a[0]; return true; }
        if ((y->op == Op::ZExt || y->op == Op::SExt) && y->a[0]->op != Op::Const) { p = x; i = y; return true; }
    }
    return false;
}

int IndexScale(const EP& e) {
    for (int j = 0; j < 2; ++j) {
        const EP& y = e->a[1 - j]; uint64_t c = 0;
        if (e->a[j]->op != Op::Var) continue;
        if (y->op == Op::Mul && IsConst(y->a[1], &c)) return (int)c;
        if (y->op == Op::Shl && IsConst(y->a[1], &c)) return 1 << c;
    }
    return 1;
}

void InferPointerParams(Function& fn, const SummaryFn& sum) {
    const size_t nv = fn.vars.size();
    std::vector<char> ptr(nv, 0);
    bool changed = false;
    // v is used as (the base of) an address
    std::function<void(const EP&)> base = [&](const EP& a) {
        if (!a) return;
        if (a->op == Op::Var) { if (a->size == 8 && !ptr[a->k]) { ptr[a->k] = 1; changed = true; } return; }
        if (a->op == Op::Add && a->a.size() == 2) {
            const EP &x = a->a[0], &y = a->a[1];
            if (IsConst(y)) base(x);
            else if (IsConst(x)) base(y);
            else if (IndexLike(y) && !IndexLike(x)) base(x);
            else if (IndexLike(x) && !IndexLike(y)) base(y);
            else if (x->op == Op::Add && IndexLike(y)) base(x);
            return;
        }
        if (a->op == Op::Sub && a->a.size() == 2 && IsConst(a->a[1])) base(a->a[0]);
    };
    // copies and phis: variables that are one value for typing (union-find); and what accesses go through them
    std::vector<int> uf(nv); std::iota(uf.begin(), uf.end(), 0);
    std::function<int(int)> find = [&](int x) { while (uf[x] != x) x = uf[x] = uf[uf[x]]; return x; };
    auto join = [&](int x, int y) { x = find(x); y = find(y); if (x != y) uf[y] = x; };
    std::map<int, std::vector<Acc>> accs;
    std::vector<char> arith(nv, 0), stepped(nv, 0);
    auto access = [&](const EP& addr, uint8_t size, bool fl) {
        if (size > 8 || !addr) return;
        EP b = addr; int64_t k = 0; uint64_t c = 0;
        if (addr->op == Op::Add && IsConst(addr->a[1], &c)) { b = addr->a[0]; k = SignExt(c, addr->a[1]->size); }
        else if (addr->op == Op::Add && IsConst(addr->a[0], &c)) { b = addr->a[1]; k = SignExt(c, addr->a[0]->size); }
        else if (addr->op == Op::Sub && IsConst(addr->a[1], &c)) { b = addr->a[0]; k = -SignExt(c, addr->a[1]->size); }
        EP p, i;
        if (b->op == Op::Var && b->size == 8) accs[(int)b->k].push_back({ k, size, fl, 0 });
        else if (IndexedBase(b, p, i)) accs[(int)p->k].push_back({ k, size, fl, IndexScale(b) });
    };
    std::function<void(const EP&)> walk;
    // an address: its base variable is the access, not arithmetic; the rest is walked
    auto walkAddr = [&](const EP& a) {
        if (a->op == Op::Add || a->op == Op::Sub) { for (auto& x : a->a) if (x->op != Op::Var) walk(x); }
        else if (a->op != Op::Var) walk(a);
    };
    walk = [&](const EP& e) {
        if (!e) return;
        if (e->op == Op::Load && !e->a.empty()) { base(e->a[0]); access(e->a[0], e->size, e->ty == Ty::Float); walkAddr(e->a[0]); return; }
        else if (e->op == Op::Call && e->name.empty() && e->a[0]->op == Op::Global) {
            const Summary* s = sum((uint32_t)e->a[0]->k);
            if (s && s->known)
                for (size_t i = 1; i < e->a.size() && i - 1 < s->params.size(); ++i)
                    if (s->params[i - 1].ptr) base(e->a[i]);
        }
        else if (e->op == Op::Call && !e->name.empty()) {   // an import whose prototype is known (ImportProtos.cpp)
            const Summary* s = LookupImportProto(e->name) ? ImportSummary(e->name) : nullptr;
            if (s)
                for (size_t i = 1; i < e->a.size() && i - 1 < s->params.size(); ++i)
                    if (s->params[i - 1].ty == Ty::Ptr) base(e->a[i]);
        }
        else if ((e->op == Op::Add || e->op == Op::Sub) && e->a.size() == 2) {
            uint64_t c = 0;
            for (int j = 0; j < 2; ++j) {
                const EP& x = e->a[j];
                if (x->op != Op::Var || x->size != 8) continue;
                // p + k: the address of an element when k is a multiple of the element size (`p + 3`), not arithmetic on p
                if (IsConst(e->a[1 - j], &c) && (e->op == Op::Add || j == 0)) {
                    int64_t k = SignExt(c, e->a[1 - j]->size); if (e->op == Op::Sub) k = -k;
                    Acc a{ k, 0, false, 0 }; a.lea = true; accs[(int)x->k].push_back(a);
                } else arith[x->k] = 1;
            }
        }
        for (auto& x : e->a) walk(x);
    };
    // definitions, to follow a pointer value back to the parameter it was copied from
    struct Def { const Stmt* s = nullptr; };
    std::vector<Def> def(nv);
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) {
            if (s.k == SK::Store) {
                bool fl = s.val && (s.val->ty == Ty::Float || IsFloatOp(s.val->op));
                base(s.addr); access(s.addr, s.size, fl); walkAddr(s.addr); walk(s.val); continue;
            }
            if (s.dst >= 0 && s.k == SK::Call) def[s.dst].s = &s;   // a call result: a definition for the return analysis
            if (s.dst >= 0 && (s.k == SK::Assign || s.k == SK::Phi)) {
                def[s.dst].s = &s;
                if (s.k == SK::Phi) { for (int p : s.phi) if (p >= 0) join(s.dst, p); }
                else if (s.val && s.val->op == Op::Var && s.val->size == 8) join(s.dst, (int)s.val->k);
                else if (s.val && s.size == 8 && fn.vars[s.dst].size == 8) stepped[s.dst] = 1;   // v = expr: not a plain copy
            }
            walk(s.val);
            for (auto& u : s.uses) walk(u);
        }
        walk(B.t.cond); walk(B.t.retVal); walk(B.t.idx);
    }
    for (int round = 0; changed && round < 16; ++round) {
        changed = false;
        for (size_t v = 0; v < nv; ++v) {
            if (!ptr[v] || !def[v].s) continue;
            const Stmt& s = *def[v].s;
            if (s.k == SK::Phi) { for (int p : s.phi) if (p >= 0 && fn.vars[p].size == 8 && !ptr[p]) { ptr[p] = 1; changed = true; } }
            else base(s.val);   // v = a1 (copy), v = a1 + k
        }
        for (size_t v = 0; v < nv; ++v) {   // forward: v = p, v = p + k with p a pointer
            if (ptr[v] || !def[v].s || def[v].s->k != SK::Assign || fn.vars[v].size != 8) continue;
            const EP& e = def[v].s->val; if (!e) continue;
            const EP* x = e->op == Op::Var ? &e : (e->op == Op::Add && e->a.size() == 2 && IsConst(e->a[1])) ? &e->a[0] : nullptr;
            if (x && (*x)->op == Op::Var && ptr[(*x)->k]) { ptr[v] = 1; changed = true; }
        }
    }
    // a pointer return: some returned value is an address (a pointer variable, a global, a pointer-returning call,
    // a pointer plus an offset) and none is an integer; a loaded 8-byte value, an unknown call's result and an
    // unproven parameter are neutral (a C function has one return type, so the proof of one return types the rest)
    if (fn.retSize == 8 && !fn.retFloat && !fn.noReturn) {
        std::map<int, int> kmemo;   // per variable (a phi web re-reads its sources: not exponential in the depth)
        std::function<int(const EP&, int)> kind = [&](const EP& e, int depth) -> int {   // 1 pointer, 0 neutral, -1 not a pointer
            uint64_t c = 0;
            if (IsConst(e, &c)) return c == 0 ? 0 : -1;
            if (e->size != 8 || depth > 6) return e->size == 8 ? 0 : -1;
            switch (e->op) {
            case Op::Global: case Op::StackAddr: return 1;
            case Op::Var: {
                if (ptr[e->k]) return 1;
                const Stmt* s = def[e->k].s;
                if (!s) return 0;   // a parameter or a live-in: its own type
                auto m = kmemo.find((int)e->k);
                if (m != kmemo.end()) return m->second;
                kmemo[(int)e->k] = 0;   // a loop-carried phi: neutral while it is being decided
                int r = 0;
                if (s->k == SK::Phi) {
                    for (int p : s->phi) { if (p < 0) continue; int k = kind(VarE(p, 8), depth + 1); if (k < 0) { r = -1; break; } r = std::max(r, k); }
                } else r = s->val ? kind(s->val, depth + 1) : -1;
                kmemo[(int)e->k] = r;
                return r;
            }
            case Op::Load: return e->ty == Ty::Float ? -1 : 0;
            case Op::Add: {
                if (e->a.size() != 2) return -1;
                int x = kind(e->a[0], depth + 1), y = kind(e->a[1], depth + 1);
                if (x == 1 && y != 1) return 1;
                if (y == 1 && x != 1) return 1;
                if (x == 0 && y == 0 && (IndexLike(e->a[0]) != IndexLike(e->a[1]) || IsConst(e->a[0]) || IsConst(e->a[1]))) return 0;
                return -1;
            }
            case Op::Sub: {
                if (e->a.size() != 2) return -1;
                return kind(e->a[0], depth + 1) == 1 && IsConst(e->a[1]) ? 1 : -1;
            }
            case Op::Call: {
                if (!e->name.empty()) { const ImportProto* ip = LookupImportProto(e->name); return !ip ? 0 : (ip->ret == 'p' || ip->ret == 's' || ip->ret == 'w') ? 1 : -1; }
                if (e->a[0]->op != Op::Global) return 0;
                const Summary* s = sum((uint32_t)e->a[0]->k);
                return !s || !s->known ? 0 : s->retPtr ? 1 : s->retSize == 8 ? 0 : -1;
            }
            case Op::Ite: { int x = kind(e->a[1], depth + 1), y = kind(e->a[2], depth + 1); return x < 0 || y < 0 ? -1 : std::max(x, y); }
            default: return -1;
            }
        };
        bool any = false, bad = false;
        for (auto& B : fn.b) {
            if (B.dead || B.t.k != TK::Ret || !B.t.retVal) continue;
            int k = kind(B.t.retVal, 0);
            if (k < 0) bad = true; else if (k > 0) any = true;
        }
        fn.retPtr = any && !bad;
    }
    // the scalar each parameter points to
    static const int kSize[] = { 1, 1, 2, 4, 8, 4, 8 };
    for (auto& p : fn.params) {
        if (p.var < 0 || p.isFloat || p.size != 8 || !ptr[p.var]) continue;
        const int root = find(p.var);
        bool step = false;
        std::vector<Acc> all; bool ar = false;
        for (size_t v = 0; v < nv; ++v) {
            if (find((int)v) != root) continue;
            if (stepped[v]) step = true;
            if (arith[v]) ar = true;
            auto it = accs.find((int)v);
            if (it != accs.end()) all.insert(all.end(), it->second.begin(), it->second.end());
        }
        // the element type when every access agrees on it, else `void *` (converts to and from any pointer)
        int bestK = 7, bestC = 1 << 30;
        bool real = false; for (const Acc& a : all) real |= !a.lea;
        for (int e = 1; e <= 6 && !step && !ar && real; ++e) {
            const int sz = kSize[e]; const bool fe = e >= 5;
            int c = 0, realMis = 0;
            for (const Acc& a : all) {
                if (a.lea) { if (a.off % sz) c += 1; continue; }
                bool m = a.size == sz && a.fl == fe && a.off % sz == 0 && (a.scale == 0 || a.scale == sz);
                if (!m) { c += sz == 1 ? 1 : (a.scale == 0 && a.size && a.off % a.size == 0) ? 1 : 2; ++realMis; }
            }
            // typed only when EVERY memory access through it reads that one scalar (an array of it). One base read at
            // several widths is a struct: as `_DWORD *` it printed a1[406], *((_WORD *)a1 + 801), *((_QWORD *)a1 + 201)
            // -- three index scales for one object, nothing a reader can line up. As `void *` every access prints at its
            // byte offset (*(_WORD *)(a1 + 0x642)), the form struct recovery and the field tables use.
            if (!realMis && c < bestC && (int)all.size() > 2 * c) { bestC = c; bestK = e; }
        }
        p.ptr = (uint8_t)bestK;
    }
}


// ---- pointer-parameter access extents -------------------------------------------------------------------------------
// A caller that passes the address of a frame object needs the object's size: the decompiler cannot see the callee's
// writes, so the object ran to the next escaped address or the frame's top (a 16-byte TValue printed as a 24-byte
// padded struct, a 4-byte out-parameter as an __int64), and MSVC laid the rebuilt frame out bigger (Halo Wars: 178
// functions). Here: the bytes [p, p + extent) a pointer parameter can reach -- constant-offset loads and stores, and
// what callees do with it (their own extents) -- or 0 for anything else (stored, returned, indexed, phi'd, an unknown
// callee).
void InferParamExtents(Function& fn, const SummaryFn& sum) {
    for (auto& p : fn.params) { p.extent = 0; p.readOnly = false; }
    for (size_t pi = 0; pi < fn.params.size(); ++pi) {
        ParamInfo& P = fn.params[pi];
        if (P.isFloat || P.size != 8 || P.var < 0) continue;
        std::map<int, int64_t> D; D[P.var] = 0;   // vars that are p + offset
        auto pat = [&](const EP& a, int64_t& off) -> bool {   // a == p + off ?
            if (!a) return false;
            if (a->op == Op::Var) { auto it = D.find((int)a->k); if (it == D.end()) return false; off = it->second; return true; }
            uint64_t c = 0;
            if (a->op == Op::Add && a->a.size() == 2 && a->a[0]->op == Op::Var && IsConst(a->a[1], &c)) {
                auto it = D.find((int)a->a[0]->k); if (it == D.end()) return false; off = it->second + SignExt(c, a->a[1]->size); return true;
            }
            return false;
        };
        // copies p + c (to a fixpoint)
        for (int it = 0; it < 8; ++it) {
            bool ch = false;
            for (auto& B : fn.b) { if (B.dead) continue; for (auto& s : B.st) {
                int64_t o; if (s.k == SK::Assign && s.dst >= 0 && !D.count(s.dst) && pat(s.val, o)) { D[s.dst] = o; ch = true; } } }
            if (!ch) break;
        }
        int64_t ext = 0; bool bad = false, wrote = false;
        auto note = [&](int64_t lo, int64_t sz) { if (lo < 0 || sz <= 0 || lo + sz > 0xFFFF) bad = true; else ext = std::max(ext, lo + sz); };
        std::function<void(const EP&)> visit = [&](const EP& e) {
            if (!e || bad) return;
            int64_t o;
            if (e->op == Op::Var) { if (D.count((int)e->k)) bad = true; return; }
            if (e->op == Op::Load && e->a.size() == 1) { if (pat(e->a[0], o)) { note(o, e->size); return; } visit(e->a[0]); return; }
            if (e->op == Op::Call) {
                const Summary* cs = e->a.size() && e->a[0]->op == Op::Global && sum ? sum((uint32_t)e->a[0]->k) : nullptr;
                for (size_t j = 1; j < e->a.size(); ++j) {
                    if (pat(e->a[j], o)) {
                        size_t slot = j - 1;
                        uint16_t ce = cs && cs->known && slot < cs->params.size() ? cs->params[slot].extent : 0;
                        if (!ce) { bad = true; return; }
                        note(o, ce); wrote |= !cs->params[slot].readOnly;
                    } else visit(e->a[j]);
                }
                return;
            }
            if (IsCmpOp(e->op)) { for (auto& k : e->a) { if (pat(k, o)) continue; visit(k); } return; }   // a null / range check
            for (auto& k : e->a) visit(k);
        };
        for (auto& B : fn.b) {
            if (B.dead || bad) continue;
            for (auto& s : B.st) {
                if (bad) break;
                if (s.k == SK::Nop) continue;
                if (s.k == SK::Phi) { for (int a : s.phi) if (D.count(a)) bad = true; continue; }
                if (s.k == SK::Asm) { wrote = true; for (auto& u : s.uses) visit(u); continue; }
                int64_t o;
                if (s.k == SK::Assign && s.dst >= 0 && D.count(s.dst) && pat(s.val, o)) continue;   // a copy p + c (followed through D)
                if (s.k == SK::Store) { if (pat(s.addr, o)) { note(o, s.size); wrote = true; } else visit(s.addr); visit(s.val); continue; }
                if (s.val) visit(s.val);   // (a call statement's value is the Call itself; its args / candidate lists repeat it)
            }
            if (bad) break;
            visit(B.t.cond); visit(B.t.retVal); visit(B.t.retXmm); visit(B.t.idx);
            if (B.t.k == TK::TailCall || B.t.k == TK::IndirJmp) bad = true;   // passed on where this cannot see
        }
        if (!bad && ext > 0) { P.extent = (uint16_t)ext; P.readOnly = !wrote; }
        if (getenv("REVERSEME_DC_TRACE")) fprintf(stderr, "[dc] param extent 0x%X a%zu: %s\n", fn.rva, pi + 1, bad ? "unknown" : std::to_string(ext).c_str());
    }
}
} // namespace dc
