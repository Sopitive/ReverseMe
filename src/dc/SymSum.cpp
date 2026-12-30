// dc/SymSum.cpp — the symbolic summary pass (dc/SymSum.h).
#include "dc/SymSum.h"
#include "dc/Dc.h"       // FormatExpr
#include "dc/Passes.h"   // Simplify
#include <algorithm>
#include <functional>
#include <map>
#include <utility>

namespace dc {

// Evaluate an IR expression under the current symbolic environment: every Var is replaced by its
// current symbolic value (an input leaf when it has none), then the result is simplified. Because
// the environment values are themselves already expressed over inputs, this keeps every value a
// formula over the function's inputs.
static EP evalE(const EP& e, const std::map<int, EP>& env) {
    if (!e) return e;
    EP r = Subst(e, [&](const EP& x) -> EP {
        if (x->op == Op::Var) {
            auto it = env.find((int)x->k);
            if (it != env.end()) return it->second;
        }
        return nullptr;   // keep as-is (an input leaf, or a non-Var node Subst recurses into)
    });
    return Simplify(r);
}

// Append, in program order, the external calls a statement performs. dc represents a call either as
// an SK::Call statement or, when it has no tracked clobbers, as an Op::Call folded into an ordinary
// value -- so we find them syntactically in the (pre-substitution) statement value, and show each
// with its arguments evaluated over the current environment. A call used as another call's argument
// is shown inline in that parent rather than listed twice.
static void collectStmtCalls(const EP& raw, const std::map<int, EP>& env, std::vector<EP>& out) {
    if (!raw) return;
    if (raw->op == Op::Call) { out.push_back(evalE(raw, env)); return; }
    for (const auto& a : raw->a) collectStmtCalls(a, env, out);
}

namespace {
struct Walker {
    const Function& fn;
    int maxPaths, maxVisit;
    SymSummary out;

    void emit(std::vector<EP> cond, EP ret, EP retXmm, std::vector<std::pair<EP, EP>> stores,
              std::vector<EP> calls, bool trunc) {
        SymPath p;
        p.cond = std::move(cond); p.ret = ret; p.retXmm = retXmm;
        p.stores = std::move(stores); p.calls = std::move(calls); p.truncated = trunc;
        out.paths.push_back(std::move(p));
        if (trunc) out.complete = false;
    }

    void walk(int bi, int fromPred, std::map<int, EP> env, std::vector<EP> cond,
              std::vector<std::pair<EP, EP>> stores, std::vector<EP> calls, std::map<int, int> visit) {
        if ((int)out.paths.size() >= maxPaths) { out.complete = false; return; }
        if (bi < 0 || bi >= (int)fn.b.size()) return;
        if (++visit[bi] > maxVisit) { emit(std::move(cond), nullptr, nullptr, std::move(stores), std::move(calls), true); return; }
        const Block& B = fn.b[bi];

        for (const Stmt& s : B.st) {
            switch (s.k) {
            case SK::Phi: {
                int pi = -1;
                for (size_t i = 0; i < B.pred.size(); ++i) if (B.pred[i] == fromPred) { pi = (int)i; break; }
                if (s.dst >= 0 && pi >= 0 && pi < (int)s.phi.size()) {
                    int src = s.phi[pi];
                    auto it = env.find(src);
                    env[s.dst] = it != env.end() ? it->second : VarE(src, 8);
                }
                break;
            }
            case SK::Assign:
                collectStmtCalls(s.val, env, calls);
                if (s.dst >= 0) env[s.dst] = evalE(s.val, env);
                break;
            case SK::Store:
                collectStmtCalls(s.addr, env, calls);
                collectStmtCalls(s.val, env, calls);
                stores.emplace_back(evalE(s.addr, env), evalE(s.val, env));
                break;
            case SK::Call: {
                // A call's value is its Op::Call expression (target + arguments); SemInterp.cpp evaluates
                // s.val and writes the result to s.dst plus the clobber defs. We keep it symbolic: evalE
                // resolves the arguments over the inputs and Simplify leaves the Call node uninterpreted,
                // so two summaries that call the same target with equal arguments produce equal values.
                EP cv = s.val ? evalE(s.val, env) : IntrinE("call?", 8, {});
                if (s.val) collectStmtCalls(s.val, env, calls); else calls.push_back(cv);
                if (s.dst >= 0) env[s.dst] = cv;
                for (int dv : s.defs) {
                    if (dv < 0 || dv >= (int)fn.vars.size()) continue;
                    int li = fn.vars[dv].loc;
                    const Loc* l = (li >= 0 && li < (int)fn.locs.size()) ? &fn.locs[li] : nullptr;
                    bool isRet = l && ((l->kind == LocKind::Reg && l->idx == RAX) || (l->kind == LocKind::Xmm && l->idx == 0));
                    env[dv] = isRet ? cv : IntrinE("clob", 8, { cv });   // caller-saved regs: deterministic in the call
                }
                break;
            }
            case SK::Asm:
                for (int d : s.defs) env[d] = UndefE(8);   // raw asm outputs are opaque
                break;
            default: break;
            }
        }

        const Term& T = B.t;
        switch (T.k) {
        case TK::Ret:
            emit(std::move(cond), evalE(T.retVal, env), evalE(T.retXmm, env), std::move(stores), std::move(calls), false);
            return;
        case TK::Jmp:
            if (!B.succ.empty()) walk(B.succ[0], bi, std::move(env), std::move(cond), std::move(stores), std::move(calls), std::move(visit));
            return;
        case TK::Br: {
            EP c = evalE(T.cond, env);
            if (B.succ.size() >= 2) {
                auto ct = cond; ct.push_back(c);
                walk(B.succ[0], bi, env, ct, stores, calls, visit);
                auto cf = std::move(cond); cf.push_back(Simplify(Mk(Op::LNot, 1, { c })));
                walk(B.succ[1], bi, std::move(env), std::move(cf), std::move(stores), std::move(calls), std::move(visit));
            } else if (B.succ.size() == 1) {
                walk(B.succ[0], bi, std::move(env), std::move(cond), std::move(stores), std::move(calls), std::move(visit));
            }
            return;
        }
        case TK::Switch: {
            EP idx = evalE(T.idx, env);
            for (const auto& cs : T.cases) {
                int si = cs.second;
                if (si < 0 || si >= (int)B.succ.size()) continue;
                EP cc;
                for (int64_t v : cs.first) {
                    EP e = Mk(Op::Eq, 1, { idx, Cst((uint64_t)v, idx ? idx->size : 8) });
                    cc = cc ? Mk(Op::LOr, 1, { cc, e }) : e;
                }
                auto ct = cond; if (cc) ct.push_back(Simplify(cc));
                walk(B.succ[si], bi, env, ct, stores, calls, visit);
            }
            if (T.defaultSucc >= 0 && T.defaultSucc < (int)B.succ.size())
                walk(B.succ[T.defaultSucc], bi, std::move(env), std::move(cond), std::move(stores), std::move(calls), std::move(visit));
            return;
        }
        default:   // TailCall / IndirJmp / Unreachable / None: cannot summarise the tail symbolically
            emit(std::move(cond), nullptr, nullptr, std::move(stores), std::move(calls), true);
            return;
        }
    }
};
}  // namespace

SymSummary SymSummarize(const Function& fn, int maxPaths, int maxVisit) {
    Walker w{ fn, maxPaths, maxVisit, {} };
    std::map<int, EP> env;
    w.walk(fn.entry, -1, env, {}, {}, {}, {});
    return std::move(w.out);
}

// ---- canonicalisation + equivalence -----------------------------------------------------------

static std::string locCanonName(const Function& fn, int varId) {
    if (varId < 0 || varId >= (int)fn.vars.size()) return "in:?";
    int li = fn.vars[varId].loc;
    if (li < 0 || li >= (int)fn.locs.size()) return "in:?";
    const Loc& l = fn.locs[li];
    switch (l.kind) {
    case LocKind::Reg:   return std::string("in:") + GprName((int)l.idx);
    case LocKind::Xmm:   return "in:xmm" + std::to_string(l.idx);
    case LocKind::Stack: return "in:stk" + std::to_string(l.idx);
    case LocKind::Flags: return "in:flags";
    default:             return "in:loc" + std::to_string((int)l.kind) + "_" + std::to_string(l.idx);
    }
}

static EP canonE(const Function& fn, const EP& e, const std::function<uint32_t(uint32_t)>& gmap,
                 const std::map<int, int>& varSlot) {
    if (!e) return e;
    return Subst(e, [&](const EP& x) -> EP {
        if (x->op == Op::Var) {
            int id = (int)x->k;
            // A parameter: canonicalise by its ABI slot, not its location. The same logical argument
            // arrives in a register (args 0..3) or on the stack at a frame offset that the two builds'
            // prologues choose differently (args 4+), so a by-location name would spuriously differ.
            auto ps = varSlot.find(id);
            if (ps != varSlot.end()) return IntrinE("arg" + std::to_string(ps->second), x->size, {});
            if (id >= 0 && id < (int)fn.vars.size() && fn.vars[id].version <= 0)   // other live-in value
                return IntrinE(locCanonName(fn, id), x->size, {});
        }
        if (x->op == Op::Global && gmap) {
            uint32_t r = (uint32_t)x->k, m = gmap(r);
            if (m != r) return GlobalE(m);   // remap a moved data/call-target rva to its canonical rva
        }
        // A width view of a call result is a toolchain cosmetic: a status/bool call returns in al with the
        // upper bits ABI-undefined, so one compiler tests `call == 0` and another `Low1(call) == 0`. The
        // call value is an opaque symbol, so drop a width-op wrapped directly around it. (Only around a
        // call/intrinsic -- real arithmetic or a field load keeps its width, so a genuine truncation bug
        // in computed data is still visible.)
        if ((x->op == Op::Low || x->op == Op::ZExt || x->op == Op::SExt || x->op == Op::Bitcast) &&
            !x->a.empty() && x->a[0] && (x->a[0]->op == Op::Call || x->a[0]->op == Op::Intrin))
            return x->a[0];
        return nullptr;
    });
}

SymSummary Canonicalize(const Function& fn, const SymSummary& s, const std::function<uint32_t(uint32_t)>& globalRemap) {
    // var id -> ABI slot, for every parameter (and its out-of-SSA web), so a param compares by position.
    std::map<int, int> varSlot;
    for (const auto& p : fn.params) {
        if (p.var < 0) continue;
        varSlot[p.var] = p.slot;
        if (p.var < (int)fn.vars.size() && fn.vars[p.var].web >= 0) varSlot[fn.vars[p.var].web] = p.slot;
    }
    auto cE = [&](const EP& e) { return canonE(fn, e, globalRemap, varSlot); };
    SymSummary r; r.complete = s.complete; r.note = s.note;
    for (const auto& p : s.paths) {
        SymPath q; q.truncated = p.truncated;
        for (const auto& c : p.cond) q.cond.push_back(cE(c));
        q.ret = cE(p.ret);
        q.retXmm = cE(p.retXmm);
        for (const auto& st : p.stores) q.stores.emplace_back(cE(st.first), cE(st.second));
        for (const auto& cl : p.calls) q.calls.push_back(cE(cl));
        r.paths.push_back(std::move(q));
    }
    return r;
}

// A Function-independent structural key for an expression (over canonical leaves): used to match the
// condition sets of two paths without relying on ExprEq's pointer-chasing across summaries.
static void keyOf(const EP& e, std::string& o) {
    if (!e) { o += '#'; return; }
    o += std::to_string((int)e->op);
    // A call/intrinsic result's width is an ABI cosmetic (al vs rax for a bool/status return), so it is
    // not part of the call's identity -- two builds that use the result at different widths still call
    // the same thing. Every other node keys on its width.
    if (e->op != Op::Call && e->op != Op::Intrin) { o += ':'; o += std::to_string(e->size); }
    if (e->op == Op::Const || e->op == Op::Global || e->op == Op::StackAddr) { o += '='; o += std::to_string(e->k); }
    if (e->op == Op::FConst) { o += 'f'; o += std::to_string(e->f); }
    if (e->op == Op::Var) { o += 'v'; o += std::to_string(e->k); }
    if (!e->name.empty()) { o += '@'; o += e->name; }
    o += '(';
    for (const auto& c : e->a) keyOf(c, o);
    o += ')';
}

// The canonical key of a path's condition set (order-independent conjunction).
static std::string condKey(const SymPath& p) {
    std::vector<std::string> ks;
    for (const auto& c : p.cond) { std::string k; keyOf(c, k); ks.push_back(std::move(k)); }
    std::sort(ks.begin(), ks.end());
    std::string o;
    for (const auto& k : ks) { o += k; o += '&'; }
    return o;
}

static bool containsUndef(const EP& e) {
    if (!e) return false;
    if (e->op == Op::Undef) return true;
    for (const auto& c : e->a) if (containsUndef(c)) return true;
    return false;
}
static bool pathHasUndef(const SymPath& p) {
    for (const auto& c : p.cond) if (containsUndef(c)) return true;
    if (containsUndef(p.ret) || containsUndef(p.retXmm)) return true;
    for (const auto& st : p.stores) if (containsUndef(st.first) || containsUndef(st.second)) return true;
    for (const auto& c : p.calls) if (containsUndef(c)) return true;
    return false;
}

// Structural equality over the canonical key. We cannot use ExprEq here: it treats side-effecting
// expressions (calls) as never-equal (right for the simplifier's CSE, wrong for a semantic compare),
// and it keys on pointer identity for some nodes. keyOf is call-aware and ignores `ip` provenance, so
// two calls to the same target with the same arguments compare equal.
static bool epEq(const EP& x, const EP& y) {
    std::string kx, ky; keyOf(x, kx); keyOf(y, ky); return kx == ky;
}

// Return values compare modulo width: a function that writes eax leaves rax's upper 32 bits
// ABI-undefined, so `0:4` and `0:8` (and `eax`-value vs its zero-extension) are the same result. We
// compare the low min(width) bytes -- the architecturally-meaningful part -- which treats a width-only
// re-typing (original 32-bit return vs a rebuild's __int64) as equal while still catching a real
// difference in the significant bits. (This is the `~ret-upper-undef` allowance the seeded gate makes.)
static bool retEq(const EP& x, const EP& y) {
    if (epEq(x, y)) return true;
    if (!x || !y) return false;
    uint8_t w = x->size < y->size ? x->size : y->size;
    if (w == 0 || (w == x->size && w == y->size)) return false;
    return epEq(Simplify(Mk(Op::Low, w, { x })), Simplify(Mk(Op::Low, w, { y })));
}

// Compare the observable effects of two paths already matched by condition. Returns "" on agreement,
// else a one-line description of the first field that differs (printed with the respective fn).
static std::string diffEffects(const Function& fa, const SymPath& a, const Function& fb, const SymPath& b) {
    if (!retEq(a.ret, b.ret))
        return "  return (rax):\n    A: " + (a.ret ? FormatExpr(fa, a.ret) : std::string("(none)")) +
               "\n    B: " + (b.ret ? FormatExpr(fb, b.ret) : std::string("(none)"));
    if (!retEq(a.retXmm, b.retXmm))
        return "  return (xmm0):\n    A: " + (a.retXmm ? FormatExpr(fa, a.retXmm) : std::string("(none)")) +
               "\n    B: " + (b.retXmm ? FormatExpr(fb, b.retXmm) : std::string("(none)"));
    if (a.stores.size() != b.stores.size())
        return "  store count: A=" + std::to_string(a.stores.size()) + " B=" + std::to_string(b.stores.size());
    for (size_t i = 0; i < a.stores.size(); ++i)
        if (!epEq(a.stores[i].first, b.stores[i].first) || !epEq(a.stores[i].second, b.stores[i].second))
            return "  store #" + std::to_string(i) + ":\n    A: mem[" + FormatExpr(fa, a.stores[i].first) + "] = " + FormatExpr(fa, a.stores[i].second) +
                   "\n    B: mem[" + FormatExpr(fb, b.stores[i].first) + "] = " + FormatExpr(fb, b.stores[i].second);
    if (a.calls.size() != b.calls.size())
        return "  call count: A=" + std::to_string(a.calls.size()) + " B=" + std::to_string(b.calls.size());
    for (size_t i = 0; i < a.calls.size(); ++i)
        if (!epEq(a.calls[i], b.calls[i]))
            return "  call #" + std::to_string(i) + ":\n    A: " + FormatExpr(fa, a.calls[i]) +
                   "\n    B: " + FormatExpr(fb, b.calls[i]);
    return "";
}

int SymCompare(const Function& fa, const SymSummary& a, const Function& fb, const SymSummary& b, std::string& report) {
    if (getenv("SYMEQ_DUMP")) {   // debug: show both canonicalised summaries so a mismatch is visible
        fprintf(stderr, "---- A ----\n%s\n---- B ----\n%s\n",
                FormatSymSummary(fa, a).c_str(), FormatSymSummary(fb, b).c_str());
    }
    // Match each A-path to a B-path by condition set; a B-path is consumed by at most one A-path.
    std::vector<char> usedB(b.paths.size(), 0);
    std::vector<std::string> bkeys(b.paths.size());
    for (size_t j = 0; j < b.paths.size(); ++j) bkeys[j] = condKey(b.paths[j]);

    bool diverged = false, inconclusive = false;
    std::string firstDiff;
    int matched = 0;

    auto note = [&](const std::string& s) { if (firstDiff.empty()) firstDiff = s; };

    for (size_t i = 0; i < a.paths.size(); ++i) {
        std::string ak = condKey(a.paths[i]);
        int mj = -1;
        for (size_t j = 0; j < b.paths.size(); ++j)
            if (!usedB[j] && bkeys[j] == ak) { mj = (int)j; break; }
        if (mj < 0) {
            if (a.paths[i].truncated) inconclusive = true;
            else { diverged = true;
                note("A has a path B does not (condition set unmatched):\n  when:\n" +
                     [&]{ std::string w; for (const auto& c : a.paths[i].cond) w += "    " + FormatExpr(fa, c) + "\n"; return w.empty() ? std::string("    always\n") : w; }()); }
            continue;
        }
        usedB[mj] = 1; ++matched;
        std::string d = diffEffects(fa, a.paths[i], fb, b.paths[mj]);
        if (!d.empty()) {
            if (a.paths[i].truncated || b.paths[mj].truncated) inconclusive = true;
            else { diverged = true; note("matched paths differ:\n" + d); }
        } else if (pathHasUndef(a.paths[i]) || pathHasUndef(b.paths[mj])) {
            inconclusive = true;
        }
    }
    for (size_t j = 0; j < b.paths.size(); ++j)
        if (!usedB[j]) {
            if (b.paths[j].truncated) inconclusive = true;
            else { diverged = true;
                note("B has a path A does not (condition set unmatched):\n  when:\n" +
                     [&]{ std::string w; for (const auto& c : b.paths[j].cond) w += "    " + FormatExpr(fb, c) + "\n"; return w.empty() ? std::string("    always\n") : w; }()); }
        }

    if (!a.complete || !b.complete) inconclusive = true;

    int verdict = diverged ? 1 : (inconclusive ? 2 : 0);
    report = "symbolic equivalence: ";
    report += verdict == 0 ? "EQUIVALENT" : verdict == 1 ? "DIVERGENT" : "INCONCLUSIVE";
    report += "  (A " + std::to_string(a.paths.size()) + " path(s), B " + std::to_string(b.paths.size()) +
              ", " + std::to_string(matched) + " matched)\n";
    if (verdict == 1) report += "\nfirst divergence:\n" + firstDiff + "\n";
    else if (verdict == 2) {
        report += "\nno divergence found, but the proof is incomplete:\n";
        if (!a.complete || !b.complete) report += "  - a summary was truncated (loop unroll / path cap)\n";
        report += "  - unmatched truncated paths or unmodeled effects (inline asm / undef) prevent a sound claim\n";
    }
    return verdict;
}

int SymCompareEffects(const Function& fa, const SymSummary& a, const Function& fb, const SymSummary& b, std::string& report) {
    // Gather each side's distinct effect shapes, keyed structurally, with a readable rendering kept for
    // the report. An effect is a store (addr=val), a call, or a non-null return value.
    auto gather = [](const Function& fn, const SymSummary& s, std::map<std::string, std::string>& out, bool& trunc, bool& undef) {
        for (const auto& p : s.paths) {
            if (p.truncated) trunc = true;
            if (pathHasUndef(p)) undef = true;
            auto add = [&](char tag, const EP& a1, const EP& a2, const std::string& disp) {
                std::string k; k += tag; keyOf(a1, k); if (a2) { k += '='; keyOf(a2, k); }
                out.emplace(std::move(k), disp);
            };
            if (p.ret)    add('R', p.ret, nullptr, "return = " + FormatExpr(fn, p.ret));
            if (p.retXmm) add('X', p.retXmm, nullptr, "return(xmm) = " + FormatExpr(fn, p.retXmm));
            for (const auto& st : p.stores) add('S', st.first, st.second, "mem[" + FormatExpr(fn, st.first) + "] = " + FormatExpr(fn, st.second));
            for (const auto& c : p.calls)   add('C', c, nullptr, FormatExpr(fn, c));
        }
    };
    std::map<std::string, std::string> ea, eb;
    bool trunc = false, undef = false;
    gather(fa, a, ea, trunc, undef);
    gather(fb, b, eb, trunc, undef);

    std::vector<std::string> onlyA, onlyB;
    for (const auto& kv : ea) if (!eb.count(kv.first)) onlyA.push_back(kv.second);
    for (const auto& kv : eb) if (!ea.count(kv.first)) onlyB.push_back(kv.second);

    bool diff = !onlyA.empty() || !onlyB.empty();
    int verdict = diff ? 1 : (trunc || undef ? 2 : 0);
    report = "symbolic effect-set: ";
    report += verdict == 0 ? "EQUIVALENT" : verdict == 1 ? "DIVERGENT" : "INCONCLUSIVE";
    report += "  (A " + std::to_string(ea.size()) + " effect(s), B " + std::to_string(eb.size()) +
              ", " + std::to_string(ea.size() - onlyA.size()) + " shared)\n";
    auto dump = [&](const char* side, std::vector<std::string>& v) {
        if (v.empty()) return;
        std::sort(v.begin(), v.end());
        report += std::string("\neffects only in ") + side + ":\n";
        size_t n = 0;
        for (const auto& s : v) { if (n++ >= 20) { report += "  ... (" + std::to_string(v.size() - 20) + " more)\n"; break; } report += "  " + s + "\n"; }
    };
    if (diff) { dump("A", onlyA); dump("B", onlyB); }
    else if (verdict == 2) report += "\nno effect difference, but a summary was truncated / had unmodeled effects, so not a proof\n";
    return verdict;
}

std::string FormatSymSummary(const Function& fn, const SymSummary& s) {
    std::string o = "symbolic summary: " + std::to_string(s.paths.size()) + " path(s)";
    if (!s.complete) o += "  (incomplete: loop back-edge or path cap)";
    o += "\n";
    int i = 0;
    for (const auto& p : s.paths) {
        o += "\npath " + std::to_string(i++) + (p.truncated ? "  [truncated]" : "") + ":\n";
        if (p.cond.empty()) o += "  when: always\n";
        else { o += "  when:\n"; for (const auto& c : p.cond) o += "    " + FormatExpr(fn, c) + "\n"; }
        if (p.ret) o += "  rax  = " + FormatExpr(fn, p.ret) + "\n";
        if (p.retXmm) o += "  xmm0 = " + FormatExpr(fn, p.retXmm) + "\n";
        for (const auto& st : p.stores) o += "  mem[" + FormatExpr(fn, st.first) + "] = " + FormatExpr(fn, st.second) + "\n";
        for (const auto& c : p.calls) o += "  " + FormatExpr(fn, c) + "\n";
    }
    return o;
}

}  // namespace dc
