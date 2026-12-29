// dc/Devirt.cpp — devirtualise calls whose vtable is known inside the function.
//
//   [&frame[-4680]]:8 = &c_http_post_stream::vftable        (inlined constructor)
//   ...
//   rax = [&frame[-4680]]:8 ; call [rax + 0x28]              ->  call sub_140BDDBE0 (slot 5)
//
// Runs on SSA, before ResolveCalls, so the devirtualised call is resolved against the
// callee's summary like any direct call (arity, float params, return kind, clobbers).
// The vtable is found either through SSA values alone (the vtable address flows in a
// register / promoted slot) or as the value of the nearest store to the object's
// vtable cell on EVERY path back from the call. The walk fails (the call stays
// indirect) on: the entry block, a store that may overlap the cell, a direct call or
// an `__asm` that receives the object's address (a constructor or destructor
// rewrites the vtable), or a stored value that is not a constant vtable address.
// Calls through the object's own vtable are allowed in between: C++ fixes the
// dynamic type of a live object. Stores through unrelated pointers are assumed not
// to hit a frame object whose address they were not derived from.
// The target must be read-only data holding a pointer to a function start, so the
// rewritten call computes exactly what the machine code computes.
#include "dc/Passes.h"
#include "dc/Image.h"
#include "dc/ClassHier.h"
#include "dc/VtFacts.h"
#include "dc/Lift.h"
#include <map>
#include <unordered_map>
#include <algorithm>
#include <set>
#include <functional>
#include <cstdio>
#include <cstdlib>
#include <atomic>
#include <chrono>

namespace dc {

namespace {

// Lowest frame offset a pointer expression can hold.  st: 0 not frame-derived, 1 frame (>= v),
// 2 unknown (may be a frame address), 3 a cycle back to a phi being evaluated, offset v from it.
struct MinF { int st = 0; int64_t v = 0; };
struct MinMemo { struct Ent { MinF r; int rel; std::vector<int> vis; }; std::unordered_map<int, Ent> m; };

struct Ctx {
    Function& fn; const Image& im; const SummaryFn* sum = nullptr;
    bool closed = false;                         // level >= 2: constructor / factory effects and module facts may be used
    uint32_t entryVt[4] = { 0, 0, 0, 0 }; int entryCls[4] = { -1, -1, -1, -1 };
    std::set<uint64_t> vcallIps;                 // indirect call sites (before any rewriting), level >= 2
    mutable bool usedExtra = false;              // the last ReachingVt answer leaned on a callee summary or a module fact
    std::vector<std::pair<int, int>> def;   // var -> (block, stmt) of its defining statement
    mutable MinMemo minMemo;                     // MinFrame's memo (the defining statements do not change while the pass runs)
    Ctx(Function& f, const Image& i) : fn(f), im(i), def(f.vars.size(), { -1, -1 }) {
        for (int b = 0; b < (int)fn.b.size(); ++b) {
            if (fn.b[b].dead) continue;
            for (int k = 0; k < (int)fn.b[b].st.size(); ++k) {
                const Stmt& s = fn.b[b].st[k];
                if (s.dst >= 0 && s.dst < (int)def.size()) def[s.dst] = { b, k };
                for (int d : s.defs) if (d >= 0 && d < (int)def.size()) def[d] = { b, k };
            }
        }
    }
    // Follow a variable to the plain assignment defining it; pos becomes that statement.
    EP chase(EP e, int& b, int& i) const {
        for (int n = 0; n < 16 && e && e->op == Op::Var; ++n) {
            int v = (int)e->k; if (v < 0 || v >= (int)def.size() || def[v].first < 0) break;
            const Stmt& s = fn.b[def[v].first].st[def[v].second];
            if (s.k != SK::Assign || s.dst != v || !s.val || HasSideEffects(s.val) || s.val->size != e->size) break;
            b = def[v].first; i = def[v].second; e = s.val;
        }
        return e;
    }
    // Substitute plain assignments (no calls, no phis) into `e`, bounded.
    EP resolve(const EP& e, int depth = 0) const {
        if (!e || depth > 12) return e;
        if (e->op == Op::Var) {
            int v = (int)e->k; if (v < 0 || v >= (int)def.size() || def[v].first < 0) return e;
            const Stmt& s = fn.b[def[v].first].st[def[v].second];
            // a load is a value at ONE point in time: keep the SSA name (compared by identity)
            if (s.k != SK::Assign || s.dst != v || !s.val || HasSideEffects(s.val) || HasLoad(s.val)) return e;
            if (s.val->size != e->size) return e;
            return resolve(s.val, depth + 1);
        }
        if (e->a.empty()) return e;
        bool ch = false; std::vector<EP> a;
        for (auto& x : e->a) { EP y = resolve(x, depth + 1); ch |= y != x; a.push_back(y); }
        if (!ch) return e;
        auto n = std::make_shared<Expr>(*e); n->a = a; return n;
    }
};

// (base, offset) of an address: base null = the frame (StackAddr), else an expression.
bool Split(const EP& a, EP& base, int64_t& off) {
    if (a->op == Op::StackAddr) { base = nullptr; off = (int64_t)a->k; return true; }
    if (a->op == Op::Add && a->a.size() == 2) {
        uint64_t c;
        if (IsConst(a->a[1], &c)) { if (!Split(a->a[0], base, off)) { base = a->a[0]; off = 0; } off += SignExt(c, a->a[1]->size); return true; }
    }
    base = a; off = 0; return true;
}
bool SameCell(const EP& x, const EP& y) {
    EP bx, by; int64_t ox = 0, oy = 0; Split(x, bx, ox); Split(y, by, oy);
    if (ox != oy) return false;
    if (!bx || !by) return !bx && !by;
    return ExprEq(bx, by);
}
// The walk follows a phi web through every argument. Without a memo it is exponential in diamonds of phis (one function of
// haloreach.dll took 9 s). A variable's answer is memoised when it is exactly reproducible: no cycle ran back to a variable above it
// on the path, the depth bound (24) was not reached anywhere below it, and it is reused only where the variables it looked at are not
// on the current path and the depth bound cannot be reached either -- so the memoised walk returns what the plain one returns.
struct MinWalk {
    const Ctx& C; MinMemo& memo;
    std::vector<int> path;                    // variables on the current path, outermost first
    int maxDepth = 0; bool cut = false;       // deepest node entered / the bound was hit, in the subtree being computed
    int minHit = 1 << 30;                     // lowest path position a cycle ran back to
    std::vector<int> vis;                     // variables whose path membership the subtree tested
    MinWalk(const Ctx& c, MinMemo& m) : C(c), memo(m) {}

    MinF go(const EP& e, int depth) {
        if (!e || depth > 24) { if (depth > 24) cut = true; return { 2, 0 }; }
        maxDepth = std::max(maxDepth, depth);
        if (e->op == Op::StackAddr) return { 1, (int64_t)e->k };
        if (e->op == Op::Add && e->a.size() == 2) {
            uint64_t c;
            if (IsConst(e->a[1], &c)) { MinF m = go(e->a[0], depth + 1); if (m.st == 1 || m.st == 3) m.v += SignExt(c, e->a[1]->size); return m; }
        }
        if (e->op == Op::Var) return var(e, depth);
        bool frame = false;   // any other shape: frame-derived only if it mentions the frame
        std::function<void(const EP&)> scan = [&](const EP& x) { if (!x || frame) return; if (x->op == Op::StackAddr) frame = true;
            else if (x->op == Op::Var) { if (nested(x, depth + 1).st != 0) frame = true; }
            else for (auto& y : x->a) scan(y); };
        scan(e);
        return { frame ? 2 : 0, 0 };
    }
    // a fresh walk (empty path) from inside this one: its answer does not depend on this path, only the depth bound reaches back
    MinF nested(const EP& x, int depth) {
        std::vector<int> savedPath; savedPath.swap(path);
        int savedMin = minHit; size_t savedVis = vis.size();
        MinF r = go(x, depth);
        path.swap(savedPath); minHit = savedMin; vis.resize(savedVis);
        return r;
    }
    MinF var(const EP& e, int depth) {
        int v = (int)e->k; if (v < 0 || v >= (int)C.def.size() || C.def[v].first < 0) return { 0, 0 };
        for (size_t k = 0; k < path.size(); ++k) if (path[k] == v) { minHit = std::min<int>(minHit, (int)k); vis.push_back(v); return { 3, 0 }; }
        auto mi = memo.m.find(v);
        if (mi != memo.m.end() && depth + mi->second.rel <= 24) {
            bool clash = false;
            for (int w : path) if (std::binary_search(mi->second.vis.begin(), mi->second.vis.end(), w)) { clash = true; break; }
            if (!clash) { maxDepth = std::max(maxDepth, depth + mi->second.rel); vis.insert(vis.end(), mi->second.vis.begin(), mi->second.vis.end()); return mi->second.r; }
        }
        const Stmt& s = C.fn.b[C.def[v].first].st[C.def[v].second];
        const int myPos = (int)path.size();
        int oMax = maxDepth, oMin = minHit; bool oCut = cut; size_t oVis = vis.size();
        maxDepth = depth; cut = false; minHit = 1 << 30;
        path.push_back(v); vis.push_back(v);
        MinF r;
        if (s.k == SK::Assign && s.dst == v && s.val && !HasSideEffects(s.val) && !HasLoad(s.val)) r = go(s.val, depth + 1);
        else if (s.k == SK::Phi && s.dst == v) {
            bool any = false; r = { 0, 0 };
            for (int a : s.phi) {
                MinF m = go(VarE(a, e->size), depth + 1);
                if (m.st == 2) { r = m; break; }
                if (m.st == 3) { if (m.v < 0) { r = { 2, 0 }; break; } continue; }   // a loop that walks downwards
                if (m.st == 1) { r.v = any ? std::min(r.v, m.v) : m.v; r.st = 1; any = true; }
            }
        } else r = { 0, 0 };                    // a call result, a load, a live-in value
        path.pop_back();
        if (!cut && minHit >= myPos) {          // reproducible from any path that does not meet what it looked at
            MinMemo::Ent en; en.r = r; en.rel = maxDepth - depth; en.vis.assign(vis.begin() + oVis, vis.end());
            std::sort(en.vis.begin(), en.vis.end()); en.vis.erase(std::unique(en.vis.begin(), en.vis.end()), en.vis.end());
            memo.m[v] = std::move(en);
        }
        maxDepth = std::max(maxDepth, oMax); cut = cut || oCut; minHit = std::min(minHit, oMin);
        return r;
    }
};
MinF MinFrame(const Ctx& C, const EP& e, int depth = 0) { MinWalk w(C, C.minMemo); return w.go(e, depth); }
// May a store of `sa` bytes at `a` overwrite the 8-byte cell at `p`?
bool MayOverlap(const Ctx& C, const EP& a, int sa, const EP& p) {
    EP ba, bp; int64_t oa = 0, op = 0; Split(a, ba, oa); Split(p, bp, op);
    if (!ba && !bp) return oa < op + 8 && op < oa + sa;
    if (bp) {                                   // a heap / argument object: only its own base is known not to alias
        if (!ba) return false;
        if (!ExprEq(ba, bp)) return true;
        return oa < op + 8 && op < oa + sa;
    }
    MinF m = MinFrame(C, ba);   // a frame object, a store through a pointer
    if (m.st == 0) return false;
    if (m.st == 1) return !(m.v + oa >= op + 8);          // the pointer never reaches below its root
    return true;
}

// Does statement s pass the object `p` to code that could rewrite its vtable?
bool Escapes(const Ctx& C, const Stmt& s, const EP& p) {
    if (s.k == SK::Asm) return true;
    if (s.k != SK::Call || !s.call) return false;
    const CallInfo& ci = *s.call;
    bool viaOwnVtable = ci.targetRva == 0 && ci.importName.empty();   // a virtual call (on this or another object)
    if (C.closed && C.vcallIps.count(s.ip)) viaOwnVtable = true;       // ... also one this pass already turned into a direct call
    if (viaOwnVtable) return false;
    for (size_t k = 0; k < ci.candArgs.size() && k < 4; ++k) {
        EP a = C.resolve(ci.candArgs[k]);
        if (a && SameCell(a, p)) return true;
    }
    return false;
}

// The vtable a direct call leaves at the 8-byte cell `p` (pointer to the object, offset 0): the callee is a
// constructor (Summary::ctorVt, the object is its first argument) or p is the pointer a factory returns (retVt).
uint32_t CallEffect(const Ctx& C, const Stmt& s, const EP& p) {
    if (!C.closed || s.k != SK::Call || !s.call || !C.sum || !*C.sum) return 0;
    const CallInfo& ci = *s.call;
    if (!ci.targetRva) return 0;
    const Summary* sm = (*C.sum)(ci.targetRva);
    if (!sm || !sm->known || (!sm->ctorVt && !sm->retVt)) return 0;
    if (sm->ctorVt && !ci.candArgs.empty() && (ci.candFresh.empty() || ci.candFresh[0] != 0)) {
        EP a = C.resolve(ci.candArgs[0]);
        if (a && SameCell(a, p)) return sm->ctorVt;
    }
    if (sm->retVt && !s.defs.empty()) {
        EP bp; int64_t off = 0; Split(p, bp, off);
        if (off == 0 && bp && bp->op == Op::Var && (int)bp->k == s.defs[0]) return sm->retVt;
    }
    return 0;
}

// The constant stored in the 8-byte cell `p` on every path reaching (b, i); 0 = unknown.  Also: a constructor / factory
// call that leaves a known vtable there (CallEffect), and the vtable the module-wide pass proved for a parameter on entry.
uint32_t ReachingVt(const Ctx& C, const EP& p, int b0, int i0) {
    std::set<int> visited; std::vector<std::pair<int, int>> work{ { b0, i0 } };
    uint32_t vt = 0;
    auto meet = [&](uint32_t v) { if (!v || (vt && vt != v)) return false; vt = v; return true; };
    // the incoming parameter whose object cell is p (a live-in rcx / rdx / r8 / r9 at offset 0)
    int entryParam = -1;
    if (C.closed) {
        EP bp; int64_t off = 0; Split(p, bp, off);
        if (off == 0 && bp && bp->op == Op::Var && (int)bp->k < (int)C.fn.vars.size()) {
            const VarInfo& vi = C.fn.vars[(int)bp->k];
            if (vi.version == 0 && vi.loc >= 0 && C.fn.locs[vi.loc].kind == LocKind::Reg) {
                int g = (int)C.fn.locs[vi.loc].idx; entryParam = g == RCX ? 0 : g == RDX ? 1 : g == R8 ? 2 : g == R9 ? 3 : -1; }
        }
    }
    while (!work.empty()) {
        auto [b, i] = work.back(); work.pop_back();
        const Block& B = C.fn.b[b];
        bool found = false;
        for (int j = i - 1; j >= 0 && !found; --j) {
            const Stmt& s = B.st[j];
            if (s.k == SK::Store && s.addr) {
                EP a = C.resolve(s.addr);
                if (s.size == 8 && SameCell(a, p)) {
                    EP v = C.resolve(s.val);
                    if (!v || v->op != Op::Global) return 0;
                    if (!meet((uint32_t)v->k)) return 0;
                    found = true; break;
                }
                if (MayOverlap(C, a, s.size, p)) return 0;
            }
            if (uint32_t ev = CallEffect(C, s, p)) { if (!meet(ev)) return 0; C.usedExtra = true; found = true; break; }
            if (Escapes(C, s, p)) return 0;
            if (s.k == SK::Assign && s.val && HasSideEffects(s.val)) return 0;   // string ops, volatile intrinsics
        }
        if (found) continue;
        if (b == C.fn.entry || B.pred.empty()) {
            if (b == C.fn.entry && entryParam >= 0 && C.entryVt[entryParam] && meet(C.entryVt[entryParam])) { C.usedExtra = true; continue; }
            return 0;
        }
        for (int q : B.pred) {
            if (C.fn.b[q].dead) continue;
            if (!visited.insert(q).second) continue;
            if (visited.size() > 512) return 0;
            work.push_back({ q, (int)C.fn.b[q].st.size() });
        }
    }
    return vt;
}

// "c_foo::bar" from the RTTI COL in front of a vtable; "" when there is none.
std::string RttiClass(const Image& im, uint32_t vt) {
    uint32_t col = im.vaToRva(im.u64(vt - 8));
    if (col == 0xFFFFFFFFu || im.u32(col) != 1 || im.u32(col + 0x14) != col) return "";
    uint32_t td = im.u32(col + 0xC); std::string dec;
    if (!im.asciiAt(td + 0x10, dec, 512) || dec.rfind(".?A", 0) != 0 || dec.size() < 5) return "";
    std::string b = dec.substr(4); if (b.size() >= 2 && b.compare(b.size() - 2, 2, "@@") == 0) b.resize(b.size() - 2);
    if (b.find('?') != std::string::npos) return "";    // templates: leave to the name provider
    std::vector<std::string> parts; size_t st = 0;
    while (st <= b.size()) { size_t e = b.find('@', st); if (e == std::string::npos) e = b.size(); parts.push_back(b.substr(st, e - st)); st = e + 1; }
    std::string q; for (size_t k = parts.size(); k-- > 0; ) { if (parts[k].empty()) continue; if (!q.empty()) q += "::"; q += parts[k]; }
    return q;
}

// Where does the receiver of a virtual call come from?  (statistics and the CHA entry points)
uint8_t OriginOf(const Ctx& C, const EP& obj, int b, int i) {
    EP e = C.chase(obj, b, i); if (!e) return VO_OTHER;
    auto liveIn = [&](const EP& x) -> int {          // gpr index of a live-in register value, else -1
        if (!x || x->op != Op::Var) return -1;
        int v = (int)x->k; if (v < 0 || v >= (int)C.fn.vars.size()) return -1;
        const VarInfo& vi = C.fn.vars[v]; if (vi.version != 0 || vi.loc < 0) return -1;
        const Loc& l = C.fn.locs[vi.loc]; return l.kind == LocKind::Reg ? (int)l.idx : -1; };
    int g = liveIn(e);
    if (g == RCX) return VO_THIS;
    if (g == RDX || g == R8 || g == R9) return VO_PARAM;
    switch (e->op) {
    case Op::Global: return VO_GLOBALOBJ;
    case Op::StackAddr: return VO_FRAME;
    case Op::Load: {
        EP a = e->a[0]; if (a->op == Op::Global) return VO_GLOBALPTR;
        EP base = a; if (a->op == Op::Add && a->a.size() == 2 && IsConst(a->a[1])) base = a->a[0];
        int bb = b, ii = i; base = C.chase(base, bb, ii);
        return liveIn(base) == RCX ? VO_THISFIELD : VO_FIELD; }
    case Op::Var: {
        int v = (int)e->k; if (v < 0 || v >= (int)C.def.size() || C.def[v].first < 0) return VO_OTHER;
        const Stmt& s = C.fn.b[C.def[v].first].st[C.def[v].second];
        if (s.k == SK::Phi) return VO_PHI;
        if (s.k == SK::Call) return VO_CALLRET;
        return VO_OTHER; }
    default: return VO_OTHER;
    }
}

std::atomic<int> g_level{ 1 };
// REVERSEME_DC_DEVIRT_PROF=1: seconds spent per part of the pass, printed at exit
struct ProfAcc { std::atomic<uint64_t> site{ 0 }, effects{ 0 }, observe{ 0 }, ctx{ 0 }; std::atomic<uint64_t> fns{ 0 };
    ~ProfAcc() { if (getenv("REVERSEME_DC_DEVIRT_PROF")) fprintf(stderr, "[devirt-prof] fns %llu total %.2fs (unused %.2fs) effects %.2fs observe %.2fs\n", (unsigned long long)fns.load(),
        ctx / 1e9, site / 1e9, effects / 1e9, observe / 1e9); } };
ProfAcc g_prof;
struct Tm { std::atomic<uint64_t>& a; std::chrono::steady_clock::time_point t = std::chrono::steady_clock::now();
    explicit Tm(std::atomic<uint64_t>& x) : a(x) {} ~Tm() { a += (uint64_t)std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - t).count(); } };

std::string MethodName(const ClassHier& H, int c, int slot) { return H.displayName(c) + "::vf" + std::to_string(slot); }
const size_t kMaxCands = 16;

// Class-hierarchy analysis of `[[obj]+8*slot]` where obj is the incoming `this` (pi 0) or another incoming parameter (pi 1..3):
// RTTI, closed world.  The class of `this` comes from the vtable slots the method sits in; with module facts (level 2) also from
// what every caller passes.
void ChaSite(const Ctx& C, const Image& im, Function& fn, VSite& vs, int pi) {
    auto H = ClassHier::For(im); if (H->cls.empty()) { vs.why = "no-rtti"; return; }
    if (pi < 0) return;
    int c = pi == 0 ? H->classOfThis(fn.rva) : -1;
    if (c < 0 && C.closed) c = C.entryCls[pi];
    if (c < 0) { vs.why = pi == 0 ? "this-class-unknown" : "param-class-unknown"; return; }
    vs.cls = H->displayName(c);
    for (auto& v : H->cls[c].vts) if (v.offset == 0) { vs.vt = v.rva; break; }
    ChaSet cs = H->family(im, c, vs.slot);
    if (!cs.ok) { vs.why = cs.virtualBase ? "virtual-base" : "family-incomplete"; return; }
    if (cs.impls.empty()) { vs.why = "no-implementation"; return; }
    for (uint32_t f : cs.impls) if (im.ownerOf(f) != f) { vs.why = "slot-not-a-function"; return; }
    vs.how = VH_CHA_THIS; vs.cands = cs.impls;
    if (cs.impls.size() == 1) { vs.status = VS_SOLE; vs.target = cs.impls[0]; }
    else if (cs.impls.size() <= kMaxCands) vs.status = VS_CANDS;
    else { vs.status = VS_UNKNOWN; vs.why = "too-many-candidates:" + std::to_string(cs.impls.size()); vs.cands.clear(); vs.how = 0; }
}

} // namespace

void SetDevirtLevel(int level) { g_level = level; }
int DevirtLevel() { return g_level; }

// ctorVt / retVt of the function itself: the vtable every return path leaves at [rcx] / in the returned object.
void ComputeEffects(Ctx& C) {
    Function& fn = C.fn; fn.ctorVt = fn.retVt = 0;
    int rcxVar = -1;
    for (int v = 0; v < (int)fn.vars.size(); ++v)
        if (fn.vars[v].version == 0 && fn.vars[v].loc >= 0 && fn.locs[fn.vars[v].loc].kind == LocKind::Reg && fn.locs[fn.vars[v].loc].idx == RCX && fn.vars[v].size == 8) { rcxVar = v; break; }
    bool ctor = rcxVar >= 0, ret = true; uint32_t cv = 0, rv = 0; int rets = 0;
    for (int b = 0; b < (int)fn.b.size() && (ctor || ret); ++b) {
        const Block& B = fn.b[b]; if (B.dead) continue;
        if (B.t.k == TK::TailCall || B.t.k == TK::IndirJmp) { ctor = ret = false; break; }
        if (B.t.k != TK::Ret) continue;
        ++rets;
        if (ctor) { uint32_t v = ReachingVt(C, VarE(rcxVar, 8), b, (int)B.st.size()); if (!v || (cv && cv != v)) ctor = false; else cv = v; }
        if (ret) {
            EP rvx = B.t.retVal ? C.resolve(B.t.retVal) : nullptr;
            uint32_t v = rvx && rvx->size == 8 ? ReachingVt(C, rvx, b, (int)B.st.size()) : 0;
            if (!v || (rv && rv != v)) ret = false; else rv = v;
        }
    }
    if (!rets) return;
    if (ctor) fn.ctorVt = cv;
    if (ret) fn.retVt = rv;
}

// Observations a sweep needs (VtFacts.h): what each direct call passes in rcx/rdx/r8/r9 and what each store puts into a global.
void Observe(Ctx& C, const DevirtEnv& env, std::vector<std::pair<uint32_t, VtObs>>& out) {
    Function& fn = C.fn; auto H = ClassHier::For(C.im);
    auto liveInParam = [&](const EP& e) -> int {
        if (!e || e->op != Op::Var) return -1; int v = (int)e->k; if (v < 0 || v >= (int)fn.vars.size()) return -1;
        const VarInfo& vi = fn.vars[v]; if (vi.version != 0 || vi.loc < 0 || fn.locs[vi.loc].kind != LocKind::Reg) return -1;
        int g = (int)fn.locs[vi.loc].idx; return g == RCX ? 0 : g == RDX ? 1 : g == R8 ? 2 : g == R9 ? 3 : -1; };
    for (int b = 0; b < (int)fn.b.size(); ++b) {
        if (fn.b[b].dead) continue;
        for (int i = 0; i < (int)fn.b[b].st.size(); ++i) {
            const Stmt& s = fn.b[b].st[i];
            if (s.k == SK::Call && s.call && s.call->targetRva && s.call->importName.empty()) {
                const CallInfo& ci = *s.call;
                if (const Summary* sm = C.sum && *C.sum ? (*C.sum)(ci.targetRva) : nullptr; sm && sm->known && sm->ctorVt && !ci.candArgs.empty()) {
                    EP a = C.resolve(ci.candArgs[0]);
                    if (a && a->op == Op::Global) { VtObs o; o.kind = VtObs::GlobalObj; o.target = (uint32_t)a->k; o.vt = sm->ctorVt; out.push_back({ fn.rva, o }); }
                }
                for (int k = 0; k < 4 && k < (int)ci.candArgs.size(); ++k) {
                    VtObs o; o.kind = VtObs::Arg; o.target = ci.targetRva; o.idx = (uint8_t)k;
                    bool fresh = ci.candFresh.empty() || ci.candFresh[k] != 0;
                    int lb = b, li = i; EP a = fresh ? C.chase(ci.candArgs[k], lb, li) : nullptr;
                    if (a && a->op != Op::Const) {
                        int pi = liveInParam(a);
                        if (pi == 0) o.cls = H->classOfThis(fn.rva);
                        if (pi >= 0 && o.cls < 0 && env.facts) o.cls = env.facts->clsFor(fn.rva, pi);
                        bool plausible = pi >= 0 || a->op == Op::Global || a->op == Op::StackAddr || (a->op == Op::Add && a->a.size() == 2 && a->a[0]->op == Op::StackAddr) ||
                                         (a->op == Op::Var && (int)a->k < (int)C.def.size() && C.def[(int)a->k].first >= 0 && fn.b[C.def[(int)a->k].first].st[C.def[(int)a->k].second].k == SK::Call);
                        if (plausible) { C.usedExtra = false; o.vt = ReachingVt(C, C.resolve(ci.candArgs[k]), b, i); }
                    }
                    out.push_back({ fn.rva, o });
                }
            } else if (s.k == SK::Store && s.addr && s.size == 8 && s.val) {
                EP a = C.resolve(s.addr); if (!a || a->op != Op::Global) continue;
                const Section* sec = C.im.sectionOf((uint32_t)a->k); if (!sec || sec->exec() || !sec->write()) continue;
                EP v = C.resolve(s.val); uint64_t cv;
                if (IsConst(v, &cv) && cv == 0) continue;                    // clearing the pointer says nothing about its target
                VtObs o; o.target = (uint32_t)a->k;
                if (v && v->op == Op::Global && C.im.isReadOnlyData((uint32_t)v->k) && C.im.isExec(C.im.vaToRva(C.im.u64((uint32_t)v->k)))) {
                    o.kind = VtObs::GlobalObj; o.vt = (uint32_t)v->k;           // the vtable written into a static object
                } else if (v && v->op == Op::Global && C.im.isExec((uint32_t)v->k) && C.im.ownerOf((uint32_t)v->k) == (uint32_t)v->k) {
                    o.kind = VtObs::FnPtr; o.vt = (uint32_t)v->k;               // a function address stored into a global pointer
                } else {
                    o.kind = VtObs::GlobalPtr; C.usedExtra = false; o.vt = ReachingVt(C, v, b, i);
                    VtObs f = o; f.kind = VtObs::FnPtr; f.vt = 0; out.push_back({ fn.rva, f });   // not a constant: the cell is no constant function pointer
                }
                out.push_back({ fn.rva, o });
            }
        }
    }
}

namespace {
// Resolve the receiver's vtable from module facts (global singletons) when the local walk found nothing.
uint32_t GlobalFact(const Ctx& C, const ModuleFacts* mf, const EP& obj, int lb, int li, uint8_t origin) {
    if (!mf) return 0;
    EP e = C.chase(obj, lb, li); if (!e) return 0;
    if (origin == VO_GLOBALOBJ && e->op == Op::Global) { auto it = mf->objVt.find((uint32_t)e->k); return it == mf->objVt.end() ? 0 : it->second; }
    if (origin == VO_GLOBALPTR && e->op == Op::Load && e->a[0]->op == Op::Global) { auto it = mf->ptrVt.find((uint32_t)e->a[0]->k); return it == mf->ptrVt.end() ? 0 : it->second; }
    return 0;
}
// The loader overwrites the CFG check / dispatch function pointers (IMAGE_LOAD_CONFIG_DIRECTORY GuardCFCheckFunctionPointer,
// GuardCFDispatchFunctionPointer) at load time: the value the file holds is a stub, not the call target.
bool IsLoaderPatchedCell(const Image& im, uint32_t x) {
    uint32_t e = im.u32(0x3C); if (!e || im.u32(e) != 0x4550 || im.u16(e + 24) != 0x20B) return false;
    uint32_t nd = im.u32(e + 24 + 108); if (nd <= 10) return false;
    uint32_t lc = im.u32(e + 24 + 112 + 10 * 8), sz = im.u32(e + 24 + 112 + 10 * 8 + 4);
    if (!lc || sz < 0x80 || !im.valid(lc, 0x80)) return false;
    for (uint32_t off : { 0x70u, 0x78u }) if (im.vaToRva(im.u64(lc + off)) == x) return true;
    return false;
}

// A call through a function-pointer cell or table that is not a vtable slot:  call [X]  (X constant data),  call [T + idx*8]  (a table).
// Returns true when the site is decided (resolved or classified); fills vs.
bool FnPtrSite(const Image& im, const ModuleFacts* mf, const EP& addr, VSite& vs) {
    auto fnAt = [&](uint32_t r) -> uint32_t {
        uint32_t f = im.vaToRva(im.u64(r)); return f != 0xFFFFFFFFu && im.isExec(f) && im.ownerOf(f) == f ? f : 0; };
    vs.origin = VO_FNPTR;
    if (addr->op == Op::Global) {
        uint32_t x = (uint32_t)addr->k, f = 0;
        if (im.iat.count(x)) return false;
        if (IsLoaderPatchedCell(im, x)) { vs.origin = VO_GUARD; vs.why = "cfg-check-cell"; return true; }   // CFG instrumentation, not a callee
        const Section* sec = im.sectionOf(x); if (!sec || sec->exec()) return false;
        if (!sec->write()) f = fnAt(x);
        else if (mf) { auto it = mf->fnPtr.find(x); if (it != mf->fnPtr.end()) f = it->second; }
        if (!f) return false;
        vs.status = VS_EXACT; vs.how = VH_TABLE; vs.target = f; vs.vt = x; return true;
    }
    if (addr->op == Op::Add && addr->a.size() == 2) {
        for (int q = 0; q < 2; ++q) {
            const EP& g = addr->a[q]; const EP& idx = addr->a[1 - q];
            if (g->op != Op::Global || IsConst(idx) || !im.isReadOnlyData((uint32_t)g->k) || im.iat.count((uint32_t)g->k)) continue;
            std::set<uint32_t> run; uint32_t n = 0;
            for (uint32_t r = (uint32_t)g->k; n < 4096 && fnAt(r); r += 8, ++n) run.insert(fnAt(r));
            if (!n) continue;
            vs.how = VH_TABLE; vs.vt = (uint32_t)g->k; vs.cands.assign(run.begin(), run.end());
            if (run.size() > kMaxCands) { vs.cands.clear(); vs.how = 0; vs.why = "table-too-large"; return true; }
            vs.status = VS_CANDS; vs.cls = ""; return true;   // never rewritten: the index bound is not proven
        }
    }
    return false;
}

const char* WhyReceiver(uint8_t o) {
    switch (o) { case VO_PARAM: return "receiver-param"; case VO_THISFIELD: return "receiver-this-field"; case VO_FIELD: return "receiver-field";
                 case VO_GLOBALPTR: return "receiver-global-ptr"; case VO_GLOBALOBJ: return "receiver-global-obj"; case VO_CALLRET: return "receiver-call-result";
                 case VO_PHI: return "receiver-phi"; case VO_FRAME: return "receiver-frame"; default: return "receiver-unknown"; }
}
} // namespace

int Devirtualize(Function& fn, const Image& im, const SummaryFn& sum, const DevirtEnv* env) {
    ++g_prof.fns;
    Tm tctx(g_prof.ctx);
    Ctx C(fn, im); C.sum = sum ? &sum : nullptr; int n = 0; fn.vsites.clear();
    const bool closed = DevirtLevel() >= 2;
    const bool rewriteClosed = closed && (!env || env->rewrite);   // summary analyses (rewrite false) leave closed-world calls indirect
    const ModuleFacts* mf = closed && env ? env->facts : nullptr;
    C.closed = closed;
    if (mf) for (int k = 0; k < 4; ++k) { C.entryVt[k] = mf->vtFor(fn.rva, k); C.entryCls[k] = mf->clsFor(fn.rva, k); }
    if (closed)
        for (auto& B : fn.b) if (!B.dead) for (auto& st : B.st)
            if (st.k == SK::Call && st.call && !st.call->targetRva && st.call->importName.empty() && st.call->target) C.vcallIps.insert(st.ip);
    for (int b = 0; b < (int)fn.b.size(); ++b) {
        if (fn.b[b].dead) continue;
        for (int i = 0; i < (int)fn.b[b].st.size(); ++i) {
            Stmt& s = fn.b[b].st[i];
            if (s.k != SK::Call || !s.call || s.call->targetRva || !s.call->importName.empty() || !s.call->target) continue;
            VSite vs; vs.ip = s.ip;
            // CFG: `mov rax, target; mov rdx, [__guard_dispatch_icall_fptr]; call rdx` -- the called function is the one in rax
            EP ctarget = s.call->target; const EP origTarget = s.call->target;
            if (closed && s.call->raxAtCall) {   // (level 1 keeps the old behaviour byte for byte: a guard call there devirtualises to the stub)
                int bb = b, ii = i; EP g = C.chase(ctarget, bb, ii);
                if (g && ((g->op == Op::Load && g->size == 8 && g->a[0]->op == Op::Global && IsGuardDispatchSlot(im, (uint32_t)g->a[0]->k)) ||
                          (g->op == Op::Global && IsGuardDispatch(im, (uint32_t)g->k)))) { ctarget = s.call->raxAtCall; vs.guard = true; }
            }
            auto setTarget = [&](uint32_t f) {
                s.call->targetRva = f; s.call->target = GlobalE(f);
                if (vs.guard && origTarget->op == Op::Var) {      // the register that held the stub's address is not an argument
                    const Loc& l = fn.locs[fn.vars[(int)origTarget->k].loc];
                    static const int argRegs[4] = { RCX, RDX, R8, R9 };
                    for (int q = 0; q < 4; ++q) if (l.kind == LocKind::Reg && l.idx == argRegs[q] && q < (int)s.call->candFresh.size()) s.call->candFresh[q] = 0;
                }
            };
            // `call [rip+X]` is a function-pointer cell (an import thunk, the CFG guard dispatch), not a
            // vtable: it keeps its form
            // ... unless the cell is a slot of an RTTI vtable (the compiler already devirtualised it)
            { const EP& t0 = ctarget;
              if (t0->op == Op::Load && t0->a[0]->op == Op::Global) {
                  uint32_t x = (uint32_t)t0->a[0]->k, v = x; int j = 0;
                  while (j < 1024 && im.isReadOnlyData(v - 8) && im.isExec(im.vaToRva(im.u64(v - 8)))) { v -= 8; ++j; }
                  std::string cls = im.isReadOnlyData(x) ? RttiClass(im, v) : std::string();
                  uint32_t f = im.vaToRva(im.u64(x));
                  vs.origin = VO_FNPTR;
                  bool rtti = !(cls.empty() || f == 0xFFFFFFFFu || !im.isExec(f) || im.ownerOf(f) != f);
                  if (!rtti && !closed) { fn.vsites.push_back(vs); continue; }
                  if (rtti) {
                  setTarget(f);
                  fn.devirt[s.ip] = cls + "::vf" + std::to_string(j); ++n;
                  vs.status = VS_EXACT; vs.how = VH_RTTI_CELL; vs.target = f; vs.cls = cls; vs.slot = j; vs.rewritten = true;
                  fn.vsites.push_back(vs); continue;
                  }
              } }
            // call [slot]: slot = vt + k, vt = &vftable or [P] (loaded at statement (lb, li))
            int lb = b, li = i;
            EP t = C.chase(ctarget, lb, li);
            if (closed && t && t->op == Op::Global && im.isExec((uint32_t)t->k) && im.ownerOf((uint32_t)t->k) == (uint32_t)t->k) {   // a constant function address
                vs.status = VS_EXACT; vs.how = VH_TABLE; vs.target = (uint32_t)t->k; vs.origin = VO_FNPTR;
                if (rewriteClosed) { setTarget(vs.target); vs.rewritten = true; ++n; fn.devirt[s.ip] = ""; }
                fn.vsites.push_back(vs); continue;
            }
            if (!t || t->op != Op::Load || t->size != 8) { fn.vsites.push_back(vs); continue; }
            if (closed) {
                int b2 = lb, i2 = li; EP addr = C.chase(t->a[0], b2, i2);
                if (FnPtrSite(im, mf, addr, vs)) {
                    if (vs.status == VS_EXACT && rewriteClosed) { setTarget(vs.target); vs.rewritten = true; ++n; fn.devirt[s.ip] = ""; }
                    fn.vsites.push_back(vs); continue;
                }
            }
            EP slotAddr = C.chase(t->a[0], lb, li); int64_t k = 0; EP vtx;
            if (slotAddr->op == Op::Add && slotAddr->a.size() == 2) { uint64_t c; if (!IsConst(slotAddr->a[1], &c)) { fn.vsites.push_back(vs); continue; } k = SignExt(c, 8); vtx = C.chase(slotAddr->a[0], lb, li); }
            else vtx = slotAddr;
            if (k < 0 || k > 0x7FF8 || (k & 7)) { fn.vsites.push_back(vs); continue; }
            if (vtx->op == Op::Load || vtx->op == Op::Global) vs.slot = (int)(k / 8);
            else vs.origin = VO_FNPTR;                   // [obj + k]: a function-pointer field, not a vtable slot
            uint32_t vt = 0; C.usedExtra = false;
            if (vtx->op == Op::Global) vt = (uint32_t)vtx->k;
            else if (vtx->op == Op::Load && vtx->size == 8) {
                vs.origin = OriginOf(C, vtx->a[0], lb, li);
                vt = ReachingVt(C, C.resolve(vtx->a[0]), lb, li);
                if (!vt && closed) {
                    vt = GlobalFact(C, mf, vtx->a[0], lb, li, vs.origin);
                    if (vt) C.usedExtra = true;
                }
            }
            if (!vt && vs.slot >= 0) {
                int pi = -1;
                if (vs.origin == VO_PARAM || vs.origin == VO_THIS) {   // which incoming register
                    EP o = C.chase(vtx->a[0], lb, li);
                    if (o && o->op == Op::Var) { int g = (int)fn.locs[fn.vars[(int)o->k].loc].idx; pi = g == RCX ? 0 : g == RDX ? 1 : g == R8 ? 2 : g == R9 ? 3 : -1; }
                }
                ChaSite(C, im, fn, vs, pi);
                if (vs.status == VS_UNKNOWN && vs.why.empty()) vs.why = WhyReceiver(vs.origin);
                if (vs.status == VS_SOLE && rewriteClosed) {
                    setTarget(vs.target); vs.rewritten = true; ++n;
                    fn.devirt[s.ip] = vs.cls + "::vf" + std::to_string(vs.slot);
                }
            }
            if (!vt || !im.isReadOnlyData(vt) || !im.isReadOnlyData(vt + (uint32_t)k)) { fn.vsites.push_back(vs); continue; }
            uint32_t f = im.vaToRva(im.u64(vt + (uint32_t)k));
            if (f == 0xFFFFFFFFu || !im.isExec(f) || im.ownerOf(f) != f) { fn.vsites.push_back(vs); continue; }
            const bool doRewrite = !C.usedExtra || rewriteClosed;   // a vtable proven inside the function is rewritten at every level
            if (doRewrite) setTarget(f);
            std::string cls = RttiClass(im, vt);
            char buf[64]; snprintf(buf, sizeof buf, "::vf%lld", (long long)(k / 8));
            if (doRewrite) fn.devirt[s.ip] = cls.empty() ? std::string() : cls + buf;
            vs.status = VS_EXACT; vs.target = f; vs.cls = cls; vs.rewritten = doRewrite; vs.vt = vt;
            vs.how = !C.usedExtra ? VH_LOCAL_VT : (vs.origin == VO_GLOBALPTR || vs.origin == VO_GLOBALOBJ) ? VH_GLOBAL : VH_SUMMARY;
            if (vs.how == VH_SUMMARY && (vs.origin == VO_THIS || vs.origin == VO_PARAM)) vs.how = VH_CALLER_AGREE;
            fn.vsites.push_back(vs);
            static const bool trace = getenv("REVERSEME_DC_DEVIRT_TRACE") != nullptr;
            if (trace) fprintf(stderr, "[dc] devirt fn 0x%X site 0x%llX vt 0x%X slot 0x%llX -> 0x%X %s\n", fn.rva,
                               (unsigned long long)s.ip, vt, (unsigned long long)k, f, fn.devirt[s.ip].c_str());
            ++n;
        }
    }
    if (closed) {
        { Tm t(g_prof.effects); C.usedExtra = false; ComputeEffects(C); }
        if (env && env->obs) { Tm t(g_prof.observe); Observe(C, *env, *env->obs); }
    }
    return n;
}

} // namespace dc
