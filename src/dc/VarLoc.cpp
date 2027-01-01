// dc/VarLoc.cpp -- see VarLoc.h.
#include "dc/VarLoc.h"
#include "dc/EmitC.h"
#include "dc/LineMap.h"
#include <algorithm>
#include <deque>
#include <functional>
#include <map>
#include <set>
#include <unordered_map>

namespace dc {

namespace {

// `v = u`, `v = (u64)(u32)u`: v's low bytes are u's. How many (0: not a copy).
uint8_t CopyOf(const EP& e, int& from) {
    if (!e) return 0;
    if (e->op == Op::Var) { from = (int)e->k; return e->size; }
    if ((e->op == Op::ZExt || e->op == Op::SExt || e->op == Op::Low) && e->a.size() == 1) {
        uint8_t n = CopyOf(e->a[0], from);
        return std::min(n, e->size);
    }
    return 0;
}

// `(u64)(i32)(i16)x`: the bytes of x, which decide the rest. (The whole size where it is no widening.)
uint8_t Core(const EP& e) {
    if ((e->op == Op::ZExt || e->op == Op::SExt) && e->a.size() == 1) return Core(e->a[0]);
    return e->size;
}

constexpr int kNone = -2, kMixed = -1;      // no value yet / different values on different paths
int Enc(int var, bool stale) { return var * 2 + (stale ? 1 : 0); }

int Meet(int a, int b) {
    if (a == kNone) return b;
    if (b == kNone || a == b) return a;
    if (a >= 0 && b >= 0 && a / 2 == b / 2) return a | 1;
    return kMixed;
}

} // namespace

std::shared_ptr<VarTrack> CaptureVars(const Function& fn) {
    auto t = std::make_shared<VarTrack>();
    const size_t nv = fn.vars.size();
    t->entry = fn.entry;
    t->loc.resize(nv); t->root.resize(nv); t->low.resize(nv); t->core.assign(nv, 16); t->isPhi.assign(nv, 0); t->liveIn.assign(nv, 0);
    std::vector<int> from(nv, -1);
    std::vector<uint8_t> same(nv, 0);
    for (size_t v = 0; v < nv; ++v) { t->loc[v] = fn.vars[v].loc; t->liveIn[v] = fn.vars[v].version == 0; }
    for (auto& l : fn.locs) {
        const bool reg = l.kind == LocKind::Reg && l.idx >= 0 && l.idx < 16, xmm = l.kind == LocKind::Xmm && l.idx >= 0 && l.idx < 16;
        t->kind.push_back(reg ? 'r' : xmm ? 'x' : l.kind == LocKind::Stack ? 's' : 0);
        t->idx.push_back(l.idx); t->size.push_back(l.size);
    }
    for (auto& B : fn.b) {
        VarTrack::Blk k; k.start = B.start; k.end = B.end; k.succ = B.succ; k.dead = B.dead;
        for (auto& s : B.st) {
            if (B.dead || s.k == SK::Nop) continue;
            if (s.k == SK::Phi) { if (s.dst >= 0) { k.phis.push_back(s.dst); t->isPhi[s.dst] = 1; } continue; }
            if (s.dst >= 0) {
                k.defs.push_back({ s.ip, s.dst });
                int u = -1;
                if (s.k == SK::Assign && s.val) t->core[s.dst] = Core(s.val);
                if (s.k == SK::Assign) if (uint8_t n = CopyOf(s.val, u); n && u >= 0 && u != s.dst) { from[s.dst] = u; same[s.dst] = n; }
            }
            for (int d : s.defs) if (d >= 0) k.defs.push_back({ s.ip, d });
            for (int d : s.rowDst) if (d >= 0) k.defs.push_back({ s.ip, d });
        }
        t->b.push_back(std::move(k));
    }
    for (size_t v = 0; v < nv; ++v) {
        int r = (int)v; uint8_t n = 16;
        for (int guard = 0; from[r] >= 0 && guard < 64; ++guard) { n = std::min(n, same[r]); r = from[r]; }
        t->root[v] = r; t->low[v] = n;
    }
    // a catch block is a function of its own in the image, with its own frame: nothing is said about it
    auto inCatch = [&](uint64_t va) {
        const uint32_t rva = (uint32_t)(va - fn.base);
        for (auto& T : fn.tries) for (auto& C : T.catches) if (rva >= C.funclet && rva < C.end) return true;
        return false;
    };
    for (auto& [ip, sp] : fn.spAt) if (fn.tries.empty() || !inCatch(ip)) t->sp.push_back({ ip, sp });
    return t;
}

void ResolveVars(const VarTrack& t, Function& fn, CPrinter& P, LineMap& lm) {
    lm.vars.clear();
    const int nv = (int)t.loc.size(), nl = (int)t.kind.size(), nb = (int)t.b.size();
    // the printed variables, and which values of the snapshot each one takes
    struct Out { int web; const WebInfo* wi; };
    std::vector<Out> outs;
    std::unordered_map<int, int> outOf;
    for (auto& [w, wi] : P.webs) {
        if (wi.name.empty() || !(wi.used || wi.isParam) || P.isDevirtDead(w)) continue;
        outOf[w] = (int)outs.size(); outs.push_back({ w, &wi });
    }
    std::vector<char> assigned(fn.vars.size(), 0);
    for (auto& B : fn.b) if (!B.dead) for (auto& s : B.st) {
        if (s.k == SK::Nop) continue;
        if (s.dst >= 0) assigned[s.dst] = 1;
        for (int d : s.defs) if (d >= 0) assigned[d] = 1;
        for (int d : s.rowDst) if (d >= 0) assigned[d] = 1;
    }
    std::vector<int> slot(nv, -1);          // value -> the printed variable it is assigned to
    for (int v = 0; v < nv; ++v) {
        if (!assigned[v] && !t.isPhi[v] && !t.liveIn[v]) continue;     // folded into an expression, or gone
        int w = fn.vars[v].web; if (w < 0) w = v;
        auto it = outOf.find(w);
        if (it != outOf.end()) slot[v] = it->second;
    }
    const int no = (int)outs.size(), ns = nl + no;
    // How many low bytes of a variable its assignments define. A float a call returns leaves the rest of xmm0 as it was,
    // and a 16-bit value may have been loaded with 32 bits: what is above in the register is not the variable's.
    std::vector<int> sig(no, 16);
    auto outOfVar = [&](int v) { int w = fn.vars[v].web; if (w < 0) w = v; auto it = outOf.find(w); return it == outOf.end() ? -1 : it->second; };
    std::function<int(const EP&)> lanes = [&](const EP& e) -> int {
        if (!e) return 16;
        if (e->size < 16) return e->size;
        if (e->op == Op::Var) { int o = outOfVar((int)e->k); return o < 0 ? 16 : std::min<int>(sig[o], outs[o].wi->width); }
        if (e->op == Op::ZExt && e->a.size() == 1) return std::min<int>(16, e->a[0]->size);
        if (e->op == Op::Intrin && (e->name == "_mm_movss" || e->name == "_mm_movsd") && !e->a.empty()) return lanes(e->a[0]);   // (the low lane is set)
        if (e->op == Op::Intrin) { int m = 16; for (auto& a : e->a) if (a && a->size == 16) m = std::min(m, lanes(a)); return m; }
        return 16;
    };
    for (int pass = 0; pass < 8; ++pass) {
        bool changed = false;
        for (auto& B : fn.b) if (!B.dead) for (auto& s : B.st) {
            if (s.dst < 0 || !s.val || (s.k != SK::Assign && s.k != SK::Call) || s.val->op == Op::Const || s.val->op == Op::Undef) continue;
            const int o = outOfVar(s.dst); if (o < 0) continue;
            const int width = outs[o].wi->width;
            int n = 16;
            if (width == 16) n = lanes(s.val);
            else if (s.k == SK::Assign && Core(s.val) < width && !(s.dst < nv && t.core[s.dst] <= Core(s.val))) n = Core(s.val);
            if (n < sig[o]) { sig[o] = n; changed = true; }
        }
        if (!changed) break;
    }
    const bool tooBig = (double)nb * ns > 1.5e8 || (double)t.sp.size() * ns > 2e9;
    std::vector<char> hasCopies(nv, 0);
    for (int v = 0; v < nv; ++v) if (t.root[v] != v) hasCopies[t.root[v]] = 1;

    using State = std::vector<int>;
    auto define = [&](State& s, int v) {
        if (hasCopies[v]) for (int& e : s) if (e >= 0 && !(e & 1) && e / 2 != v && t.root[e / 2] == v) e |= 1;   // copies of the old value
        if (t.loc[v] >= 0) s[t.loc[v]] = Enc(v, false);
        if (slot[v] >= 0) s[nl + slot[v]] = Enc(v, false);
    };
    std::vector<State> in(nb);
    if (!tooBig && t.entry >= 0 && t.entry < nb) {
        in[t.entry].assign(ns, kNone);
        for (int v = 0; v < nv; ++v) if (t.liveIn[v]) define(in[t.entry], v);
        std::deque<int> work{ t.entry };
        std::vector<char> queued(nb, 0); queued[t.entry] = 1;
        while (!work.empty()) {
            const int b = work.front(); work.pop_front(); queued[b] = 0;
            State s = in[b];
            for (int v : t.b[b].phis) define(s, v);
            for (auto& d : t.b[b].defs) define(s, d.var);
            for (int to : t.b[b].succ) {
                if (to < 0 || to >= nb || t.b[to].dead) continue;
                bool changed = false;
                if (in[to].empty()) { in[to] = s; changed = true; }
                else for (int i = 0; i < ns; ++i) {
                    // a value on one path and none on the other is not known either
                    int m = in[to][i] == s[i] ? s[i] : in[to][i] == kNone || s[i] == kNone ? kMixed : Meet(in[to][i], s[i]);
                    if (m != in[to][i]) { in[to][i] = m; changed = true; }
                }
                if (changed && !queued[to]) { queued[to] = 1; work.push_back(to); }
            }
        }
    }

    // per instruction: a variable's place
    struct Place { char kind = 0; int64_t n = 0; uint8_t low = 0; bool operator==(const Place& o) const { return kind == o.kind && n == o.n && low == o.low; } };
    std::vector<std::vector<std::pair<uint64_t, Place>>> at(no);
    std::map<uint64_t, int> visits;
    std::map<uint64_t, uint64_t> endOf;
    auto frame = [](int64_t off, int64_t sp, Place& p) {   // [rsp + n]: only above rsp, and only while its distance is known
        const int64_t k = off - sp;
        if (k < 0 || k >= 0x100000) return false;
        p.kind = 's'; p.n = k; return true;
    };
    for (int b = 0; b < nb; ++b) {
        if (in[b].empty() || t.b[b].dead) continue;
        State s = in[b];
        for (int v : t.b[b].phis) define(s, v);
        size_t d = 0;
        auto i0 = std::lower_bound(t.sp.begin(), t.sp.end(), std::make_pair(t.b[b].start, INT64_MIN));
        for (auto i = i0; i != t.sp.end() && i->first < t.b[b].end; ++i) {
            const uint64_t ip = i->first;
            while (d < t.b[b].defs.size() && t.b[b].defs[d].ip < ip) define(s, t.b[b].defs[d++].var);
            auto nx = std::next(i);
            endOf[ip] = nx != t.sp.end() && nx->first < t.b[b].end ? nx->first : t.b[b].end;
            ++visits[ip];
            std::unordered_multimap<int, int> held;     // value -> locations
            auto id = [&](int e) { return (e & 1) ? ~(e / 2) : t.root[e / 2]; };
            const bool rep = fn.repAt.count(ip) != 0;   // `rep stosb` counts rcx down and moves rdi/rsi while it is the current instruction
            for (int l = 0; l < nl; ++l) if (s[l] >= 0 && t.kind[l] && !(rep && t.kind[l] == 'r' && (t.idx[l] == 1 || t.idx[l] == 6 || t.idx[l] == 7))) held.emplace(id(s[l]), l);
            for (int o = 0; o < no; ++o) {
                const int e = s[nl + o]; if (e < 0) continue;
                const int need = std::min<int>(outs[o].wi->width, sig[o]);
                const bool part = need < outs[o].wi->width;
                Place best; int rank = 9;
                auto [lo, hi] = held.equal_range(id(e));
                for (auto h = lo; h != hi; ++h) {
                    const int l = h->second, v = s[l] / 2;
                    // how much of the value this place has: a copy may have kept only its low part (`mov ebx, eax`)
                    int has = t.kind[l] == 'x' ? 16 : t.kind[l] == 's' ? t.size[l] : 8;
                    if (v != e / 2) has = std::min(has, (int)std::min(t.low[v], t.low[e / 2]));
                    if (has < need && (outs[o].wi->isFloat || need > 8)) continue;
                    Place p; int r = 0;
                    if (t.kind[l] == 's') { if (!frame(t.idx[l], i->second, p)) continue; r = 2; }
                    else { p.kind = t.kind[l]; p.n = t.idx[l]; r = p.kind == 'r' ? 0 : 1; }
                    if (has < need) { p.low = (uint8_t)has; r += 3; }
                    else if (part) p.low = (uint8_t)need;
                    if (r < rank || (r == rank && p.n < best.n)) { best = p; rank = r; }
                }
                if (rank < 9) at[o].push_back({ ip, best });
            }
        }
    }

    auto emit = [&](LineVar v, std::vector<std::pair<uint64_t, Place>>& ps) {
        std::sort(ps.begin(), ps.end(), [](auto& a, auto& b) { return a.first < b.first; });
        for (size_t i = 0; i < ps.size();) {
            size_t j = i; bool same = true;
            while (j < ps.size() && ps[j].first == ps[i].first) { if (!(ps[j].second == ps[i].second)) same = false; ++j; }
            // code that was copied into several paths: the place has to be right on every one
            if (same && (int)(j - i) == visits[ps[i].first]) {
                const uint64_t lo = ps[i].first, hi = endOf[lo];
                if (!v.at.empty() && v.at.back().hi == lo && v.at.back().kind == ps[i].second.kind && v.at.back().n == ps[i].second.n && v.at.back().low == ps[i].second.low) v.at.back().hi = hi;
                else v.at.push_back({ lo, hi, ps[i].second.kind, ps[i].second.n, ps[i].second.low });
            }
            i = j;
        }
        if (!v.at.empty()) lm.vars.push_back(std::move(v));
    };
    std::vector<int> order(no);
    for (int i = 0; i < no; ++i) order[i] = i;
    auto num = [](const WebInfo& w) { return w.seq ? w.seq : w.order; };
    std::stable_sort(order.begin(), order.end(), [&](int a, int b) {
        const WebInfo &x = *outs[a].wi, &y = *outs[b].wi;
        if (x.isParam != y.isParam) return x.isParam;
        return x.isParam ? x.name.size() != y.name.size() ? x.name.size() < y.name.size() : x.name < y.name : num(x) < num(y);
    });
    for (int o : order) {
        const WebInfo& wi = *outs[o].wi;
        LineVar v; v.name = wi.name; v.type = P.userDisplay(wi.type); v.size = wi.width; v.fl = wi.isFloat; v.param = wi.isParam; v.web = outs[o].web;
        emit(std::move(v), at[o]);
    }

    // objects in the frame whose address is taken: they stay where they are, so their place is always known. (Before the
    // program first writes one it holds whatever was there.)
    for (auto& sv : P.stackVars) {
        if (sv.name.empty() || sv.isVa || !(sv.used || sv.isParam)) continue;
        uint64_t from = 0; int fromBlock = -1;
        if (sv.isParam && sv.lo < 0x28) {      // a register parameter's home slot: from the store that fills it
            if (fn.b.empty()) continue;
            for (auto& s : fn.b[fn.entry].st) if (s.k == SK::Store && s.addr && s.addr->op == Op::StackAddr && (int64_t)s.addr->k == sv.lo) { from = s.ip; fromBlock = fn.entry; break; }
            if (!from) continue;
        }
        auto add = [&](const std::string& name, const std::string& type, int64_t off, int64_t size, bool fl) {
            LineVar v; v.name = name; v.type = type; v.size = (uint32_t)std::min<int64_t>(size, 0x7FFFFFFF); v.fl = fl; v.param = sv.isParam; v.mem = true;
            std::vector<std::pair<uint64_t, Place>> ps;
            for (auto& [ip, sp] : t.sp) {
                auto n = visits.find(ip); if (n == visits.end()) continue;
                if (from && ip <= from && fromBlock < (int)t.b.size() && ip >= t.b[fromBlock].start && ip < t.b[fromBlock].end) continue;
                Place p; if (!frame(off, sp, p)) continue;
                for (int k = 0; k < n->second; ++k) ps.push_back({ ip, p });
            }
            emit(std::move(v), ps);
        };
        const int64_t n = sv.hi - sv.lo;
        if (!sv.rec.empty()) {
            for (auto& f : sv.rec) if (!f.arr) add(sv.name + "." + f.name, P.memType((uint8_t)f.size, f.fl), f.off, f.size, f.fl);
        } else if (sv.el) add(sv.name, P.memType(sv.el, sv.elFl) + "[" + std::to_string(n / sv.el) + "]", sv.lo, n, false);
        else if (n == 1 || n == 2 || n == 4 || n == 8) add(sv.name, P.typeName((uint8_t)n, false), sv.lo, n, false);
        else add(sv.name, "_BYTE[" + std::to_string(n) + "]", sv.lo, n, false);
    }
}

} // namespace dc
