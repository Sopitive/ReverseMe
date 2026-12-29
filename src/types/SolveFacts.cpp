// types/SolveFacts.cpp — feeding per-function facts into the unifier, bottom-up.
#include "types/Solve.h"
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <functional>
#include <set>

namespace types {

// Return modes, decided from the callee's own facts:
//   identity  every return is `param j` unchanged (memcpy-style): the call's value is the caller's argument j
//   accessor  returns are rooted in param 0 (datum_get / array-element getters) and the function has
//             several callers: one return node per (callee, what the caller passes as arg 0)
//   normal    one shared return node
void Solver::classifyCallees() {
    for (auto& f : fs_->fns) for (auto& s : f.sites) if (s.target) nsites_[s.target]++;
    for (auto& f : fs_->fns) {
        if (f.rets.empty() || f.retSize != 8) continue;
        bool ident = true, acc = true; int jp = -1;
        for (auto& r : f.rets) {
            const Term& t = f.terms[r.term];
            if (!(t.k == TK::Param && r.delta == 0 && (jp < 0 || (int)t.a == jp))) ident = false; else jp = (int)t.a;
            uint32_t x = r.term; int guard = 0;
            while ((f.terms[x].k == TK::Load || f.terms[x].k == TK::Elem) && guard++ < 16) x = f.terms[x].a;
            if (!(f.terms[x].k == TK::Param && f.terms[x].a == 0) || x == r.term) acc = false;
        }
        if (ident && jp >= 0) { retMode_[f.rva] = 1; retParam_[f.rva] = (uint8_t)jp; }
        else if (acc && nsites_[f.rva] >= 4) retMode_[f.rva] = 2;
    }
    // generic parameters: a function with many callers that never reads a field of the
    // pointer at a fixed non-zero offset (only passes it on, or walks it bytewise) treats it
    // as `void *`; binding every caller's argument to it collapses unrelated types.
    for (auto& f : fs_->fns) {
        if (!f.ok || nsites_[f.rva] < 8) continue;
        std::vector<uint8_t> own(f.params.size(), 0);
        auto mark = [&](uint32_t term) { const Term& t = f.terms[term]; if (t.k == TK::Param && t.a < own.size()) own[t.a] = 1; };
        for (auto& a : f.acc) if (a.off != 0 || a.size >= 4) mark(a.term);
        for (auto& t : f.terms) if (t.k == TK::Load || (t.k == TK::Elem && t.c > 1)) mark(t.a);
        for (size_t i = 0; i < own.size(); ++i)
            if (!own[i] && f.params[i].size == 8 && !f.params[i].isFloat) generic_.insert(((uint64_t)f.rva << 8) | i);
    }
    // fresh (allocator) returns: every return is a byte-addressed slot of a buffer, an
    // import's result (HeapAlloc, malloc) or another allocator's result. Each call site
    // gets its own node: what one caller allocates is not what another does.
    for (int round = 0; (rules_ & R_FRESHRET) && round < 8; ++round) {
        bool more = false;
        for (auto& f : fs_->fns) {
            if (f.rets.empty() || f.retSize != 8 || retMode_.count(f.rva)) continue;
            bool all = true;
            for (auto& r : f.rets) {
                const Term& t = f.terms[r.term]; bool fr = false;
                if (t.k == TK::Elem && t.c <= 1) fr = true;
                else if (t.k == TK::CallRet) { const Site& st = f.sites[t.a];
                    auto m = st.target ? retMode_.find(st.target) : retMode_.end();
                    fr = st.import != 0 || (m != retMode_.end() && m->second == 3); }
                if (!fr) { all = false; break; }
            }
            if (all) { retMode_[f.rva] = 3; more = true; }
        }
        if (!more) break;
    }
    if (groupNode_.empty()) return;
    std::unordered_map<uint32_t, std::pair<uint32_t, uint32_t>> hits;   // callee -> (group-tag carg0 sites, all sites)
    for (auto& f : fs_->fns) {
        for (auto& c : f.cargs) if (c.idx == 0 && f.sites[c.site].target && groupNode_.count((uint32_t)c.value)) hits[f.sites[c.site].target].first++;
    }
    for (auto& [fn, h] : hits) {
        const FnFacts* cf = fs_->find(fn);
        uint32_t all = nsites_[fn];
        if (cf && cf->retSize == 8 && h.first >= 10 && h.first * 10 >= all * 8) tagGetter_[fn] = 1;
    }
}

void Solver::processFn(const FnFacts& f) {
    curFn_ = f.rva;
    std::vector<std::pair<int, int64_t>> tn(f.terms.size(), { -1, 0 });
    std::map<int64_t, int> stack;
    auto fresh = [&](uint8_t kind, uint32_t a, int64_t b) { Origin o; o.kind = kind; o.a = a; o.b = b; o.score = 0; return newNode(o); };
    std::function<std::pair<int, int64_t>(uint32_t, int)> T;
    // term + extra; &global + off belongs to the last global at or below the address (a
    // displacement past the next referenced global is that global, not a field of this one)
    auto at = [&](uint32_t i, int64_t extra, int depth) -> std::pair<int, int64_t> {
        const Term& t = f.terms[i];
        if (t.k == TK::Global && (rules_ & R_GLOBALS) && extra > 0 && !gAddrs_.empty()) {
            int64_t g = (int64_t)t.a + extra;
            auto it = std::upper_bound(gAddrs_.begin(), gAddrs_.end(), (uint32_t)g);
            if (it != gAddrs_.begin() && *(it - 1) > t.a) { uint32_t b = *(it - 1); return { globalNode(b), g - b }; }
        }
        auto p = T(i, depth); return { p.first, p.second + extra };
    };
    T = [&](uint32_t i, int depth) -> std::pair<int, int64_t> {
        if (tn[i].first >= 0) return tn[i];
        const Term& t = f.terms[i]; std::pair<int, int64_t> r{ -1, 0 };
        if (depth > 64) { r = { fresh(O_STACK, f.rva, 0), 0 }; tn[i] = r; return r; }
        switch (t.k) {
        case TK::Param: r = { paramNode(f.rva, (int)t.a), 0 }; if (t.use & (U_DEREF | U_CALLED)) n_[r.first].deref = 1; break;
        case TK::Global: r = { globalNode(t.a), 0 }; if (vtLabel_.count(t.a) || vtAny_.count(t.a)) n_[find(r.first).first].vt = 1; break;
        case TK::Tls: if (tlsNode_ < 0) { Origin o; o.kind = O_TLS; o.score = 9; tlsNode_ = newNode(o); } r = { tlsNode_, 0 }; break;
        case TK::Stack: { auto it = stack.find(t.b); if (it == stack.end()) it = stack.emplace(t.b, fresh(O_STACK, f.rva, t.b)).first; r = { it->second, 0 }; break; }
        case TK::Load: {
            auto p = at(t.a, t.b, depth + 1); auto [root, o] = find(p.first); int64_t off = o + p.second;
            if (off < -0x200000 || off > 0x200000) { r = { fresh(O_FIELD, (uint32_t)root, off), 0 }; break; }
            if (n_[root].f[off].ptr < 0) { Origin oo; oo.kind = O_FIELD; oo.a = (uint32_t)root; oo.b = off; oo.score = 1; int nn = newNode(oo); FInfo& fi = n_[root].f[off]; fi.ptr = nn; fi.pdelta = 0; fi.sizes |= 8; }
            FInfo& fi = n_[root].f[off]; r = { fi.ptr, fi.pdelta }; break; }
        case TK::Elem: {
            auto p = at(t.a, t.b, depth + 1); auto [root, o] = find(p.first); int64_t off = o + p.second;
            n_[root].stride.emplace(off, t.c); r = { root, off }; break; }
        case TK::CallRet: {
            const Site& s = f.sites[t.a]; uint32_t c = s.target;
            if (c && tagGetter_.count(c)) {
                for (auto& ca : f.cargs) if (ca.site == t.a && ca.idx == 0) { auto g = groupNode_.find((uint32_t)ca.value); if (g != groupNode_.end()) r = { g->second, 0 }; }
                if (r.first < 0) r = { fresh(O_RET, c, 0), 0 };
                break; }
            auto m = c ? retMode_.find(c) : retMode_.end(); uint8_t mode = m == retMode_.end() ? 0 : m->second;
            const FnFacts* cf = c ? fs_->find(c) : nullptr;
            if (mode == 1 || mode == 2) {
                int want = mode == 1 ? retParam_[c] : 0;
                for (auto& a : f.args) if (a.site == t.a && a.idx == want) {
                    auto p = T(a.term, depth + 1);
                    if (mode == 1) r = { p.first, p.second + a.delta };
                    else { auto [root, o] = find(p.first); auto key = std::make_tuple(c, root, o + p.second + a.delta);
                        auto it = accessorNode_.find(key); if (it == accessorNode_.end()) it = accessorNode_.emplace(key, fresh(O_ELEM, c, 0)).first; r = { it->second, 0 }; }
                }
                if (r.first < 0) r = { fresh(O_RET, c, 0), 0 };
            } else if (mode == 3) r = { fresh(O_RET, c, 0), 0 };
            else if (cf && cf->retSize == 8 && !cf->retFloat) {
                // like arguments: bind to the callee's return only when the callee says what it is;
                // an evidence-free rax (status codes, handles) must not join every caller's phis
                int R = retNode(c);
                r = (!(rules_ & R_RETEV) || hasEvidence(find(R).first)) ? std::make_pair(R, (int64_t)0) : std::make_pair(fresh(O_RET, c, 0), (int64_t)0);
            }
            else r = { fresh(O_RET, c, 0), 0 };
            break; }
        }
        tn[i] = r; return r;
    };
    for (uint32_t i = 0; i < f.terms.size(); ++i) T(i, 0);
    if (rules_ & R_ALLOCSIZE) for (uint32_t i = 0; i < f.terms.size(); ++i) {   // p = alloc(N): sizeof(*p) == N
        const Term& t = f.terms[i]; if (t.k != TK::CallRet) continue;
        const Site& st = f.sites[t.a]; auto m = st.target ? retMode_.find(st.target) : retMode_.end();
        if (!st.import && (m == retMode_.end() || m->second != 3)) continue;
        uint64_t n = 0; int cnt = 0;
        for (auto& ca : f.cargs) if (ca.site == t.a && ca.value >= 8 && ca.value <= 0x400000) { n = ca.value; ++cnt; }
        if (cnt == 1) allocs_.emplace_back(tn[i].first, (uint32_t)n);
    }
    for (auto& a : f.acc) {
        auto [n, d] = at(a.term, a.off, 0); auto [root, o] = find(n); int64_t off = o + d;
        if (off < -0x200000 || off > 0x200000) continue;
        if (trace_ && traceLabel_ == "+" && off > 0x10000) bigJoins_[{ std::string("access/") + "0123456"[(int)f.terms[a.term].k], f.rva }]++;
        FInfo& fi = n_[root].f[off];
        uint8_t sb = a.size == 1 ? 1 : a.size == 2 ? 2 : a.size == 4 ? 4 : a.size == 8 ? 8 : a.size == 16 ? 16 : 32;
        fi.sizes |= sb; fi.kinds |= a.kind; if (a.write) fi.w++; else fi.r++;
        Node& N = n_[root]; N.deref = 1; if (N.stamp != f.rva) { N.stamp = f.rva; N.nfns++; }
    }
    for (auto& c : f.cst) {
        auto lv = vtLabel_.find(c.value); if (lv == vtLabel_.end()) continue;
        auto [n, d] = at(c.term, c.off, 0); auto [root, o] = find(n); int64_t off = o + d;
        auto& L = n_[root].label; auto it = L.find(off);
        if (it == L.end()) { L[off] = lv->second; if (off == 0) applyClassSize(root, lv->second); }
        else if (baseOf_.count({ it->second, lv->second })) { it->second = lv->second; if (off == 0) applyClassSize(root, lv->second); }   // inlined ctor chain: the most derived vtable is the class
        n_[root].f[off].kinds |= K_PTR | K_CODE; n_[root].f[off].sizes |= 8;
    }
    for (auto& e : f.eqs) { auto b = at(e.b, e.delta, 0); unify(tn[e.a].first, tn[e.a].second, b.first, b.second, "pointer store/phi"); }
    auto rm = retMode_.find(f.rva);
    if ((rm == retMode_.end() || rm->second == 3) && f.retSize == 8 && !f.retFloat)
        for (auto& r : f.rets) { auto b = at(r.term, r.delta, 0); unify(retNode(f.rva), 0, b.first, b.second, "return"); }
    for (auto& a : f.args) {
        uint32_t c = f.sites[a.site].target; if (!c) continue;
        const FnFacts* cf = fs_->find(c);
        if (!cf || !cf->ok || a.idx >= cf->params.size() || cf->params[a.idx].isFloat || cf->params[a.idx].size != 8) continue;
        int P = paramNode(c, a.idx); int root = find(P).first;
        curCallee_ = c;
        if (!hasEvidence(root) || ((rules_ & R_GENERIC) && generic_.count(((uint64_t)c << 8) | a.idx))) n_[root].recvPtr++;
        else {
            auto b = at(a.term, a.delta, 0); auto [cr, co] = find(b.first); int64_t in = co + b.second;
            int64_t ec = extent(cr), ep = extent(root);
            bool container = (rules_ & R_EXTENT) && ec > 0x4000 && ec > 8 * std::max<int64_t>(ep, 1);  // a big object passed as its first member
            // a derived object passed to a base-class method: the base layout is embedded, the
            // classes stay two types (unification cannot express subtyping)
            int64_t op = find(P).second;
            auto la = n_[root].label.find(op), lb = n_[cr].label.find(in);
            bool sub = (rules_ & R_CLASSES) && la != n_[root].label.end() && lb != n_[cr].label.end() && la->second != lb->second && sameOrBase(la->second, lb->second);
            if ((rules_ & R_EMBED) && (in != 0 || container || sub)) { allowSub_ = sub; embed(P, cr, in); allowSub_ = false; }
            else unify(P, 0, b.first, b.second, "argument");
        }
        curCallee_ = 0;
    }
}
} // namespace types
