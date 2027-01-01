// dc/Dom.cpp — dominators, dominance frontiers, post-dominators.
// Cooper/Harvey/Kennedy "A Simple, Fast Dominance Algorithm" over RPO.
#include "dc/Passes.h"
#include <algorithm>

namespace dc {

static void Rpo(const Function& fn, int entry, std::vector<int>& rpo) {
    std::vector<char> seen(fn.b.size(), 0);
    std::vector<std::pair<int, size_t>> stk;
    std::vector<int> post;
    stk.push_back({ entry, 0 }); seen[entry] = 1;
    while (!stk.empty()) {
        auto& [b, i] = stk.back();
        const auto& S = fn.b[b].succ;
        if (i < S.size()) {
            int s = S[i++];
            if (s >= 0 && !seen[s] && !fn.b[s].dead) { seen[s] = 1; stk.push_back({ s, 0 }); }
        } else { post.push_back(b); stk.pop_back(); }
    }
    rpo.assign(post.rbegin(), post.rend());
}

DomInfo ComputeDom(const Function& fn) {
    DomInfo d;
    size_t n = fn.b.size();
    Rpo(fn, fn.entry, d.rpo);
    d.order.assign(n, -1);
    for (size_t i = 0; i < d.rpo.size(); ++i) d.order[d.rpo[i]] = (int)i;
    d.idom.assign(n, -1);
    int e = fn.entry;
    d.idom[e] = e;
    auto intersect = [&](int a, int b) {
        while (a != b) {
            while (d.order[a] > d.order[b]) a = d.idom[a];
            while (d.order[b] > d.order[a]) b = d.idom[b];
        }
        return a;
    };
    for (bool changed = true; changed;) {
        changed = false;
        for (int b : d.rpo) {
            if (b == e) continue;
            int ni = -1;
            for (int p : fn.b[b].pred) {
                if (d.order[p] < 0 || d.idom[p] < 0) continue;
                ni = ni < 0 ? p : intersect(p, ni);
            }
            if (ni >= 0 && d.idom[b] != ni) { d.idom[b] = ni; changed = true; }
        }
    }
    d.idom[e] = -1;
    d.kids.assign(n, {});
    for (int b : d.rpo) if (d.idom[b] >= 0) d.kids[d.idom[b]].push_back(b);
    d.in.assign(n, -1); d.out.assign(n, -1);
    int at = 0;
    std::vector<std::pair<int, size_t>> walk{ { e, 0 } };
    d.in[e] = at++;
    while (!walk.empty()) {
        auto& [b, i] = walk.back();
        if (i < d.kids[b].size()) { const int k = d.kids[b][i++]; d.in[k] = at++; walk.push_back({ k, 0 }); }
        else { d.out[b] = at - 1; walk.pop_back(); }
    }
    d.df.assign(n, {});
    for (int b : d.rpo) {
        const auto& P = fn.b[b].pred;
        int live = 0; for (int p : P) if (d.order[p] >= 0) ++live;
        if (live < 2) continue;
        for (int p : P) {
            if (d.order[p] < 0) continue;
            int r = p;
            while (r >= 0 && r != d.idom[b]) {
                auto& v = d.df[r];
                if (std::find(v.begin(), v.end(), b) == v.end()) v.push_back(b);
                r = d.idom[r];
            }
        }
    }
    return d;
}

// Post-dominators on the reversed CFG with a virtual exit node X = n. Blocks
// without successors (returns / unreachable) feed X. Blocks that cannot reach
// any exit (infinite loops) are attached to X as well so every live block has
// an ipdom.
std::vector<int> ComputePostDom(const Function& fn, const std::vector<bool>* restrictTo) {
    int n = (int)fn.b.size(), X = n;
    auto alive = [&](int b) { return b >= 0 && b < n && !fn.b[b].dead && (!restrictTo || (*restrictTo)[b]); };
    std::vector<std::vector<int>> rs(n + 1), rp(n + 1);   // reversed succ / pred
    for (int b = 0; b < n; ++b) {
        if (!alive(b)) continue;
        int outs = 0;
        for (int s : fn.b[b].succ) if (alive(s)) { rs[s].push_back(b); rp[b].push_back(s); ++outs; }
        if (!outs) { rs[X].push_back(b); rp[b].push_back(X); }
    }
    // reverse-graph RPO from X; unreached live blocks get an edge to X and we retry
    std::vector<int> order(n + 1, -1), rpo;
    for (int round = 0; round <= n; ++round) {
        std::vector<char> seen(n + 1, 0); std::vector<int> post;
        std::vector<std::pair<int, size_t>> stk; stk.push_back({ X, 0 }); seen[X] = 1;
        while (!stk.empty()) {
            auto& [b, i] = stk.back();
            if (i < rs[b].size()) { int s = rs[b][i++]; if (!seen[s]) { seen[s] = 1; stk.push_back({ s, 0 }); } }
            else { post.push_back(b); stk.pop_back(); }
        }
        int missing = -1;
        for (int b = n - 1; b >= 0; --b) if (alive(b) && !seen[b]) { missing = b; break; }
        if (missing < 0) { rpo.assign(post.rbegin(), post.rend()); break; }
        // pick the highest-address unreached block (likely the loop's tail) as a pseudo exit
        rs[X].push_back(missing); rp[missing].push_back(X);
    }
    for (size_t i = 0; i < rpo.size(); ++i) order[rpo[i]] = (int)i;
    std::vector<int> ip(n + 1, -1); ip[X] = X;
    auto intersect = [&](int a, int b) {
        while (a != b) {
            while (order[a] > order[b]) a = ip[a];
            while (order[b] > order[a]) b = ip[b];
        }
        return a;
    };
    for (bool changed = true; changed;) {
        changed = false;
        for (int b : rpo) {
            if (b == X) continue;
            int ni = -1;
            for (int p : rp[b]) { if (order[p] < 0 || ip[p] < 0) continue; ni = ni < 0 ? p : intersect(p, ni); }
            if (ni >= 0 && ip[b] != ni) { ip[b] = ni; changed = true; }
        }
    }
    ip.resize(n);
    return ip;
}

} // namespace dc
