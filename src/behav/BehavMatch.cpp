// behav/BehavMatch.cpp -- pairs functions by their prints, with the call graph to tell twins apart; the database file (Behav.h).
#include "behav/Behav.h"
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <map>
#include <unordered_map>
#include <unordered_set>

namespace bhv {
namespace {
constexpr float kStub = 0.3f;   // what agreeing with calls not followed adds
// how much a class of feature says when it agrees, and how much it counts against a pair when only one side has it. What a void
// function leaves in rax is junk, and which extra words are read is the optimiser's choice: agreeing is evidence, differing is not.
struct ClassW { float hit, miss; };
const ClassW kClass[cClsCount] = {
    /*mem*/ { 1.f, 1.f }, /*memrun*/ { 1.f, 1.f }, /*global*/ { .5f, .3f }, /*read*/ { .3f, .1f }, /*import*/ { .8f, .8f }, /*imparg*/ { .7f, .2f }, /*icall*/ { .8f, .5f },
    /*ret*/ { .8f, .2f }, /*ret32*/ { .8f, .3f }, /*ret8*/ { .2f, .05f }, /*retf*/ { .5f, .02f }, /*end*/ { .5f, .5f }, /*slow*/ { .5f, .2f }, /*call*/ { .5f, .2f } };
inline int ClsOf(uint64_t f) { return std::min<int>((int)(f & 15), cClsCount - 1); }

struct Side {
    const Program& P; std::vector<std::vector<uint32_t>> f;   // features as ids
    std::vector<std::vector<uint32_t>> near;                 // callers (bit 31) and callees
    std::vector<float> own;                                  // information of everything it did
    std::vector<int> mate;
    explicit Side(const Program& p) : P(p), f(p.fns.size()), near(p.fns.size()), own(p.fns.size()), mate(p.fns.size(), -1) {
        for (size_t i = 0; i < p.fns.size(); ++i) for (uint32_t c : p.prints[i].calls) { near[i].push_back(c); near[c].push_back((uint32_t)i | 0x80000000u); }
        for (auto& v : near) std::sort(v.begin(), v.end());
    }
};
struct Cand { int a; float sim, stub, info, score; int nb; };
}  // namespace

const char* WhyText(Why w) {
    switch (w) {
    case Why::Proposed: return "proposed";
    case Why::LowSignal: return "does too little to be recognised";
    case Why::NoCandidate: return "nothing behaves like it";
    case Why::Unlike: return "the most similar function is not similar enough";
    case Why::Alone: return "little behaviour, and no matched caller or callee confirms it";
    case Why::Twins: return "several functions behave the same";
    }
    return "?";
}

std::vector<Match> MatchAll(const Program& A, const Program& B, const MatchOptions& o) {
    std::vector<Match> out(B.fns.size());
    if (A.fns.empty() || B.fns.empty()) return out;
    Side a(A), b(B);
    // number the features both or either have
    std::vector<uint64_t> all;
    for (auto* p : { &A, &B }) for (auto& x : p->prints) all.insert(all.end(), x.f.begin(), x.f.end());
    std::sort(all.begin(), all.end()); all.erase(std::unique(all.begin(), all.end()), all.end());
    std::vector<uint32_t> dfA(all.size()), dfB(all.size());
    auto number = [&](Side& s, std::vector<uint32_t>& df) { for (size_t i = 0; i < s.f.size(); ++i) for (uint64_t x : s.P.prints[i].f) { uint32_t id = (uint32_t)(std::lower_bound(all.begin(), all.end(), x) - all.begin()); s.f[i].push_back(id); ++df[id]; } };
    number(a, dfA); number(b, dfB);
    std::vector<float> bits(all.size());
    for (size_t i = 0; i < all.size(); ++i) bits[i] = (float)std::log2((double)(A.fns.size() + B.fns.size()) / std::max<uint32_t>(dfA[i] + dfB[i], 2)) ;
    for (Side* s : { &a, &b }) for (size_t i = 0; i < s->f.size(); ++i) for (uint32_t id : s->f[i]) if (!(all[id] & 16)) s->own[i] += bits[id] * kClass[ClsOf(all[id])].hit;
    // who has a feature, for those few enough functions share
    constexpr uint32_t kCommon = 300;
    std::vector<uint32_t> first(all.size() + 1);
    for (size_t i = 0; i < all.size(); ++i) first[i + 1] = first[i] + (dfA[i] <= kCommon ? dfA[i] : 0);
    std::vector<uint32_t> post(first.back()), fill(first.begin(), first.end() - 1);
    for (size_t i = 0; i < a.f.size(); ++i) for (uint32_t id : a.f[i]) if (dfA[id] <= kCommon) post[fill[id]++] = (uint32_t)i;

    std::vector<std::vector<Cand>> cand(b.f.size());
    std::vector<float> acc(a.f.size()); std::vector<uint32_t> hit;
    for (size_t i = 0; i < b.f.size(); ++i) {
        if (b.own[i] < o.minInfo) continue;
        hit.clear();
        for (uint32_t id : b.f[i]) if (dfA[id] && dfA[id] <= kCommon) for (uint32_t k = first[id]; k < first[id + 1]; ++k) { if (acc[post[k]] == 0) hit.push_back(post[k]); acc[post[k]] += bits[id] * kClass[ClsOf(all[id])].hit + 1e-6f; }
        size_t n = std::min<size_t>(hit.size(), 32);
        std::partial_sort(hit.begin(), hit.begin() + n, hit.end(), [&](uint32_t x, uint32_t y) { return acc[x] != acc[y] ? acc[x] > acc[y] : x < y; });
        for (size_t k = 0; k < n; ++k) {
            const auto &x = a.f[hit[k]], &y = b.f[i]; float both[2] = {}, miss[2] = {};   // [1]: calls not followed
            for (size_t p = 0, q = 0; p < x.size() || q < y.size();) {
                if (q == y.size() || (p < x.size() && x[p] < y[q])) { miss[all[x[p]] >> 4 & 1] += bits[x[p]] * kClass[ClsOf(all[x[p]])].miss; ++p; }
                else if (p == x.size() || y[q] < x[p]) { miss[all[y[q]] >> 4 & 1] += bits[y[q]] * kClass[ClsOf(all[y[q]])].miss; ++q; }
                else { both[all[x[p]] >> 4 & 1] += bits[x[p]] * kClass[ClsOf(all[x[p]])].hit; ++p; ++q; }
            }
            if (both[0] > 0) cand[i].push_back({ (int)hit[k], both[0] / (both[0] + miss[0]), both[1] / (both[1] + miss[1] + 20), both[0], 0, 0 });
        }
        for (uint32_t h : hit) acc[h] = 0;
    }
    // rounds: accept what is clear, then let accepted neighbours speak for their callers and callees
    struct Top { float s = 0, second = 0; int who = -1; void add(float v, int w) { if (v > s) { second = s; s = v; who = w; } else if (v > second) second = v; } };
    std::vector<Top> ta, tb;
    for (int round = 0; round < std::max(1, o.rounds); ++round) {
        ta.assign(a.f.size(), {}); tb.assign(b.f.size(), {});
        for (size_t i = 0; i < cand.size(); ++i) for (Cand& c : cand[i]) {
            int yes = 0, no = 0;
            if (round) for (uint32_t n : b.near[i]) {
                int m = b.mate[n & 0x7FFFFFFF]; if (m < 0) continue;
                if (std::binary_search(a.near[c.a].begin(), a.near[c.a].end(), (uint32_t)m | (n & 0x80000000u))) ++yes; else ++no;
            }
            c.nb = yes; c.score = c.sim + kStub * c.stub + 0.25f * ((float)yes / (yes + no + 1)) - 0.05f * ((float)no / (yes + no + 1));
            bool takenA = a.mate[c.a] >= 0 && a.mate[c.a] != (int)i, takenB = b.mate[i] >= 0 && b.mate[i] != c.a;
            if (!takenA) tb[i].add(c.score, c.a);
            if (!takenB) ta[c.a].add(c.score, (int)i);
        }
        std::vector<int> ma(a.f.size(), -1), mb(b.f.size(), -1); size_t changed = 0;
        for (size_t i = 0; i < cand.size(); ++i) {
            int x = tb[i].who; if (x < 0 || ta[x].who != (int)i) continue;
            const Cand* c = nullptr; for (auto& k : cand[i]) if (k.a == x) c = &k;
            if (c->sim < o.minSim || c->info < o.minInfo || tb[i].s - tb[i].second < o.margin || ta[x].s - ta[x].second < o.margin) continue;
            mb[i] = x; ma[x] = (int)i;
        }
        for (size_t i = 0; i < mb.size(); ++i) changed += mb[i] != b.mate[i];
        a.mate = ma; b.mate = mb;
        if (!changed) break;
    }
    // A function that only hands its work to another does the same as that one, and a compiler that puts the callee in line leaves
    // one function where the other build has two. So a pair with such a double on either side stands only when the double has its
    // own partner, called the same way round, or when the worlds without calls agree almost fully.
    std::vector<std::vector<std::pair<int, float>>> back(a.f.size());
    for (size_t i = 0; i < cand.size(); ++i) for (auto& c : cand[i]) back[c.a].push_back({ (int)i, c.sim });
    auto link = [](const Side& s, int x, int y) { return (std::binary_search(s.near[x].begin(), s.near[x].end(), (uint32_t)y) ? 1 : 0) | (std::binary_search(s.near[x].begin(), s.near[x].end(), (uint32_t)y | 0x80000000u) ? 2 : 0); };
    std::vector<char> doubt(b.f.size());
    // A pair no matched caller or callee speaks for stands on its own behaviour alone, and needs twice as much of it: two programs
    // that share nothing still have a few small functions that do the same.
    for (size_t i = 0; i < cand.size(); ++i) {
        int x = b.mate[i]; if (x < 0) continue;
        for (auto& k : cand[i]) if (k.a == x && !k.nb && (k.info < 2 * o.minInfo || k.sim < o.minSim + 0.1f)) { a.mate[x] = -1; b.mate[i] = -1; doubt[i] = 2; }
    }
    for (bool again = true; again;) {
        again = false;
        for (size_t i = 0; i < cand.size(); ++i) {
            int x = b.mate[i]; if (x < 0) continue;
            const Cand* c = nullptr; for (auto& k : cand[i]) if (k.a == x) c = &k;
            if (!c || c->stub >= 0.9f) continue;
            bool bad = false;
            for (auto& k : cand[i]) if (k.a != x && k.sim > c->sim - o.margin) if (int l = link(a, x, k.a)) bad = bad || a.mate[k.a] < 0 || link(b, (int)i, a.mate[k.a]) != l;
            for (auto& k : back[x]) if (k.first != (int)i && k.second > c->sim - o.margin) if (int l = link(b, (int)i, k.first)) bad = bad || b.mate[k.first] < 0 || link(a, x, b.mate[k.first]) != l;
            if (bad) { a.mate[x] = -1; b.mate[i] = -1; doubt[i] = 1; again = true; }
        }
    }
    for (size_t i = 0; i < out.size(); ++i) {
        Match& m = out[i];
        if (b.own[i] < o.minInfo) { m.why = Why::LowSignal; m.info = b.own[i]; continue; }
        if (cand[i].empty()) { m.why = Why::NoCandidate; continue; }
        const Cand* best = nullptr; float second = 0;
        for (auto& c : cand[i]) if (c.a == b.mate[i] || (b.mate[i] < 0 && (!best || c.score > best->score))) best = &c;
        for (auto& c : cand[i]) if (&c != best) second = std::max(second, c.sim);
        m.a = best->a; m.sim = best->sim; m.stub = best->stub; m.second = second; m.info = best->info; m.neighbours = best->nb;
        m.why = b.mate[i] >= 0 ? Why::Proposed : doubt[i] == 2 ? Why::Alone : doubt[i] ? Why::Twins : best->sim < o.minSim || best->info < o.minInfo ? Why::Unlike : Why::Twins;
    }
    return out;
}

std::string TruthName(std::string n) {
    for (const char* mark : { ".constprop.", ".isra." }) { size_t p = n.find(mark); if (p != std::string::npos && p) n.erase(p); }
    return n;
}

Score Evaluate(const Program& A, const Program& B, const std::vector<Match>& m, std::vector<size_t>* wrong) {
    Score s; std::unordered_multimap<std::string, size_t> byName;
    for (size_t i = 0; i < A.fns.size(); ++i) if (!A.fns[i].name.empty()) byName.emplace(TruthName(A.fns[i].name), i);
    for (size_t i = 0; i < B.fns.size(); ++i) {
        if (B.fns[i].name.empty()) continue;
        std::string n = TruthName(B.fns[i].name); auto r = byName.equal_range(n);
        const Match& x = m[i]; bool there = r.first != r.second, proposed = x.why == Why::Proposed && !A.fns[x.a].name.empty();
        bool ok = proposed && TruthName(A.fns[x.a].name) == n;
        auto whole = [](const std::string& x) { return x.substr(0, x.find(".part.")); };
        bool part = proposed && !ok && whole(TruthName(A.fns[x.a].name)) == whole(n);
        if (part) ++s.part;
        if (proposed && !ok && !part) { ++s.wrong; if (wrong) wrong->push_back(i); if (!there) ++s.absentWrong; }
        if (!there) continue;
        bool same = false; for (auto it = r.first; it != r.second; ++it) same = same || A.prints[it->second].code == B.prints[i].code;
        ++s.named; s.diff += !same;
        if (x.why == Why::LowSignal) { ++s.lowSignal; continue; }
        ++s.signal; s.diffSignal += !same;
        if (ok) { ++s.right; s.diffRight += !same; } else if (proposed) s.diffWrong += !same && !part; else ++s.withheld;
        if (x.a >= 0 && TruthName(A.fns[x.a].name) == n) ++s.rank1;
    }
    return s;
}
}  // namespace bhv
