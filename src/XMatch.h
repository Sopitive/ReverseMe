#pragma once
// ---------------------------------------------------------------------------
// XMatch.h  --  cross-architecture function matching from `fingerprint` features
//
// The native port of tools/xmatch/fpmatch.py, for `xdiff` (and the GUI's Compare on an Xbox 360 .xex). The
// features come from the decompiler's optimised IR (dcbridge::Fingerprint), so they mean the same thing on a
// PowerPC and an x64 build: folded constants, float / read-only values, string literals, switch case sets,
// vtable slots (as slot numbers), callees in call order, shape counts.
//
//   Tier A  anchors: functions sharing RARE tokens (each token in <= kRare functions on each side), scored by
//           rarity on both sides and normalised by the larger side's token weight; mutual best with a margin.
//   Tier P  call-sequence alignment from matched pairs: each pair's callees are mapped through the matches so
//           far and aligned (LCS); unmatched calls in an aligned position or an equal-length gap pair up, when
//           they share at least one feature token and have a plausible shape, and every parent that proposes x
//           proposes the same y. Callers are NOT aligned: their address order is not preserved across builds.
//
// MEASURED (Reach Jul-2011 xex vs reach_tag_test.exe, scored against the tag build's lowercase Bungie names):
// tier A 5,983 matches at 96.5%; tier P ~3,100 at ~86% (the errors: encode/decode twins and sibling functions
// sharing a subsystem's tag-group constants).
// ---------------------------------------------------------------------------
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace xmatch {

struct Fp {
    uint32_t rva = 0;
    int blocks = 0, br = 0, back = 0, params = 0, stores = 0;
    std::vector<uint32_t> calls;                 // direct callees in call order
    std::unordered_map<std::string, int> tok;    // feature token -> count
};

struct Match { uint32_t a = 0, b = 0; char tier = 'A'; double score = 0; };

// the feature tokens of one fingerprint line's arrays (same rules as fpmatch.py tokens())
inline void AddTokens(Fp& f, const std::vector<std::string>& strs, const std::vector<int64_t>& consts,
                      const std::vector<std::string>& ro, const std::vector<std::string>& sw, const std::vector<int64_t>& vs) {
    for (auto& s : strs) f.tok["s:" + s]++;
    for (int64_t v : consts) if (v >= 16 || v <= -16) f.tok["c:" + std::to_string(v)]++;   // small: loop bounds, flag bits, pointer scaling
    for (auto& x : ro) if (x != "f0" && x != "f-0" && x != "f1" && x != "f-1") f.tok["f:" + x]++;
    for (auto& x : sw) f.tok["sw:" + x]++;
    for (int64_t x : vs) f.tok["v:" + std::to_string(x)]++;
}

class Matcher {
public:
    int rare = 4; double minAnchor = 0.35, margin = 1.25; int propEvidence = 1;

    std::vector<Match> Run(const std::vector<Fp>& A, const std::vector<Fp>& B) {
        a_ = &A; b_ = &B;
        for (size_t i = 0; i < A.size(); ++i) ia_[A[i].rva] = i;
        for (size_t i = 0; i < B.size(); ++i) ib_[B[i].rva] = i;
        for (auto& f : A) for (auto& [t, n] : f.tok) ++dfA_[t];
        for (auto& f : B) for (auto& [t, n] : f.tok) ++dfB_[t];
        totA_.resize(A.size()); totB_.resize(B.size());
        for (size_t i = 0; i < A.size(); ++i) totA_[i] = Total(A[i]);
        for (size_t i = 0; i < B.size(); ++i) totB_[i] = Total(B[i]);
        Anchors();
        Align();
        std::vector<Match> out;
        for (auto& [a, m] : match_) out.push_back(m);
        std::sort(out.begin(), out.end(), [](const Match& x, const Match& y) { return x.a < y.a; });
        return out;
    }

private:
    const std::vector<Fp>* a_ = nullptr; const std::vector<Fp>* b_ = nullptr;
    std::unordered_map<uint32_t, size_t> ia_, ib_;
    std::unordered_map<std::string, int> dfA_, dfB_;
    std::vector<double> totA_, totB_;
    std::map<uint32_t, Match> match_;            // by A rva
    std::unordered_set<uint32_t> usedB_;

    double W(const std::string& t) const {
        auto x = dfA_.find(t), y = dfB_.find(t);
        if (x == dfA_.end() || y == dfB_.end()) return 0;
        return 0.5 * (std::log(1.0 + (double)a_->size() / x->second) + std::log(1.0 + (double)b_->size() / y->second));
    }
    double Total(const Fp& f) const { double s = 0; for (auto& [t, n] : f.tok) s += W(t) * n; return s; }
    double Sim(size_t ai, size_t bi) const {
        const Fp &x = (*a_)[ai], &y = (*b_)[bi];
        const Fp& small = x.tok.size() <= y.tok.size() ? x : y; const Fp& big = &small == &x ? y : x;
        double sh = 0;
        for (auto& [t, n] : small.tok) { auto it = big.tok.find(t); if (it != big.tok.end()) sh += W(t) * std::min(n, it->second); }
        double d = std::max(totA_[ai], totB_[bi]);
        return d > 0 ? sh / d : 0;
    }
    static double Ratio(double a, double b) { return a == b ? 1.0 : (std::max(a, b) > 0 ? std::min(a, b) / std::max(a, b) : 1.0); }
    double Shape(size_t ai, size_t bi) const {
        const Fp &x = (*a_)[ai], &y = (*b_)[bi];
        return 0.4 * Ratio(x.blocks + 1, y.blocks + 1) + 0.3 * Ratio(x.calls.size() + 1.0, y.calls.size() + 1.0) + 0.1 * (x.params == y.params)
             + 0.1 * Ratio(x.br + 1, y.br + 1) + 0.1 * ((x.back > 0) == (y.back > 0));
    }
    int Shared(size_t ai, size_t bi) const {
        const Fp &x = (*a_)[ai], &y = (*b_)[bi]; int n = 0;
        for (auto& [t, c] : x.tok) if (y.tok.count(t)) ++n;
        return n;
    }

    void Anchors() {
        const auto &A = *a_, &B = *b_;
        std::unordered_map<std::string, std::vector<size_t>> inv;
        for (size_t i = 0; i < B.size(); ++i) for (auto& [t, n] : B[i].tok) if (dfB_[t] <= rare) inv[t].push_back(i);
        struct Cand { double s; size_t b; };
        std::vector<std::vector<Cand>> cand(A.size());
        std::unordered_map<size_t, std::pair<double, size_t>> bestB;   // b -> (score, a)
        for (size_t i = 0; i < A.size(); ++i) {
            std::unordered_set<size_t> bs;
            for (auto& [t, n] : A[i].tok) {
                if (dfA_[t] > rare) continue;
                auto it = inv.find(t); if (it == inv.end()) continue;
                for (size_t b : it->second) bs.insert(b);
            }
            if (bs.empty()) continue;
            std::vector<Cand> v;
            for (size_t b : bs) v.push_back({ Sim(i, b) * (0.7 + 0.3 * Shape(i, b)), b });
            std::sort(v.begin(), v.end(), [](const Cand& x, const Cand& y) { return x.s > y.s; });
            if (v.size() > 3) v.resize(3);
            for (auto& c : v) { auto& bb = bestB[c.b]; if (c.s > bb.first) bb = { c.s, i }; }
            cand[i] = std::move(v);
        }
        for (size_t i = 0; i < A.size(); ++i) {
            auto& v = cand[i]; if (v.empty()) continue;
            double s = v[0].s, second = v.size() > 1 ? v[1].s : 0; size_t b = v[0].b;
            if (s < minAnchor || bestB[b].second != i || usedB_.count(B[b].rva)) continue;
            if (second > 0 && s < margin * second) continue;
            match_[A[i].rva] = { A[i].rva, B[b].rva, 'A', s }; usedB_.insert(B[b].rva);
        }
    }

    bool Plausible(size_t ai, size_t bi) const {
        const Fp &x = (*a_)[ai], &y = (*b_)[bi];
        if (Shared(ai, bi) < propEvidence) return false;   // call position alone paired the wrong neighbour
        int bx = x.blocks + 1, by = y.blocks + 1;
        if (std::max(bx, by) > 3 * std::min(bx, by) + 2) return false;
        size_t cx = x.calls.size(), cy = y.calls.size();
        if (std::max(cx, cy) > 2 * std::min(cx, cy) + 3) return false;
        return true;
    }

    // LCS alignment of two key sequences (0 = an unmatched call, a wildcard that equals another wildcard; otherwise
    // the B rva the call maps to). Returns aligned index pairs, plus the pairs of equal-length gaps between them.
    static std::vector<std::pair<int, int>> AlignSeq(const std::vector<uint64_t>& ka, const std::vector<uint64_t>& kb) {
        int n = (int)ka.size(), m = (int)kb.size();
        std::vector<std::pair<int, int>> out;
        if (!n || !m) return out;
        std::vector<std::vector<uint16_t>> L(n + 1, std::vector<uint16_t>(m + 1, 0));
        for (int i = n - 1; i >= 0; --i) for (int j = m - 1; j >= 0; --j)
            L[i][j] = ka[i] == kb[j] ? L[i + 1][j + 1] + 1 : std::max(L[i + 1][j], L[i][j + 1]);
        int i = 0, j = 0, gi = 0, gj = 0;
        auto gap = [&](int i2, int j2) { if (i2 - gi == j2 - gj) for (int k = 0; k < i2 - gi; ++k) out.push_back({ gi + k, gj + k }); };
        while (i < n && j < m) {
            if (ka[i] == kb[j]) { gap(i, j); out.push_back({ i, j }); ++i; ++j; gi = i; gj = j; }
            else if (L[i + 1][j] >= L[i][j + 1]) ++i; else ++j;
        }
        gap(n, m);
        return out;
    }

    void Align() {
        const auto &A = *a_, &B = *b_;
        for (int round = 0; round < 30; ++round) {
            std::map<uint32_t, std::map<uint32_t, int>> votes;   // a rva -> b rva -> votes
            std::map<uint32_t, std::set<uint32_t>> rev;
            for (auto& [ar, m] : match_) {
                const Fp& fa = A[ia_[ar]]; auto itb = ib_.find(m.b); if (itb == ib_.end()) continue; const Fp& fb = B[itb->second];
                std::vector<uint32_t> sa, sb;
                for (uint32_t c : fa.calls) if (ia_.count(c)) sa.push_back(c);
                for (uint32_t c : fb.calls) if (ib_.count(c)) sb.push_back(c);
                if (sa.size() > 600) sa.resize(600);
                if (sb.size() > 600) sb.resize(600);
                std::vector<uint64_t> ka, kb;
                for (uint32_t c : sa) { auto it = match_.find(c); ka.push_back(it == match_.end() ? 0 : (uint64_t)it->second.b + 1); }
                for (uint32_t c : sb) kb.push_back(usedB_.count(c) ? (uint64_t)c + 1 : 0);
                for (auto [i, j] : AlignSeq(ka, kb)) {
                    if (ka[i] || kb[j]) continue;                     // only unmatched x unmatched
                    uint32_t x = sa[i], y = sb[j];
                    if (match_.count(x) || usedB_.count(y) || !Plausible(ia_[x], ib_[y])) continue;
                    votes[x][y]++; rev[y].insert(x);
                }
            }
            int added = 0;
            for (auto& [x, cnt] : votes) {
                if (cnt.size() != 1) continue;                            // parents disagree
                uint32_t y = cnt.begin()->first;
                if (rev[y].size() != 1 || usedB_.count(y)) continue;     // y proposed for two different x
                match_[x] = { x, y, 'P', (double)cnt.begin()->second }; usedB_.insert(y); ++added;
            }
            if (!added) break;
        }
    }
};

}  // namespace xmatch
