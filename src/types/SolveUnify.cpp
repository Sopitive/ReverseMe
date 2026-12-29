// types/Solve.cpp — unification with offsets + compatibility-checked merges (Solve.h).
#include "types/Solve.h"
#include <algorithm>
#include <cstdio>
#include <tuple>

namespace types {

namespace {
inline uint8_t SizeBit(uint32_t sz) { switch (sz) { case 1: return 1; case 2: return 2; case 4: return 4; case 8: return 8; case 16: return 16; default: return 32; } }
inline uint32_t MaxSize(uint8_t bits) { for (int i = 5; i >= 0; --i) if (bits & (1u << i)) return i == 5 ? 0 : 1u << i; return 0; }
inline bool IsPtrish(const FInfo& f) { return f.ptr >= 0 || (f.kinds & K_PTR); }
constexpr int64_t kMaxOff = 0x200000;
} // namespace

std::pair<int, int64_t> Solver::find(int x) {
    int64_t off = 0; int r = x;
    while (n_[r].parent >= 0) { off += n_[r].off; r = n_[r].parent; }
    // path compression: point every node on the path straight at the root
    int64_t acc = off; int c = x;
    while (n_[c].parent >= 0) { int p = n_[c].parent; int64_t o = n_[c].off; n_[c].parent = r; n_[c].off = acc; acc -= o; c = p; }
    return { r, off };
}

void Solver::addOrigin(Node& n, const Origin& o) {
    for (auto& x : n.origins) if (x.kind == o.kind && x.a == o.a && x.b == o.b) return;
    n.origins.push_back(o);
    std::stable_sort(n.origins.begin(), n.origins.end(), [](const Origin& a, const Origin& b) { return a.score > b.score; });
    if (n.origins.size() > 4) n.origins.resize(4);
}

int Solver::newNode(const Origin& o) { n_.emplace_back(); addOrigin(n_.back(), o); return (int)n_.size() - 1; }

int Solver::paramNode(uint32_t fn, int idx) {
    uint64_t key = ((uint64_t)fn << 8) | (uint64_t)idx;
    auto it = paramNode_.find(key); if (it != paramNode_.end()) return it->second;
    Origin o; o.kind = O_PARAM; o.a = fn; o.b = idx; o.score = (in_.fnName && !in_.fnName(fn).empty()) ? 6 : 2;
    int n = newNode(o); paramNode_[key] = n;
    auto t = thisLabel_.find(fn);
    if (idx == 0 && t != thisLabel_.end()) { n_[n].label[0] = t->second; applyClassSize(n, t->second); }
    return n;
}
int Solver::retNode(uint32_t fn) {
    auto it = retNode_.find(fn); if (it != retNode_.end()) return it->second;
    Origin o; o.kind = O_RET; o.a = fn; o.score = (in_.fnName && !in_.fnName(fn).empty()) ? 5 : 1;
    int n = newNode(o); retNode_[fn] = n; return n;
}
int Solver::globalNode(uint32_t rva) {
    auto it = globalNode_.find(rva); if (it != globalNode_.end()) return it->second;
    Origin o; o.kind = O_GLOBAL; o.a = rva; o.score = (in_.dataName && !in_.dataName(rva).empty()) ? 7 : 3;
    int n = newNode(o); globalNode_[rva] = n; return n;
}

FInfo& Solver::field(int root, int64_t off) {    return n_[root].f[off];
}

// Can root rb be laid over root ra at offset k (rb's 0 == ra's k)? Strong conflicts
// (different anchored classes/tag structs, pointer vs float, a seeded field contradicted)
// always refuse; weak ones (width clashes, partial overlaps) refuse when they are a
// sizeable share of the shared fields.
bool Solver::compatible(int ra, int rb, int64_t k, std::string& why) const {
    const Node& A = n_[ra]; const Node& B = n_[rb];
    for (auto& [o, l] : B.label) {
        auto it = A.label.find(o + k);
        if (it != A.label.end() && it->second != l && !(allowSub_ && sameOrBase(it->second, l))) { why = "labels " + labels_[it->second].name + " vs " + labels_[l].name; return false; }
    }
    if (A.label.count(0) && B.label.count(0) && k != 0 && A.seedSize == 0 && B.seedSize == 0) {
        // two anchored types overlapping at a shift: only fine for a base subobject (RTTI says so)
    }
    if (rules_ & R_SEEDBOUND) {
        // a seeded struct has an exact sizeof: nothing may land outside [0, sizeof)
        auto outside = [&](const Node& S, const Node& O, int64_t at) {   // O's 0 sits at S + at
            if (!S.seedSize || O.f.empty()) return false;
            const auto& last = *O.f.rbegin(); uint32_t lsz = MaxSize(last.second.sizes);
            return at + O.f.begin()->first < 0 || at + last.first + (lsz ? lsz : 1) > (int64_t)S.seedSize;
        };
        if (outside(A, B, k) || outside(B, A, -k)) { why = "outside the seeded sizeof"; return false; }
    }
    if ((rules_ & R_VTABLE) && (A.vt != B.vt)) {
        const Node& D = A.vt ? B : A;               // the non-vtable side must look like a slot table
        for (auto& [o, fi] : D.f) {
            uint32_t sz = MaxSize(fi.sizes);
            if ((sz && sz != 8) || (fi.kinds & (K_FLOAT | K_VEC))) { why = "vtable vs data"; return false; }
        }
    }
    int strong = 0, weak = 0, shared = 0;
    const bool bSmall = B.f.size() <= A.f.size();
    const auto& S = bSmall ? B.f : A.f; const auto& L = bSmall ? A.f : B.f;
    const int64_t sh = bSmall ? k : -k;   // offset in L of an S field at o is o + sh
    for (auto& [o, fs] : S) {
        int64_t lo = o + sh; uint32_t ssz = MaxSize(fs.sizes); if (!ssz) ssz = 1;
        auto it = L.lower_bound(lo - 16);
        for (; it != L.end() && it->first < lo + (int64_t)ssz; ++it) {
            uint32_t lsz = MaxSize(it->second.sizes); if (!lsz) lsz = 1;
            if (it->first + (int64_t)lsz <= lo) continue;
            const FInfo& fl = it->second;
            const bool seeded = fs.seed || fl.seed;
            if (it->first == lo) {
                ++shared;
                bool fpS = (fs.kinds & K_FLOAT) && !(fs.kinds & K_INT), fpL = (fl.kinds & K_FLOAT) && !(fl.kinds & K_INT);
                if ((fpS && IsPtrish(fl)) || (fpL && IsPtrish(fs))) { ++strong; why = "float vs pointer"; }
                else if (ssz != lsz) { if (seeded) { ++strong; why = "width vs seeded field"; } else { ++weak; why = "width clash"; } }
            } else { if (seeded) { ++strong; why = "straddles a seeded field"; } else { ++weak; why = "partial overlap"; } }
        }
    }
    if (strong) return false;
    if (weak > std::max(1, shared / 4)) { if (why.empty()) why = "overlaps"; return false; }
    return true;
}

void Solver::merge(int dst, int src, int64_t shift, std::vector<std::tuple<int, int64_t, int, int64_t>>& pend) {
    Node& S = n_[src];
    for (auto& [o, fs] : S.f) {
        int64_t no = o + shift;
        if (no < -kMaxOff || no > kMaxOff) continue;
        FInfo& fd = n_[dst].f[no];
        fd.sizes |= fs.sizes; fd.kinds |= fs.kinds; fd.r += fs.r; fd.w += fs.w; fd.seed |= fs.seed;
        if (fd.name < 0) fd.name = fs.name;
        if (fs.count > fd.count) fd.count = fs.count;
        if (fs.ptr >= 0) { if (fd.ptr < 0) { fd.ptr = fs.ptr; fd.pdelta = fs.pdelta; } else pend.emplace_back(fd.ptr, fd.pdelta, fs.ptr, fs.pdelta); }
    }
    for (auto& [o, l] : S.label) n_[dst].label.emplace(o + shift, l);
    for (auto& [o, s] : S.stride) n_[dst].stride.emplace(o + shift, s);
    Node& D = n_[dst];
    D.nfns += S.nfns; D.recvPtr += S.recvPtr; D.deref |= S.deref; D.vt |= S.vt;
    if (S.seedSize && shift == 0) D.seedSize = std::max(D.seedSize, S.seedSize);
    for (auto& o : S.origins) addOrigin(D, o);
    S.f.clear(); S.label.clear(); S.stride.clear(); S.origins.clear();
}

bool Solver::unify(int a, int64_t da, int b, int64_t db, const char* why, bool force) {
    std::vector<std::tuple<int, int64_t, int, int64_t>> pend;
    pend.emplace_back(a, da, b, db);
    bool first = true, ok = true;
    for (size_t i = 0; i < pend.size() && i < 100000; ++i) {
        auto [x, dx, y, dy] = pend[i];
        auto [rx, ox] = find(x); auto [ry, oy] = find(y);
        int64_t k = ox + dx - oy - dy;          // ry's origin sits at rx + k
        if (rx == ry) { if (k) { int64_t s = k < 0 ? -k : k; if (s <= 0x10000) n_[rx].stride.emplace(std::min(ox + dx, oy + dy), (uint32_t)s); } first = false; continue; }
        if (k < -kMaxOff || k > kMaxOff) { if (first) ok = false; first = false; continue; }
        std::string w;
        if (!force && !compatible(rx, ry, k, w)) {
            if (first) { ok = false; char b2[64]; snprintf(b2, sizeof b2, " [fn 0x%X]", curFn_);
                reject(std::string(why) + ": " + w + b2); }
            first = false; continue;
        }
        first = false;
        ++nUnified_;
        if (trace_) {
            auto lab = [&](int r) { auto it = n_[r].label.find(0); return it != n_[r].label.end() && labels_[it->second].name == traceLabel_; };
            int64_t ex = std::max(extent(rx), extent(ry));
            int64_t lo = std::min(extent(rx), extent(ry)), kk = k < 0 ? -k : k;
            int64_t nx = std::max(extent(rx), k + extent(ry));
            if (traceLabel_ == "*" ? (ex < 0x8000 && nx >= 0x8000 && lo > 0) : ((lab(rx) || lab(ry)) && ex < 0x8000 && nx >= 0x8000)) {
                char b[160]; snprintf(b, sizeof b, "%s k=%llX ext %llX/%llX f %zu/%zu", why, (long long)k, (long long)extent(rx), (long long)extent(ry), n_[rx].f.size(), n_[ry].f.size());
                bigJoins_[{ b, curCallee_ ? curCallee_ : curFn_ }]++;
            }
        }
        // the node with the bigger field map stays the root (small-to-large)
        if (n_[rx].f.size() >= n_[ry].f.size()) { n_[ry].parent = rx; n_[ry].off = k; merge(rx, ry, k, pend); }
        else { n_[rx].parent = ry; n_[rx].off = -k; merge(ry, rx, -k, pend); }
    }
    return ok;
}

} // namespace types

namespace types {
int64_t Solver::extent(int root) const {
    const Node& N = n_[root];
    int64_t e = N.seedSize;
    if (!N.f.empty()) { auto& l = *N.f.rbegin(); uint32_t sz = MaxSize(l.second.sizes); e = std::max<int64_t>(e, l.first + (sz ? sz : 1) - std::min<int64_t>(0, N.f.begin()->first)); }
    return e;
}
bool Solver::embed(int p, int r, int64_t at) {
    auto [rp, op] = find(p); auto [rr, orr] = find(r);
    if (rp == rr) return true;
    int64_t k = orr + at - op;                 // rp's 0 sits at rr + k
    if (k < -kMaxOff || k > kMaxOff) return false;
    std::string w;
    if (!compatible(rr, rp, k, w)) { char b2[64]; snprintf(b2, sizeof b2, " [fn 0x%X]", curFn_); reject("embedded argument: " + w + b2); return false; }
    std::vector<std::tuple<int, int64_t, int, int64_t>> pend;
    for (auto& [o, fs] : n_[rp].f) {
        int64_t no = o + k; if (no < -kMaxOff || no > kMaxOff) continue;
        FInfo& fd = n_[rr].f[no];
        fd.sizes |= fs.sizes; fd.kinds |= fs.kinds; fd.seed |= fs.seed;
        if (fd.name < 0) fd.name = fs.name;
        if (fs.ptr >= 0) { if (fd.ptr < 0) { fd.ptr = fs.ptr; fd.pdelta = fs.pdelta; } else pend.emplace_back(fd.ptr, fd.pdelta, fs.ptr, fs.pdelta); }
    }
    for (auto& [o, l] : n_[rp].label) if (o + k != 0) n_[rr].label.emplace(o + k, l);   // the container is not its first member
    n_[rr].deref |= n_[rp].deref;
    for (auto& [x, dx, y, dy] : pend) unify(x, dx, y, dy, "embedded pointer field");
    return true;
}
} // namespace types

namespace types {
// Roots anchored to the same RTTI class / tag struct at +0 are one type when their
// evidence agrees (two `this` nodes of c_foo that never met through a call).
void Solver::unifyByLabel() {
    std::unordered_map<int, int> first;
    for (size_t i = 0; i < n_.size(); ++i) {
        if (n_[i].parent >= 0) continue;
        auto it = n_[i].label.find(0); if (it == n_[i].label.end()) continue;
        auto f = first.emplace(it->second, (int)i);
        if (!f.second) unify(f.first->second, 0, (int)i, 0, "same class");
    }
}
} // namespace types

namespace types {
std::unordered_map<std::string, uint32_t> Solver::classSizes() {
    std::unordered_map<int, std::map<uint32_t, uint32_t>> votes;
    for (auto& [node, n] : allocs_) {
        auto [r, off] = find(node); if (off) continue;
        auto it = n_[r].label.find(0); if (it == n_[r].label.end() || labels_[it->second].kind != 1) continue;
        votes[it->second][n]++;
    }
    std::unordered_map<std::string, uint32_t> out;
    for (auto& [l, v] : votes) {
        uint32_t tot = 0, best = 0, bn = 0;
        for (auto& [n, c] : v) { tot += c; if (c > best) { best = c; bn = n; } }
        if (best * 10 >= tot * 6) out[labels_[l].name] = bn;
    }
    return out;
}
} // namespace types
