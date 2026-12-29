#pragma once
// ---------------------------------------------------------------------------
// BuildDiff.h  --  `builddiff`: match functions between two builds of a module
//
// WHY THIS EXISTS
//   Annotations are keyed by build hash on purpose (RVAs drift), which means
//   every finding dies with the build it was made on. Three haloreach.dll
//   builds sit on disk; nothing carried 169 records from one to the next.
//
// HOW FUNCTIONS ARE MATCHED (index traits only; no decode, no network)
//   Tier S  the same multiset of string literals, unique on both sides.
//   Tier H  no strings: the same structural hash -- instruction count, direct
//           call count, indirect count, field displacements, small immediates,
//           vtable slots, shape flags -- unique on both sides.
//   Tier P  propagation along the call graph: when a matched pair's callee
//           lists have the same length, unmatched callees pair up by position
//           if they are structurally compatible (same call count and either
//           the same displacement set or the same strings). Then callers, the
//           same way. Repeated to a fixed point.
//   Everything else is reported as added / removed, never guessed.
//   A matched pair whose structural hash differs is reported as CHANGED.
//
// MEASURED (see docs/TOOLING_PLAN.md "Round 5"): scored against the `registrations`
// oracle -- ~1,900 script-function names recovered independently from each
// build's data tables -- so the number printed is precision on real functions,
// not self-agreement.
// ---------------------------------------------------------------------------

#include <string>
#include <vector>
#include <map>
#include <unordered_map>
#include <set>
#include <algorithm>
#include <functional>
#include <cstdint>
#include <cstdio>
#include "BinaryCache.h"

namespace bdiff {

struct Fn {
    uint32_t rva = 0, size = 0, insns = 0, flags = 0, nCalls = 0, indirect = 0;
    std::vector<std::string> strings;             // sorted
    std::vector<int64_t> disps, imms, vslots;      // sorted
    std::vector<uint32_t> callees;                 // in address order (the order the call sites appear is lost; address order is stable enough for propagation)
    uint64_t strHash = 0, structHash = 0;
};

inline uint64_t H(uint64_t h, uint64_t v) { h ^= v + 0x9E3779B97F4A7C15ull + (h << 6) + (h >> 2); return h; }
inline uint64_t HStr(uint64_t h, const std::string& s) { for (unsigned char c : s) h = H(h, c); return H(h, 0xFF); }

struct Build {
    std::vector<Fn> fns; std::unordered_map<uint32_t, size_t> byRva;
    std::unordered_map<uint64_t, std::vector<size_t>> byStr, byStruct;
    std::unordered_map<uint32_t, std::vector<uint32_t>> callers;

    void Load(const bincache::View& v) {
        fns.clear(); byRva.clear(); byStr.clear(); byStruct.clear(); callers.clear();
        fns.reserve(v.hdr->fnCount);
        for (uint32_t i = 0; i < v.hdr->fnCount; ++i) {
            const bincache::FnEntry& fe = v.fns[i]; Fn f;
            f.rva = fe.begin; f.size = fe.size; f.insns = fe.insns; f.flags = fe.flags & ~bincache::FF_FROM_ANALYZER; f.indirect = fe.indirect;
            uint32_t n; const int64_t* a;
            a = v.span(fe, bincache::SP_DISP_ALL, n); f.disps.assign(a, a + n);
            a = v.span(fe, bincache::SP_IMM, n); for (uint32_t k = 0; k < n; ++k) if (a[k] > -0x100000 && a[k] < 0x100000) f.imms.push_back(a[k]);   // addresses drift; small constants do not
            a = v.span(fe, bincache::SP_VSLOT, n); f.vslots.assign(a, a + n);
            a = v.span(fe, bincache::SP_CALL, n); for (uint32_t k = 0; k < n; ++k) f.callees.push_back((uint32_t)a[k]);
            f.nCalls = (uint32_t)f.callees.size();
            for (uint32_t k = 0; k < fe.strCnt; ++k) { const char* s = v.str(fe, k); if (s && *s) f.strings.push_back(s); }
            std::sort(f.strings.begin(), f.strings.end()); std::sort(f.disps.begin(), f.disps.end()); std::sort(f.imms.begin(), f.imms.end()); std::sort(f.vslots.begin(), f.vslots.end());
            uint64_t h = 1; for (auto& s : f.strings) h = HStr(h, s); f.strHash = f.strings.empty() ? 0 : h;
            h = H(7, f.insns); h = H(h, f.nCalls); h = H(h, f.indirect); h = H(h, f.flags);
            for (int64_t d : f.disps) h = H(h, (uint64_t)d); h = H(h, 0xD15B); for (int64_t d : f.imms) h = H(h, (uint64_t)d); h = H(h, 0x1AA);
            for (int64_t d : f.vslots) h = H(h, (uint64_t)d); f.structHash = H(h, f.strHash);
            byRva[f.rva] = fns.size(); fns.push_back(std::move(f));
        }
        for (size_t i = 0; i < fns.size(); ++i) { if (fns[i].strHash) byStr[fns[i].strHash].push_back(i); byStruct[fns[i].structHash].push_back(i);
            for (uint32_t c : fns[i].callees) callers[c].push_back(fns[i].rva); }
    }
};

struct Match { size_t a, b; char tier; bool changed; bool suspect; };

struct Result {
    std::vector<Match> matches; std::vector<size_t> onlyA, onlyB;
    size_t tierS = 0, tierH = 0, tierP = 0, tierT = 0, tierC = 0, tierN = 0, changed = 0, suspect = 0;
};

inline bool Compatible(const Fn& x, const Fn& y) {
    if (x.nCalls != y.nCalls) return false;
    if (!x.strings.empty() || !y.strings.empty()) return x.strings == y.strings;
    return x.disps == y.disps && x.indirect == y.indirect;
}

inline Result Diff(const Build& A, const Build& B, const std::map<uint32_t, std::string>* namesA = nullptr, const std::map<uint32_t, std::string>* namesB = nullptr) {
    Result R; std::vector<long> mA(A.fns.size(), -1), mB(B.fns.size(), -1);
    auto bind = [&](size_t a, size_t b, char tier) {
        if (mA[a] != -1 || mB[b] != -1) return false;
        mA[a] = (long)b; mB[b] = (long)a; bool ch = A.fns[a].structHash != B.fns[b].structHash;
        uint32_t ia = A.fns[a].insns, ib = B.fns[b].insns; bool sus = ch && (ia > 2 * ib + 4 || ib > 2 * ia + 4);
        R.matches.push_back({ a, b, tier, ch, sus }); if (ch) ++R.changed; if (sus) ++R.suspect;
        if (tier == 'S') ++R.tierS; else if (tier == 'H') ++R.tierH; else if (tier == 'T') ++R.tierT; else if (tier == 'C') ++R.tierC; else if (tier == 'N') ++R.tierN; else ++R.tierP; return true; };
    // Tier N: a name recorded on both builds (registrations, or a person) is the
    // strongest identity there is. Off under --no-names so the matcher can be
    // scored against exactly those names without scoring itself.
    if (namesA && namesB) {
        std::map<std::string, std::vector<uint32_t>> nA, nB;
        for (auto& kv : *namesA) if (!kv.second.empty()) nA[kv.second].push_back(kv.first);
        for (auto& kv : *namesB) if (!kv.second.empty()) nB[kv.second].push_back(kv.first);
        for (auto& kv : nA) { if (kv.second.size() != 1) continue; auto it = nB.find(kv.first); if (it == nB.end() || it->second.size() != 1) continue;
            auto ia = A.byRva.find(kv.second[0]), ib = B.byRva.find(it->second[0]); if (ia == A.byRva.end() || ib == B.byRva.end()) continue;
            bind(ia->second, ib->second, 'N'); }
    }
    // Tier S
    for (auto& kv : A.byStr) { if (kv.second.size() != 1) continue; auto it = B.byStr.find(kv.first); if (it == B.byStr.end() || it->second.size() != 1) continue; bind(kv.second[0], it->second[0], 'S'); }
    // Tier H
    for (auto& kv : A.byStruct) { if (kv.second.size() != 1 || mA[kv.second[0]] != -1) continue; auto it = B.byStruct.find(kv.first); if (it == B.byStruct.end() || it->second.size() != 1 || mB[it->second[0]] != -1) continue;
        if (A.fns[kv.second[0]].insns < 6) continue;                 // a 3-instruction stub matches a hundred others by accident
        bind(kv.second[0], it->second[0], 'H'); }
    // Tier P: propagate to a fixed point
    for (int round = 0; round < 12; ++round) {
        size_t before = R.matches.size();
        for (size_t mi = 0; mi < R.matches.size(); ++mi) {
            const Fn& a = A.fns[R.matches[mi].a]; const Fn& b = B.fns[R.matches[mi].b];
            if (a.callees.size() == b.callees.size())
                for (size_t k = 0; k < a.callees.size(); ++k) { auto ia = A.byRva.find(a.callees[k]), ib = B.byRva.find(b.callees[k]);
                    if (ia == A.byRva.end() || ib == B.byRva.end()) continue;
                    if (mA[ia->second] != -1 || mB[ib->second] != -1) continue;
                    if (Compatible(A.fns[ia->second], B.fns[ib->second])) bind(ia->second, ib->second, 'P'); }
            auto ca = A.callers.find(a.rva), cb = B.callers.find(b.rva);
            if (ca != A.callers.end() && cb != B.callers.end() && ca->second.size() == cb->second.size() && ca->second.size() <= 8)
                for (size_t k = 0; k < ca->second.size(); ++k) { auto ia = A.byRva.find(ca->second[k]), ib = B.byRva.find(cb->second[k]);
                    if (ia == A.byRva.end() || ib == B.byRva.end()) continue;
                    if (mA[ia->second] != -1 || mB[ib->second] != -1) continue;
                    if (Compatible(A.fns[ia->second], B.fns[ib->second])) bind(ia->second, ib->second, 'P'); }
        }
        // Tier C: two functions that call the same already-matched functions in the
        // same order are the same function. This is what reaches the mid-sized,
        // string-less script handlers: no callers (they are reached through a
        // table), callees that are hubs -- but the ONE specific callee among the
        // hubs is matched, and the tuple (hub, hub, specific) is unique.
        {
            std::unordered_map<uint64_t, std::vector<size_t>> keyA, keyB;
            auto keyOf = [&](const Fn& f, const std::vector<long>& mine, const Build& other, bool sideA, bool& ok) {
                uint64_t h = 0x51; int matched = 0; ok = f.callees.size() >= 2;
                for (uint32_t c : f.callees) { auto it = (sideA ? A : B).byRva.find(c); if (it == (sideA ? A : B).byRva.end()) { ok = false; break; }
                    long peer = mine[it->second]; if (peer == -1) { ok = false; break; }
                    // the key is expressed in B's address space on both sides
                    uint32_t bRva = sideA ? other.fns[(size_t)peer].rva : c; h = H(h, bRva); ++matched; }
                h = H(h, f.nCalls); h = H(h, f.indirect); return h; };
            for (size_t i = 0; i < A.fns.size(); ++i) if (mA[i] == -1) { bool ok; uint64_t k = keyOf(A.fns[i], mA, B, true, ok); if (ok) keyA[k].push_back(i); }
            for (size_t i = 0; i < B.fns.size(); ++i) if (mB[i] == -1) { bool ok; uint64_t k = keyOf(B.fns[i], mB, A, false, ok); if (ok) keyB[k].push_back(i); }
            for (auto& kv : keyA) { if (kv.second.size() != 1) continue; auto it = keyB.find(kv.first); if (it == keyB.end() || it->second.size() != 1) continue;
                const Fn& a = A.fns[kv.second[0]], & b = B.fns[it->second[0]];
                if (a.insns > 2 * b.insns + 4 || b.insns > 2 * a.insns + 4) continue;
                bind(kv.second[0], it->second[0], 'C'); }
        }
        if (R.matches.size() == before) break;
    }
    // Tier T: a thunk (jmp-only wrapper) is identified by what it jumps to. The
    // HaloScript handlers are exactly this shape -- 26-byte wrappers with no
    // callers of their own (they are reached through a table) -- and neither the
    // structure tier (too small to be unique) nor caller propagation reaches them.
    {
        std::unordered_map<uint32_t, std::vector<size_t>> thunksToA, thunksToB;
        for (size_t i = 0; i < A.fns.size(); ++i) if (mA[i] == -1 && A.fns[i].callees.size() == 1 && (A.fns[i].insns < 12 || (A.fns[i].flags & bincache::FF_THUNK))) thunksToA[A.fns[i].callees[0]].push_back(i);
        for (size_t i = 0; i < B.fns.size(); ++i) if (mB[i] == -1 && B.fns[i].callees.size() == 1 && (B.fns[i].insns < 12 || (B.fns[i].flags & bincache::FF_THUNK))) thunksToB[B.fns[i].callees[0]].push_back(i);
        for (auto& kv : thunksToA) {
            auto ia = A.byRva.find(kv.first); if (ia == A.byRva.end() || mA[ia->second] == -1) continue;
            uint32_t tb = B.fns[mA[ia->second]].rva; auto jt = thunksToB.find(tb); if (jt == thunksToB.end()) continue;
            if (kv.second.size() == 1 && jt->second.size() == 1) bind(kv.second[0], jt->second[0], 'T');
            else if (kv.second.size() == jt->second.size()) {         // several thunks to one target: pair by shape, then by order
                for (size_t k = 0; k < kv.second.size(); ++k) if (Compatible(A.fns[kv.second[k]], B.fns[jt->second[k]])) bind(kv.second[k], jt->second[k], 'T');
            }
        }
    }
    for (size_t i = 0; i < A.fns.size(); ++i) if (mA[i] == -1) R.onlyA.push_back(i);
    for (size_t i = 0; i < B.fns.size(); ++i) if (mB[i] == -1) R.onlyB.push_back(i);
    return R;
}

} // namespace bdiff
