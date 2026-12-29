#pragma once
// sdk/Fingerprint2.h -- the scanner behind sdk/Fingerprint.h: finds the tables / constant clouds in the image and
// turns the functions that use them into seeds (Result::add "fingerprint").
#include "Fingerprint.h"

namespace sdk {

struct FpRegion { uint32_t lo, hi; std::string what; double w; };

// ordered tables, any alignment for 1-byte cells, natural alignment otherwise
inline void ScanSeqs(const Input& I, const FpSet& S, std::vector<FpRegion>& out) {
    std::vector<uint8_t> buf;
    for (auto& dr : I.dataRanges) {
        buf.resize(dr.second); if (!I.rd(dr.first, buf.data(), dr.second)) continue;
        for (auto& q : S.seqs) {
            size_t wd = (size_t)q.width, len = q.v.size() * wd; if (buf.size() < len) continue;
            for (size_t p = 0; p + len <= buf.size(); p += (wd == 1 ? 1 : wd)) {
                bool ok = true;
                for (size_t k = 0; k < q.v.size() && ok; ++k) { uint32_t x = 0; memcpy(&x, &buf[p + k * wd], wd); ok = x == (uint32_t)q.v[k]; }
                if (ok) out.push_back({ dr.first + (uint32_t)p, dr.first + (uint32_t)(p + len), q.id, q.w });
            }
        }
    }
}

// float cells / 16-bit word pools: cells (rva) -> index of the constant in its cloud
inline void ScanCells(const Input& I, const FpSet& S, std::vector<std::map<uint32_t, int64_t>>& cells, std::vector<FpRegion>& pools) {
    std::vector<uint8_t> buf; cells.assign(S.clouds.size(), {});
    for (auto& dr : I.dataRanges) {
        buf.resize(dr.second); if (!I.rd(dr.first, buf.data(), dr.second)) continue;
        for (size_t c = 0; c < S.clouds.size(); ++c) { auto& cl = S.clouds[c];
            if (cl.kind == 'C') { std::set<int64_t> vs(cl.v.begin(), cl.v.end());
                for (size_t p = 0; p + 4 <= buf.size(); p += 4) { uint32_t x; memcpy(&x, &buf[p], 4); if (vs.count((int64_t)x)) cells[c][dr.first + (uint32_t)p] = (int64_t)x; } }
            if (cl.kind == 'W') { std::set<int64_t> vs(cl.v.begin(), cl.v.end()); std::vector<std::pair<size_t, int64_t>> hit;
                for (size_t p = 0; p + 2 <= buf.size(); p += 2) { int16_t x; memcpy(&x, &buf[p], 2); if (vs.count((int64_t)x)) hit.push_back({ p, x }); }
                for (size_t a = 0; a < hit.size(); ++a) { std::set<int64_t> d; size_t b = a;
                    while (b < hit.size() && hit[b].first < hit[a].first + 64) { d.insert(std::llabs(hit[b].second)); ++b; }
                    if (d.size() >= cl.minHits) { uint32_t lo = dr.first + (uint32_t)hit[a].first, hi = dr.first + (uint32_t)hit[b - 1].first + 2;
                        if (!pools.empty() && pools.back().what == cl.id && lo <= pools.back().hi + 32) pools.back().hi = std::max(pools.back().hi, hi); else pools.push_back({ lo, hi, cl.id, cl.w }); } } }
        }
    }
}

} // namespace sdk

namespace sdk {

inline std::string HexS(uint32_t v) { char b[16]; snprintf(b, sizeof b, "0x%X", v); return b; }

// Seeds for one fingerprint set: weights are noisy-OR'ed per function, one "fingerprint" evidence entry each.
template <class Res> void FpSeeds(const Input& I, const FpSet& S, Res& R) {
    if (!I.rd) return;
    std::vector<FpRegion> reg; ScanSeqs(I, S, reg);
    std::vector<std::map<uint32_t, int64_t>> cells; std::vector<FpRegion> pools; ScanCells(I, S, cells, pools);
    for (auto& p : pools) reg.push_back(p);
    std::sort(reg.begin(), reg.end(), [](const FpRegion& a, const FpRegion& b) { return a.lo < b.lo; });
    size_t n = I.n(); std::vector<double> q(n, 1.0); std::vector<std::string> why(n);
    auto note = [&](size_t f, double w, const std::string& d) { q[f] *= 1 - w; if (why[f].size() < 110) why[f] += (why[f].empty() ? "" : "; ") + d; };
    std::vector<uint8_t> bloom(65536, 0); std::unordered_map<uint32_t, std::vector<size_t>> immOf;
    for (size_t c = 0; c < S.clouds.size(); ++c) if (S.clouds[c].kind == 'I') for (int64_t x : S.clouds[c].v) { uint32_t u = (uint32_t)(int32_t)x; bloom[u & 0xFFFF] = 1; immOf[u].push_back(c); }
    std::vector<uint8_t> body;
    for (size_t f = 0; f < n; ++f) {
        std::set<std::string> seen;
        for (uint32_t g : I.glob[f]) {
            auto it = std::upper_bound(reg.begin(), reg.end(), g, [](uint32_t v, const FpRegion& r) { return v < r.lo; });
            for (size_t k = (size_t)(it - reg.begin()); k-- > 0 && k + 8 > (size_t)(it - reg.begin());) if (g < reg[k].hi && seen.insert(reg[k].what + HexS(reg[k].lo)).second) note(f, reg[k].w, "table " + reg[k].what);
        }
        for (size_t c = 0; c < S.clouds.size(); ++c) if (S.clouds[c].kind == 'C' && !cells[c].empty()) { std::set<int64_t> d;
            for (uint32_t g : I.glob[f]) { auto it = cells[c].find(g); if (it != cells[c].end()) d.insert(it->second); }
            if (d.size() >= S.clouds[c].minHits) note(f, d.size() >= S.clouds[c].minHits + 2 ? S.clouds[c].wMore : S.clouds[c].w, std::string(S.clouds[c].id) + " x" + std::to_string(d.size())); }
        uint32_t sz = I.size(f); if (sz < 24 || sz > 0x8000) continue;
        body.resize(sz); if (!I.rd(I.fb[f], body.data(), sz)) continue;
        std::map<size_t, std::set<int64_t>> got;
        for (size_t i = 0; i + 4 <= sz; ++i) { uint16_t lo16; memcpy(&lo16, &body[i], 2); if (!bloom[lo16]) continue;
            uint32_t u; memcpy(&u, &body[i], 4); auto it = immOf.find(u); if (it == immOf.end()) continue;
            for (size_t c : it->second) got[c].insert(std::llabs((int64_t)(int32_t)u)); }
        for (auto& kv : got) { auto& cl = S.clouds[kv.first]; size_t d = kv.second.size(); std::string id = cl.id;
            if (d < cl.minHits || (id.size() > 2 && id.compare(id.size() - 2, 2, "_3") == 0 && d >= 4)) continue;
            note(f, d >= cl.minHits + 2 ? cl.wMore : cl.w, id + " x" + std::to_string(d)); }
    }
    for (size_t f = 0; f < n; ++f) if (q[f] < 1.0) R.add(f, "fingerprint", std::min(0.97, 1 - q[f]), why[f]);
}

} // namespace sdk
