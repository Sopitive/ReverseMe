// dc/ClassHier.cpp -- RTTI class hierarchy and class-hierarchy analysis queries (see ClassHier.h).
#include "dc/ClassHier.h"
#include "SafePath.h"
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <set>

namespace dc {

std::string DecodeRttiName(const std::string& dec) {
    std::string b = dec;
    if (b.rfind(".?A", 0) == 0 && b.size() > 4) b = b.substr(4);
    if (b.size() >= 2 && b.compare(b.size() - 2, 2, "@@") == 0) b.resize(b.size() - 2);
    std::vector<std::string> parts; size_t i = 0;
    while (i < b.size()) {
        if (b.compare(i, 2, "?$") == 0) {                       // template: name@args@@ -- keep the name, args decorated
            size_t e = b.find('@', i + 2); if (e == std::string::npos) { parts.push_back(b.substr(i)); break; }
            size_t z = b.find("@@", e + 1);
            parts.push_back(b.substr(i + 2, e - i - 2) + "<" + b.substr(e + 1, z == std::string::npos ? std::string::npos : z - e - 1) + ">");
            i = (z == std::string::npos) ? b.size() : z + 2; continue; }
        size_t e = b.find('@', i);
        parts.push_back(b.substr(i, e == std::string::npos ? std::string::npos : e - i));
        if (e == std::string::npos) break; i = e + 1;
    }
    std::string q; for (size_t k = parts.size(); k-- > 0; ) { if (parts[k].empty()) continue; if (!q.empty()) q += "::"; q += parts[k]; }
    return safepath::Comment(q.empty() ? dec : q);      // (printed inside comments)
}

namespace {
bool ValidCol(const Image& im, uint32_t col) { return im.valid(col, 0x18) && im.u32(col) == 1 && im.u32(col + 0x14) == col && im.u32(col + 0xC) != 0; }
std::mutex g_mu;
std::map<const Image*, std::shared_ptr<const ClassHier>> g_cache;
} // namespace

std::shared_ptr<const ClassHier> ClassHier::For(const Image& im) {
    { std::lock_guard<std::mutex> lk(g_mu); auto it = g_cache.find(&im); if (it != g_cache.end()) return it->second; }
    auto h = std::make_shared<ClassHier>(); h->build(im);
    std::lock_guard<std::mutex> lk(g_mu);
    auto r = g_cache.emplace(&im, h); return r.first->second;
}

void ClassHier::build(const Image& im) {
    std::map<uint32_t, int> byTd;
    auto clsFor = [&](uint32_t td) -> int {
        auto it = byTd.find(td); if (it != byTd.end()) return it->second;
        std::string dec; im.asciiAt(td + 0x10, dec, 1024);
        HClass c; c.td = td; c.decorated = dec; c.name = DecodeRttiName(dec);
        cls.push_back(c); return byTd[td] = (int)cls.size() - 1; };
    for (auto& s : im.secs) {
        if (s.exec()) continue;
        uint32_t end = s.va + std::max(s.vsize, s.rawsize);
        for (uint32_t r = (s.va + 7) & ~7u; r + 16 <= end; r += 8) {
            uint64_t meta = im.u64(r); uint32_t col = im.vaToRva(meta);
            if (col == 0xFFFFFFFFu || !ValidCol(im, col)) continue;
            uint32_t f0 = im.vaToRva(im.u64(r + 8)); if (f0 == 0xFFFFFFFFu || !im.isExec(f0)) continue;
            HVt v; v.rva = r + 8; v.col = col; v.offset = im.u32(col + 4);
            uint32_t p = v.rva;
            for (;; p += 8) { uint32_t f = p + 8 <= end ? im.vaToRva(im.u64(p)) : 0xFFFFFFFFu; if (f == 0xFFFFFFFFu || !im.isExec(f)) break; v.fns.push_back(f); }
            v.slots = (uint32_t)v.fns.size();
            uint32_t td = im.u32(col + 0xC), chd = im.u32(col + 0x10);
            int ci = clsFor(td); v.cls = ci;
            if (cls[ci].bases.empty() && chd) {
                uint32_t nb = im.u32(chd + 8), arr = im.u32(chd + 0xC);
                if (nb > 0 && nb < 256 && arr) {
                    std::vector<std::pair<HBase, uint32_t>> all;     // (base, contained count)
                    for (uint32_t k = 0; k < nb; ++k) {
                        uint32_t bcd = im.u32(arr + 4 * k); if (!bcd) break;
                        HBase b; b.cls = clsFor(im.u32(bcd)); b.mdisp = im.u32(bcd + 8); b.pdisp = (int)im.u32(bcd + 0xC);
                        all.push_back({ b, im.u32(bcd + 4) }); }
                    for (size_t k = 1; k < all.size(); k += 1 + all[k].second) all[k].first.direct = true;
                    for (size_t k = 1; k < all.size(); ++k) cls[ci].bases.push_back(all[k].first);
                }
            }
            cls[ci].vts.push_back(v);
            r = p - 8;
        }
    }
    for (int c = 0; c < (int)cls.size(); ++c) {
        auto& vts = cls[c].vts;
        std::sort(vts.begin(), vts.end(), [](const HVt& a, const HVt& b) { return a.offset < b.offset || (a.offset == b.offset && a.rva < b.rva); });
        for (auto& v : vts) { vtCls[v.rva] = c; vtOff[v.rva] = v.offset; }
        for (auto& b : cls[c].bases) if (b.direct && b.cls >= 0) cls[b.cls].derived.push_back(c);
    }
    build2(im);
}


void ClassHier::build2(const Image& im) {
    std::unordered_map<uint32_t, std::set<int>> prim;     // fn -> classes holding it at subobject 0
    std::set<uint32_t> secondary;                         // fns held by a secondary (subobject != 0) vtable
    for (int c = 0; c < (int)cls.size(); ++c)
        for (auto& v : cls[c].vts)
            for (uint32_t f : v.fns) { ++vtShare[f]; if (v.offset == 0) prim[f].insert(c); else secondary.insert(f); }
    // `this` typing: a method held only by subobject-0 vtables of one lineage receives a C*, C = the deepest class that every
    // holder derives from (non-virtually, at offset 0). C itself may have no vtable (an abstract class MSVC never emitted one for).
    auto anc0 = [&](int d) { std::set<int> r{ d }; for (auto& b : cls[d].bases) if (b.cls >= 0 && b.pdisp == -1 && b.mdisp == 0) r.insert(b.cls); return r; };
    for (auto& kv : prim) {
        uint32_t f = kv.first; if (secondary.count(f) || vtShare[f] > 64) continue;
        std::set<int> I; bool first = true;
        for (int d : kv.second) {
            std::set<int> a = anc0(d);
            if (first) { I = a; first = false; continue; }
            std::set<int> x; for (int c : I) if (a.count(c)) x.insert(c);
            I = x; if (I.empty()) break;
        }
        if (I.empty()) continue;
        int best = -1; size_t bd = 0;
        for (int c : I) if (best < 0 || cls[c].bases.size() > bd) { best = c; bd = cls[c].bases.size(); }
        thisClass[f] = best;
    }
    (void)im;
}

ChaSet ClassHier::family(const Image& im, int c, int slot) const {
    uint64_t key = ((uint64_t)(uint32_t)c << 32) | (uint32_t)slot;
    { std::lock_guard<std::mutex> lk(mu_); auto it = famCache_.find(key); if (it != famCache_.end()) return it->second; }
    ChaSet r; r.ok = true;
    std::vector<const HVt*> vts;
    if (c < 0 || c >= (int)cls.size()) r.ok = false;
    else {
        for (auto& v : cls[c].vts) if (v.offset == 0) { vts.push_back(&v); break; }
        std::set<int> seen;
        for (int d = 0; d < (int)cls.size() && r.ok; ++d) {
            if (d == c) continue;
            for (auto& b : cls[d].bases) {
                if (b.cls != c) continue;
                if (b.pdisp != -1) { r.virtualBase = true; r.ok = false; break; }
                for (auto& v : cls[d].vts) if (v.offset == b.mdisp) vts.push_back(&v);
            }
        }
    }
    std::set<uint32_t> impls;
    if (vts.empty()) r.ok = false;
    for (const HVt* v : vts) {
        if (!r.ok) break;
        ++r.vtables;
        if (slot < 0 || (uint32_t)slot >= v->slots) { r.ok = false; break; }
        uint32_t f = v->fns[slot];
        if (isPure(im, f)) r.pureSeen = true; else impls.insert(f);
    }
    if (r.ok) r.impls.assign(impls.begin(), impls.end());
    std::lock_guard<std::mutex> lk(mu_); famCache_[key] = r; return r;
}

bool ClassHier::isPure(const Image& im, uint32_t fn) const {
    std::lock_guard<std::mutex> lk(pmu_);
    auto it = pure.find(fn); if (it != pure.end()) return it->second;
    bool p = false;
    // `jmp [__imp__purecall]` or a body that is only a call to the purecall handler: shape-matched on the bytes
    if (im.u8(fn) == 0xFF && im.u8(fn + 1) == 0x25) {
        uint32_t slot = fn + 6 + (uint32_t)im.u32(fn + 2);
        auto n = im.iat.find(slot); if (n != im.iat.end() && n->second.find("purecall") != std::string::npos) p = true;
    }
    pure[fn] = p; return p;
}

} // namespace dc
