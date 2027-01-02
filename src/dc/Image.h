#pragma once
#include <array>
//
// dc/Image.h — read-only PE32+ image model for the IR decompiler (dc).
//
// Self-contained (no PeEditor / no Windows headers): the file is read once and
// mapped section-by-section into a flat image so every RVA lookup is O(1).
// Provides exactly what the decompiler needs: section attributes, .pdata
// function extents (with CHAININFO fragments folded onto their owner),
// imports (IAT rva -> "Name"), and string probes for rip-relative operands.
//
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <map>
#include <unordered_map>
#include <algorithm>
#include <fstream>
#include <memory>
#include <mutex>

namespace dc {

struct Section {
    std::string name;
    uint32_t va = 0, vsize = 0, rawptr = 0, rawsize = 0, chars = 0;
    bool exec() const  { return (chars & 0x20000000u) || (chars & 0x20u); }
    bool write() const { return (chars & 0x80000000u) != 0; }
    bool read() const  { return (chars & 0x40000000u) != 0; }
};

struct RuntimeFn { uint32_t begin = 0, end = 0, unwind = 0; uint32_t root = 0; /* primary begin */ };

class Image {
public:
    std::string path;
    uint64_t base = 0;
    uint32_t sizeOfImage = 0;
    uint32_t tlsIndexRva = 0;                  // PE TLS directory AddressOfIndex (the loader-written _tls_index cell); 0 = none
    std::vector<Section> secs;
    std::vector<uint8_t> img;                 // flat mapped image [0, sizeOfImage)
    std::vector<RuntimeFn> pdata;             // sorted by begin
    std::unordered_map<uint32_t, std::string> iat;   // IAT slot rva -> import name
    std::unordered_map<uint32_t, std::string> iatDll;
    std::unordered_map<uint32_t, std::string> exports; // rva -> name
    uint32_t pdataLo = 0, pdataHi = 0;
    bool be = false;                          // Xbox 360 (PowerPC) image: big-endian code and data (loadPpc); the accessors below swap
    bool ppc() const { return be; }

    bool load(const std::string& p, std::string& err) {
        path = p;
        std::ifstream f(p, std::ios::binary);
        if (!f) { err = "cannot open " + p; return false; }
        std::vector<uint8_t> file((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        if (file.size() < 0x200 || file[0] != 'M' || file[1] != 'Z') { err = "not a PE"; return false; }
        uint32_t e = rd32(file, 0x3C);
        if ((uint64_t)e + 0x108 > file.size() || rd32(file, e) != 0x4550) { err = "bad PE header"; return false; }
        uint16_t nsec = rd16(file, e + 6), optSz = rd16(file, e + 20);
        uint32_t opt = e + 24;
        if (rd16(file, opt) != 0x20B) { err = "not PE32+ (x64)"; return false; }
        base = rd64(file, opt + 24);
        sizeOfImage = rd32(file, opt + 56);
        uint32_t sizeOfHeaders = rd32(file, opt + 60);
        uint32_t ndirs = rd32(file, opt + 108);
        auto dir = [&](int i, uint32_t& va, uint32_t& sz) {
            va = sz = 0; if ((uint32_t)i >= ndirs) return;
            va = rd32(file, opt + 112 + i * 8); sz = rd32(file, opt + 112 + i * 8 + 4); };
        if (!sizeOfImage || sizeOfImage > 0x80000000u) { err = "SizeOfImage is 0 or above 2 GB (damaged header)"; return false; }
        img.assign(sizeOfImage, 0);
        memcpy(img.data(), file.data(), std::min<size_t>(sizeOfHeaders, std::min<size_t>(file.size(), img.size())));
        uint32_t so = opt + optSz;
        for (int i = 0; i < nsec; ++i) {
            uint32_t o = so + i * 40; Section s;
            if ((uint64_t)o + 40 > file.size()) break;      // a damaged section count
            char nm[9] = {0}; memcpy(nm, &file[o], 8); s.name = nm;
            s.vsize = rd32(file, o + 8); s.va = rd32(file, o + 12); s.rawsize = rd32(file, o + 16);
            s.rawptr = rd32(file, o + 20); s.chars = rd32(file, o + 36);
            uint32_t n = std::min(s.rawsize, s.vsize ? s.vsize : s.rawsize);
            if (s.rawptr < file.size() && s.va < img.size()) {
                n = (uint32_t)std::min<size_t>(n, file.size() - s.rawptr);
                n = (uint32_t)std::min<size_t>(n, img.size() - s.va);
                memcpy(&img[s.va], &file[s.rawptr], n);
            }
            secs.push_back(s);
        }
        uint32_t va, sz;
        dir(3, va, sz); parsePdata(va, sz);
        dir(1, va, sz); parseImports(va, sz);
        dir(13, va, sz); parseDelayImports(va, sz);
        dir(0, va, sz); parseExports(va, sz);
        dir(9, va, sz);   // IMAGE_TLS_DIRECTORY64: StartRaw, EndRaw, AddressOfIndex (VAs) ...
        if (va && sz >= 24 && valid(va, 24)) { uint64_t ai = u64(va + 16); if (ai >= base && ai - base < sizeOfImage) tlsIndexRva = (uint32_t)(ai - base); }
        return true;
    }

    // Xbox 360 (PowerPC) PE32 image, big-endian code and data (src/ppc/lift/PpcImageLoad.cpp).
    bool loadPpc(const std::string& p, std::string& err);
    // .pdata for formats other than x64: ranges are their own roots (no chained unwind info)
    void finishPdata() {
        std::sort(pdata.begin(), pdata.end(), [](const RuntimeFn& a, const RuntimeFn& b) { return a.begin < b.begin; });
        rootFrags.clear();
        for (size_t i = 0; i < pdata.size(); ++i) { pdata[i].root = pdata[i].begin; rootFrags[pdata[i].root].push_back(i); }
    }

    const Section* sectionOf(uint32_t rva) const {
        for (auto& s : secs) { uint32_t len = std::max(s.vsize, s.rawsize); if (rva >= s.va && rva < s.va + len) return &s; }
        return nullptr;
    }
    bool isExec(uint32_t rva) const { auto s = sectionOf(rva); return s && s->exec(); }
    bool isReadOnlyData(uint32_t rva) const { auto s = sectionOf(rva); return s && !s->exec() && !s->write(); }
    bool valid(uint32_t rva, uint32_t n = 1) const { return (uint64_t)rva + n <= img.size(); }
    const uint8_t* ptr(uint32_t rva) const { return valid(rva) ? &img[rva] : nullptr; }
    uint8_t  u8(uint32_t r)  const { return valid(r, 1) ? img[r] : 0; }
    uint16_t u16(uint32_t r) const { uint16_t v = 0; if (valid(r, 2)) memcpy(&v, &img[r], 2); return be ? (uint16_t)((v << 8) | (v >> 8)) : v; }
    uint32_t u32(uint32_t r) const { uint32_t v = 0; if (valid(r, 4)) memcpy(&v, &img[r], 4); return be ? __builtin_bswap32(v) : v; }
    uint64_t u64(uint32_t r) const { uint64_t v = 0; if (valid(r, 8)) memcpy(&v, &img[r], 8); return be ? __builtin_bswap64(v) : v; }
    uint32_t vaToRva(uint64_t va) const { return (va >= base && va - base < sizeOfImage) ? (uint32_t)(va - base) : 0xFFFFFFFFu; }

    // .pdata lookups ----------------------------------------------------------
    const RuntimeFn* pdataAt(uint32_t rva) const {
        auto it = std::upper_bound(pdata.begin(), pdata.end(), rva, [](uint32_t v, const RuntimeFn& f) { return v < f.begin; });
        if (it == pdata.begin()) return nullptr; --it;
        return (rva >= it->begin && rva < it->end) ? &*it : nullptr;
    }
    bool isFunctionStart(uint32_t rva) const {
        auto p = pdataAt(rva); return p && p->begin == rva && p->root == rva;
    }
    uint32_t nextPdataBegin(uint32_t rva) const {
        auto it = std::upper_bound(pdata.begin(), pdata.end(), rva, [](uint32_t v, const RuntimeFn& f) { return v < f.begin; });
        return it == pdata.end() ? 0xFFFFFFFFu : it->begin;
    }
    // Owner function (primary begin) of an rva, or rva itself when no .pdata covers it.
    uint32_t ownerOf(uint32_t rva) const { auto p = pdataAt(rva); return p ? p->root : rva; }
    // All fragments [begin,end) belonging to the function whose primary begins at root.
    std::vector<std::pair<uint32_t, uint32_t>> fragmentsOf(uint32_t root) const {
        std::vector<std::pair<uint32_t, uint32_t>> v;
        auto it = rootFrags.find(root);
        if (it != rootFrags.end()) for (size_t i : it->second) v.push_back({ pdata[i].begin, pdata[i].end });
        return v;
    }

    // Pieces of a function outside its .pdata ranges (the shared function model's chunks and
    // continuations: SEH funclets, out-of-line blocks reached only by its jcc, code right after its
    // range): fragments of `root`, so the lifter follows jumps into them as part of the function.
    // Only for roots with .pdata (a leaf without unwind data has no fragment list to extend).
    void addChunks(const std::vector<std::array<uint32_t, 3>>& chunks) {   // {begin, end, root}
        bool any = false; std::vector<RuntimeFn> add;
        for (auto& c : chunks) {
            if (c[1] <= c[0] || c[2] == c[0] || rootFrags.find(c[2]) == rootFrags.end()) continue;
            if (const RuntimeFn* p = pdataAt(c[0])) {   // a funclet with its own unwind data: re-rooted to its parent
                if (p->begin == c[0] && p->root == c[0]) { const_cast<RuntimeFn*>(p)->root = c[2]; any = true; }
                continue;
            }
            RuntimeFn f; f.begin = c[0]; f.end = c[1]; f.root = c[2]; add.push_back(f); any = true;
        }
        if (!any) return;
        pdata.insert(pdata.end(), add.begin(), add.end());
        std::sort(pdata.begin(), pdata.end(), [](const RuntimeFn& a, const RuntimeFn& b) { return a.begin < b.begin; });
        rootFrags.clear();
        for (size_t i = 0; i < pdata.size(); ++i) rootFrags[pdata[i].root].push_back(i);
    }

    // string probes -------------------------------------------------------------
    // Returns true when rva holds a plausible NUL-terminated ASCII/UTF-8 string.
    bool asciiAt(uint32_t rva, std::string& out, size_t maxLen = 4096) const {
        out.clear(); if (!valid(rva)) return false;
        auto s = sectionOf(rva); if (!s || s->exec()) return false;
        size_t i = 0; int printable = 0;
        for (; i < maxLen && valid(rva + (uint32_t)i); ++i) {
            uint8_t c = img[rva + i];
            if (c == 0) break;
            if (c == '\n' || c == '\r' || c == '\t' || (c >= 0x20 && c < 0x7F)) { out.push_back((char)c); ++printable; continue; }
            if (c >= 0x80) { out.push_back((char)c); continue; }   // allow UTF-8 bytes
            return false;
        }
        if (i == maxLen || !valid(rva + (uint32_t)i)) return false;
        if (out.empty()) return false;
        if (printable * 10 < (int)out.size() * 8) return false;
        // a one-character string ("\n", ".", " ") is a string like any other once it ends in NUL: the address
        // is taken as a `char *`, never read through (a load of the byte is not a Global atom)
        if (out.size() < 2 && !(out.size() == 1 && ((unsigned char)out[0] >= 0x20 || out[0] == '\n' || out[0] == '\r' || out[0] == '\t'))) return false;
        // ... unless it is the first character of a UTF-16 string (`L" %02d:%02d"` is 20 00 25 00 ..: one ASCII character, then NUL)
        if (out.size() == 1) { std::string w; if (wideAt(rva, w)) return false; }
        return true;
    }
    bool wideAt(uint32_t rva, std::string& out, size_t maxLen = 2048) const {
        out.clear(); if (!valid(rva, 2)) return false;
        auto s = sectionOf(rva); if (!s || s->exec()) return false;
        size_t i = 0;
        for (; i < maxLen && valid(rva + (uint32_t)i * 2, 2); ++i) {
            uint16_t c = u16(rva + (uint32_t)i * 2);
            if (c == 0) break;
            if (c == '\n' || c == '\r' || c == '\t' || (c >= 0x20 && c < 0x7F)) { out.push_back((char)c); continue; }
            return false;
        }
        return out.size() >= 2 && i < maxLen;
    }

private:
    static uint16_t rd16(const std::vector<uint8_t>& b, size_t o) { uint16_t v = 0; if (o + 2 <= b.size()) memcpy(&v, &b[o], 2); return v; }
    static uint32_t rd32(const std::vector<uint8_t>& b, size_t o) { uint32_t v = 0; if (o + 4 <= b.size()) memcpy(&v, &b[o], 4); return v; }
    static uint64_t rd64(const std::vector<uint8_t>& b, size_t o) { uint64_t v = 0; if (o + 8 <= b.size()) memcpy(&v, &b[o], 8); return v; }

    std::unordered_map<uint32_t, std::vector<size_t>> rootFrags;

    void parsePdata(uint32_t va, uint32_t sz) {
        pdataLo = va; pdataHi = va + sz;
        sz = (uint32_t)std::min<uint64_t>(sz, va < img.size() ? img.size() - va : 0);
        for (uint32_t o = 0; o + 12 <= sz; o += 12) {
            RuntimeFn f; f.begin = u32(va + o); f.end = u32(va + o + 4); f.unwind = u32(va + o + 8);
            if (!f.begin || f.end <= f.begin) continue;
            pdata.push_back(f);
        }
        std::sort(pdata.begin(), pdata.end(), [](const RuntimeFn& a, const RuntimeFn& b) { return a.begin < b.begin; });
        // Resolve CHAININFO: unwind info flag 0x4 -> chained RUNTIME_FUNCTION after the codes.
        std::unordered_map<uint32_t, size_t> byBegin;
        for (size_t i = 0; i < pdata.size(); ++i) byBegin[pdata[i].begin] = i;
        for (size_t i = 0; i < pdata.size(); ++i) {
            uint32_t root = pdata[i].begin, uw = pdata[i].unwind;
            for (int depth = 0; depth < 32; ++depth) {
                if (uw & 1) { uw &= ~1u; }  // rare: unwind rva pointing at another RUNTIME_FUNCTION
                uint8_t vf = u8(uw); uint8_t flags = vf >> 3; uint8_t ncodes = u8(uw + 2);
                if (!(flags & 0x4)) break;
                uint32_t ch = uw + 4 + ((ncodes + 1) & ~1u) * 2;
                uint32_t pb = u32(ch), pu = u32(ch + 8);
                if (!pb) break;
                root = pb; uw = pu;
            }
            pdata[i].root = root;
            rootFrags[root].push_back(i);
        }
    }
    void parseImports(uint32_t va, uint32_t sz) {
        if (!va) return;
        size_t left = img.size() / 8;             // no image has more entries; descriptors that share one table could claim billions
        for (uint32_t d = va; valid(d, 20) && left; d += 20) {
            uint32_t ilt = u32(d), nameRva = u32(d + 12), iatRva = u32(d + 16);
            if (!ilt && !nameRva && !iatRva) break;
            std::string dll; asciiRaw(nameRva, dll);
            uint32_t src = ilt ? ilt : iatRva;
            for (uint32_t k = 0; k < 100000 && left; ++k, --left) {
                uint64_t ent = u64(src + k * 8); if (!ent) break;
                std::string nm;
                if (ent & 0x8000000000000000ull) nm = dll + "_Ord" + std::to_string((unsigned)(ent & 0xFFFF));
                else asciiRaw((uint32_t)(ent & 0x7FFFFFFF) + 2, nm);
                iat[iatRva + k * 8] = nm; iatDll[iatRva + k * 8] = dll;
            }
        }
    }
    // Delay-load imports (data directory 13, IMAGE_DELAYLOAD_DESCRIPTOR): the call sites are `call [cell]` exactly as for ordinary imports,
    // the cell just starts out pointing at the module's own load thunk. Registering the cells names those calls (NdrClientCall3, ...).
    void parseDelayImports(uint32_t va, uint32_t sz) {
        if (!va) return;
        size_t left = img.size() / 8;
        for (uint32_t d = va; valid(d, 32) && left; d += 32) {
            uint32_t attrs = u32(d), nameRva = u32(d + 4), iatRva = u32(d + 12), intRva = u32(d + 16);
            if (!nameRva && !iatRva) break;
            if (!(attrs & 1) || !iatRva || !intRva) continue;                      // pre-RVA (VA) descriptors do not occur in x64 images
            std::string dll; asciiRaw(nameRva, dll);
            for (uint32_t k = 0; k < 100000 && left; ++k, --left) {
                uint64_t ent = u64(intRva + k * 8); if (!ent) break;
                std::string nm;
                if (ent & 0x8000000000000000ull) nm = dll + "_Ord" + std::to_string((unsigned)(ent & 0xFFFF));
                else asciiRaw((uint32_t)(ent & 0x7FFFFFFF) + 2, nm);
                if (iat.count(iatRva + k * 8)) continue;
                iat[iatRva + k * 8] = nm; iatDll[iatRva + k * 8] = dll;
            }
        }
    }
    void parseExports(uint32_t va, uint32_t sz) {
        if (!va || !valid(va, 40)) return;
        uint32_t nfun = u32(va + 20), nnames = u32(va + 24), afun = u32(va + 28), anames = u32(va + 32), aord = u32(va + 36);
        for (uint32_t i = 0; i < nnames && i < 200000; ++i) {
            uint32_t nr = u32(anames + i * 4); uint16_t ord = u16(aord + i * 2);
            if (ord >= nfun) continue;
            uint32_t fr = u32(afun + ord * 4); std::string nm; asciiRaw(nr, nm);
            if (fr && !nm.empty()) exports[fr] = nm;
        }
    }
    void asciiRaw(uint32_t rva, std::string& out) const {
        out.clear(); for (uint32_t i = 0; i < 512 && valid(rva + i); ++i) { char c = (char)img[rva + i]; if (!c) break; out.push_back(c); }
    }
};

// Process-wide image cache (decompiling many functions of one binary loads it once).
inline std::shared_ptr<Image> LoadImageCached(const std::string& path, std::string& err) {
    static std::mutex mu; static std::map<std::string, std::shared_ptr<Image>> cache;
    std::lock_guard<std::mutex> lk(mu);
    auto it = cache.find(path); if (it != cache.end()) return it->second;
    auto im = std::make_shared<Image>();
    if (!im->load(path, err)) {
        auto pi = std::make_shared<Image>(); std::string e2;
        if (!pi->loadPpc(path, e2)) return nullptr;              // not x64: an Xbox 360 (PowerPC) PE?
        err.clear(); cache[path] = pi; return pi;
    }
    cache[path] = im; return im;
}

} // namespace dc
