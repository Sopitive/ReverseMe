#include "PpcImage.h"
#include "Ppc.h"
#include <algorithm>
#include <cstring>
#include <fstream>
#include <map>
#include <mutex>

namespace ppc {

static uint32_t Le32(const std::vector<uint8_t>& b, size_t o) {
    return o + 4 <= b.size() ? (uint32_t)b[o] | (uint32_t)b[o + 1] << 8 | (uint32_t)b[o + 2] << 16 | (uint32_t)b[o + 3] << 24 : 0;
}
static uint16_t Le16(const std::vector<uint8_t>& b, size_t o) { return o + 2 <= b.size() ? (uint16_t)(b[o] | b[o + 1] << 8) : 0; }

bool Image::load(const std::string& p, std::string& err) {
    path = p;
    std::ifstream f(p, std::ios::binary);
    if (!f) { err = "cannot open " + p; return false; }
    f.seekg(0, std::ios::end); std::streamoff sz = f.tellg(); f.seekg(0);
    if (sz < 0x200) { err = "file too small"; return false; }
    file.resize((size_t)sz);
    if (!f.read((char*)file.data(), sz)) { err = "read failed"; return false; }
    if (file[0] != 'M' || file[1] != 'Z') { err = "not a PE (no MZ)"; return false; }
    uint32_t nt = Le32(file, 0x3C);
    if (nt + 0x108 > file.size() || memcmp(&file[nt], "PE\0\0", 4)) { err = "bad PE signature"; return false; }
    machine = Le16(file, nt + 4);
    if (!IsPpcMachine(machine)) { err = "not a PowerPC PE"; return false; }
    uint16_t nsec = Le16(file, nt + 6), optSz = Le16(file, nt + 20);
    uint32_t opt = nt + 24;
    if (Le16(file, opt) != 0x10B) { err = "not PE32"; return false; }
    entry = Le32(file, opt + 16); base = Le32(file, opt + 28); sizeOfImage = Le32(file, opt + 56);
    uint32_t nd = Le32(file, opt + 92); if (nd > 16) nd = 16;
    for (uint32_t i = 0; i < nd; i++) { dir[i][0] = Le32(file, opt + 96 + i * 8); dir[i][1] = Le32(file, opt + 100 + i * 8); }
    uint32_t sh = opt + optSz;
    for (uint16_t i = 0; i < nsec; i++) {
        uint32_t o = sh + i * 40; if (o + 40 > file.size()) break;
        Sec s; char nm[9] = {0}; memcpy(nm, &file[o], 8); s.name = nm;
        s.vsize = Le32(file, o + 8); s.va = Le32(file, o + 12); s.rawsize = Le32(file, o + 16);
        s.raw = Le32(file, o + 20); s.chars = Le32(file, o + 36);
        secs.push_back(s);
    }
    // .pdata: 8-byte entries {BeginAddress (VA), packed word}, big-endian
    uint32_t pva = dir[3][0], psz = dir[3][1];
    const uint8_t* pd = at(pva, psz);
    if (pd) {
        for (uint32_t i = 0; i + 8 <= psz; i += 8) {
            uint32_t b = Be32(pd + i), w = Be32(pd + i + 4);
            if (!b) break;
            RtFn r; r.begin = b >= base ? (uint32_t)(b - base) : b;
            r.prolog = w & 0xFF; r.len = ((w >> 8) & 0x3FFFFF) * 4; r.is32 = (w >> 30) & 1; r.eh = (w >> 31) & 1;
            pdata.push_back(r);
        }
        std::stable_sort(pdata.begin(), pdata.end(), [](const RtFn& a, const RtFn& b) { return a.begin < b.begin; });
    }
    return true;
}

std::shared_ptr<const Image> Image::Get(const std::string& path, std::string& err) {
    static std::mutex mu; static std::map<std::string, std::shared_ptr<const Image>> cache;
    std::lock_guard<std::mutex> g(mu);
    auto it = cache.find(path);
    if (it != cache.end()) { if (!it->second) err = "failed to load " + path; return it->second; }
    auto im = std::make_shared<Image>();
    if (!im->load(path, err)) { cache[path] = nullptr; return nullptr; }
    cache[path] = im;
    return im;
}

const Sec* Image::sectionOf(uint32_t rva) const {
    for (auto& s : secs) if (rva >= s.va && rva - s.va < s.span()) return &s;
    return nullptr;
}
long long Image::offOf(uint32_t rva) const {
    for (auto& s : secs) if (rva >= s.va && rva - s.va < s.rawsize) return (long long)s.raw + (rva - s.va);
    return -1;
}
const uint8_t* Image::at(uint32_t rva, uint32_t n) const {
    for (auto& s : secs) if (rva >= s.va && (uint64_t)rva - s.va + n <= s.rawsize) {
        uint64_t o = (uint64_t)s.raw + (rva - s.va);
        return o + n <= file.size() ? &file[o] : nullptr;
    }
    return nullptr;
}
const uint8_t* Image::span(uint32_t rva, uint32_t& avail) const {
    for (auto& s : secs) if (rva >= s.va && rva - s.va < s.rawsize) {
        uint64_t o = (uint64_t)s.raw + (rva - s.va);
        if (o >= file.size()) return nullptr;
        avail = (uint32_t)std::min<uint64_t>(s.rawsize - (rva - s.va), file.size() - o);
        return &file[o];
    }
    return nullptr;
}
bool Image::u8(uint32_t r, uint8_t& v) const { auto p = at(r, 1); if (!p) return false; v = *p; return true; }
bool Image::u16(uint32_t r, uint16_t& v) const { auto p = at(r, 2); if (!p) return false; v = (uint16_t)(p[0] << 8 | p[1]); return true; }
bool Image::u32(uint32_t r, uint32_t& v) const { auto p = at(r, 4); if (!p) return false; v = Be32(p); return true; }
bool Image::rvaOfVa(uint64_t v, uint32_t& rva) const {
    if (v < base || v - base >= sizeOfImage) return false;
    rva = (uint32_t)(v - base); return true;
}
const RtFn* Image::pdataAt(uint32_t rva) const {
    auto it = std::upper_bound(pdata.begin(), pdata.end(), rva, [](uint32_t r, const RtFn& f) { return r < f.begin; });
    if (it == pdata.begin()) return nullptr;
    --it;
    return rva < it->end() ? &*it : nullptr;
}

}  // namespace ppc
