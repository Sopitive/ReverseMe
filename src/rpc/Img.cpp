// rpc/Img.cpp -- loading and addressing.
#include "rpc/Img.h"
#include <fstream>

namespace rpcx {

bool Img::load(const std::string& p) {
    path = p;
    if (!wa::ReadPe(p, pe)) { err = pe.err.empty() ? "not a readable PE" : pe.err; return false; }
    return loadBody();
}

bool Img::load(const std::string& p, const wa::PeInfo& headers) { path = p; pe = headers; return loadBody(); }

bool Img::loadBody() {
    const std::string& p = path;
    if (!pe.is64) { err = "32-bit images are not supported (the MIDL tables differ in pointer width)"; return false; }
    if (pe.machine != 0x8664 && pe.machine != 0xAA64) { err = "only x64 / arm64 images are supported"; return false; }
    std::ifstream in(p, std::ios::binary); if (!in) { err = "cannot open"; return false; }
    in.seekg(0, std::ios::end); std::streamoff n = in.tellg(); in.seekg(0);
    if (n <= 0 || n > (std::streamoff)1 << 29) { err = "file too large or empty"; return false; }
    f.resize((size_t)n); in.read((char*)f.data(), n); if (!in) { err = "short read"; return false; }
    bool any = false; for (auto& sc : pe.sections) if (sc.rawsize && (uint64_t)sc.rawptr + sc.rawsize <= f.size()) any = true;
    if (!any) { err = "truncated PE (no section's data lies inside the file)"; return false; }
    LoadImports(); LoadFuncs();
    return true;
}

const wa::PeSection* Img::sec(uint64_t rva) const {
    for (auto& s : pe.sections) { uint64_t span = std::max(s.vsize, s.rawsize); if (rva >= s.vaddr && rva < (uint64_t)s.vaddr + span) return &s; }
    return nullptr;
}

const uint8_t* Img::at(uint64_t rva, size_t n) const {
    const wa::PeSection* s = sec(rva); if (!s) return nullptr;
    uint64_t d = rva - s->vaddr; if (d + n > s->rawsize) return nullptr;
    uint64_t o = (uint64_t)s->rawptr + d; if (o + n > f.size()) return nullptr;
    return f.data() + o;
}

bool Img::va2rva(uint64_t va, uint32_t& rva) const {
    if (va < base() || va - base() >= pe.sizeOfImage) return false;
    rva = (uint32_t)(va - base()); return true;
}

bool Img::ptr(uint64_t rva, uint32_t& t) const { const uint8_t* p = at(rva, 8); return p && va2rva(wa::R64(p), t); }

std::string Img::cstr(uint32_t rva, size_t max) const {
    std::string o;
    for (size_t i = 0; i < max; ++i) { const uint8_t* p = at(rva + i, 1); if (!p) return ""; if (!*p) return i ? o : ""; if (*p < 0x20 || *p > 0x7e) return ""; o += (char)*p; }
    return "";
}

std::string Img::wstr(uint32_t rva, size_t max) const {
    std::vector<uint8_t> b;
    for (size_t i = 0; i < max; ++i) {
        const uint8_t* p = at(rva + 2 * i, 2); if (!p) return "";
        uint16_t c = wa::R16(p); if (!c) return i ? wa::Utf16To8(b.data(), b.size() / 2) : "";
        if (c < 0x20 || c > 0x7e) return ""; b.push_back(p[0]); b.push_back(p[1]);
    }
    return "";
}

std::string Img::guid(uint32_t rva) const {
    const uint8_t* p = at(rva, 16); if (!p) return "";
    return wa::Fmt("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x", wa::R32(p), wa::R16(p + 4), wa::R16(p + 6), p[8], p[9], p[10], p[11], p[12], p[13], p[14], p[15]);
}

uint32_t Img::funcOf(uint32_t rva) const {
    size_t lo = 0, hi = funcs.size();
    while (lo < hi) { size_t m = (lo + hi) / 2; if (funcs[m].begin <= rva) lo = m + 1; else hi = m; }
    if (!lo) return 0; const Func& g = funcs[lo - 1]; return rva < g.end ? g.begin : 0;
}

} // namespace rpcx
