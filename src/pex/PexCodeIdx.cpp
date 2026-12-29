// pex/CodeIdx.cpp -- see CodeIdx.h.
#include "pex/CodeIdx.h"
#include <algorithm>
#include <cstring>

namespace pex {

static uint32_t Rd32(const std::vector<uint8_t>& v, size_t o) { uint32_t x = 0; if (o + 4 <= v.size()) memcpy(&x, &v[o], 4); return x; }

uint32_t CodeIdx::U32(uint32_t rva) const { return Rd32(im->img, rva); }
uint64_t CodeIdx::U64(uint32_t rva) const { return (uint64_t)U32(rva) | (uint64_t)U32(rva + 4) << 32; }

std::string CodeIdx::CStr(uint32_t rva, size_t max) const {
    std::string s;
    for (size_t i = 0; i < max && im->In(rva + (uint32_t)i, 1); ++i) {
        uint8_t c = im->img[rva + i]; if (!c) return s;
        if (c < 0x20 || c > 0x7E) return "";
        s += (char)c;
    }
    return "";
}

std::string CodeIdx::WStr(uint32_t rva, size_t maxChars) const {
    std::string s;
    for (size_t i = 0; i < maxChars && im->In(rva + (uint32_t)i * 2, 2); ++i) {
        uint16_t c = (uint16_t)(im->img[rva + i * 2] | im->img[rva + i * 2 + 1] << 8); if (!c) return s;
        if (c < 0x20 || c > 0x7E) return "";            // names we look for are ASCII; anything else is not a string we want
        s += (char)c;
    }
    return "";
}

bool CodeIdx::Build(const libsig::Image& image) {
    im = &image; fns.clear();
    const auto& g = image.img; if (g.size() < 0x200) return false;
    peOff = Rd32(g, 0x3C); optOff = peOff + 24;
    if (peOff + 0x108 > g.size()) return false;
    entry = Rd32(g, optOff + 16); subsystem = (uint16_t)(g[optOff + 68] | g[optOff + 69] << 8); dllChars = (uint16_t)(g[optOff + 70] | g[optOff + 71] << 8);
    uint32_t pd = Rd32(g, optOff + 112 + 3 * 8), pds = Rd32(g, optOff + 112 + 3 * 8 + 4);
    for (uint32_t o = pd; pd && o + 12 <= pd + pds && image.In(o, 12); o += 12) {
        Fn f; f.begin = Rd32(g, o); f.end = Rd32(g, o + 4); uint32_t ui = Rd32(g, o + 8);
        if (!f.begin || f.end <= f.begin) continue;
        f.head = f.begin;
        if (ui && image.In(ui, 4) && (g[ui] >> 3) & 4) {                     // UNW_FLAG_CHAININFO: the parent follows the codes
            uint32_t at = ui + 4 + ((g[ui + 2] + 1u) & ~1u) * 2;
            if (image.In(at, 4)) f.head = Rd32(g, at);
        }
        fns.push_back(f);
    }
    std::sort(fns.begin(), fns.end(), [](const Fn& a, const Fn& b) { return a.begin < b.begin; });
    return true;
}

const Fn* CodeIdx::FnAt(uint32_t rva) const {
    auto it = std::upper_bound(fns.begin(), fns.end(), rva, [](uint32_t r, const Fn& f) { return r < f.begin; });
    if (it == fns.begin()) return nullptr;
    --it; return rva < it->end ? &*it : nullptr;
}

std::vector<std::pair<uint32_t, uint32_t>> CodeIdx::RangesOf(uint32_t head) const {
    std::vector<std::pair<uint32_t, uint32_t>> r;
    for (auto& f : fns) if (f.head == head) r.push_back({ f.begin, f.end });
    return r;
}

std::map<uint32_t, uint32_t> CodeIdx::HeadSizes() const {
    std::map<uint32_t, uint32_t> m; for (auto& f : fns) m[f.head] += f.end - f.begin; return m;
}

void ForEachLea(const CodeIdx& ci, const std::function<void(uint32_t, uint32_t)>& cb) {
    const auto& g = ci.im->img;
    for (auto& s : ci.im->secs) {
        if (!(s.ch & 0x20000000u)) continue;
        uint32_t end = std::min<uint64_t>((uint64_t)s.va + s.vs, g.size()) > 7 ? (uint32_t)std::min<uint64_t>((uint64_t)s.va + s.vs, g.size()) - 7 : 0;
        for (uint32_t i = s.va; i < end; ++i) {
            if ((g[i] != 0x48 && g[i] != 0x4C) || g[i + 1] != 0x8D || (g[i + 2] & 0xC7) != 0x05) continue;
            cb(i, (uint32_t)(i + 7 + (int32_t)Rd32(g, i + 3)));
        }
    }
}

void ForEachIatCall(const CodeIdx& ci, const std::function<void(uint32_t, const std::string&)>& cb) {
    const auto& g = ci.im->img;
    for (auto& s : ci.im->secs) {
        if (!(s.ch & 0x20000000u)) continue;
        uint64_t e = std::min<uint64_t>((uint64_t)s.va + s.vs, g.size()); if (e < 6) continue;
        for (uint32_t i = s.va; i + 6 <= e; ++i) {
            if (g[i] != 0xFF || (g[i + 1] != 0x15 && g[i + 1] != 0x25)) continue;
            uint32_t slot = (uint32_t)(i + 6 + (int32_t)Rd32(g, i + 2));
            auto it = ci.im->iat.find(slot); if (it != ci.im->iat.end()) cb(i, it->second);
        }
    }
}

} // namespace pex
