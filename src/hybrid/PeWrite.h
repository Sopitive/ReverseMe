#pragma once
// hybrid/PeWrite.h -- change a PE image: append sections, fix headers, drop the signature, recompute the
// checksum. Port of tools/hybrid/rmh/pewrite.py. Operates on hybrid::PE in place.
#include "Pe.h"
#include <algorithm>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace hybrid {

inline constexpr uint32_t CODE_RX = 0x60000020u;   // CNT_CODE | MEM_EXECUTE | MEM_READ
inline constexpr uint32_t DATA_RW = 0xC0000040u;   // CNT_INITIALIZED_DATA | MEM_READ | MEM_WRITE
inline constexpr uint32_t DATA_R  = 0x40000040u;

// PE checksum (imagehlp): 16-bit word sum with end-around carry, plus the file length; the checksum field
// itself (two words at csum_off) is skipped.
inline uint32_t PeChecksum(const std::vector<uint8_t>& buf, size_t csum_off) {
    size_t n = buf.size() / 2;
    uint64_t tot = 0;
    for (size_t i = 0; i < n; ++i) {
        if (i * 2 == csum_off || i * 2 == csum_off + 2) continue;
        uint32_t w = (uint32_t)buf[i * 2] | (uint32_t)buf[i * 2 + 1] << 8;
        tot += w; tot = (tot & 0xFFFF) + (tot >> 16);
    }
    if (buf.size() % 2) { uint32_t w = buf.back(); tot += w; tot = (tot & 0xFFFF) + (tot >> 16); }
    tot = (tot & 0xFFFF) + (tot >> 16);
    return (uint32_t)((tot + buf.size()) & 0xFFFFFFFFu);
}

// Free section-header slots before the first raw data (bytes after the table must be zero).
inline int PeHeaderRoom(const PE& pe) {
    size_t end = pe.sechdr + 40 * pe.nsec;
    uint32_t first = 0xFFFFFFFFu;
    for (auto& s : pe.secs) if (s.rawsize) first = std::min(first, s.rawptr);
    if (first == 0xFFFFFFFFu) first = (uint32_t)pe.d.size();
    int n = 0;
    while (end + 40 * (n + 1) <= first) {
        bool anyNonzero = false;
        for (size_t k = end + 40 * n; k < end + 40 * (n + 1); ++k) if (pe.d[k]) { anyNonzero = true; break; }
        if (anyNonzero) break;
        ++n;
    }
    return n;
}

// Authenticode data lives after the last section; a patched image can't keep it. Returns true if removed.
inline bool StripSignature(PE& pe) {
    auto [off, size] = pe.dd(4);
    if (!off) return false;
    pe.set_dd(4, 0, 0);
    uint32_t last = 0; for (auto& s : pe.secs) last = std::max(last, s.rawptr + s.rawsize);
    if (last < pe.d.size()) pe.d.resize(last);
    return true;
}

inline uint32_t PeNextRva(const PE& pe) {
    uint32_t m = 0; for (auto& s : pe.secs) m = std::max(m, s.rva + std::max(s.vsize, s.rawsize));
    return PeAlign(m, pe.salign);
}
inline uint32_t PeAfterRva(const PE& pe, uint32_t rva, uint32_t size) {
    return PeAlign(rva + (size + pe.falign - 1) / pe.falign * pe.falign, pe.salign);
}

// Append a section (file and image). `data` is the raw content. Returns the new section's rva.
inline const Sec& PeAddSection(PE& pe, const std::string& name, const std::vector<uint8_t>& data, uint32_t chars,
                               long vsizeIn = -1) {
    if (PeHeaderRoom(pe) < 1) throw PeError("no room in the PE header for another section header");
    uint32_t vsize = vsizeIn < 0 ? (uint32_t)data.size() : (uint32_t)vsizeIn;
    uint32_t m = 0; for (auto& s : pe.secs) m = std::max(m, s.rva + std::max(s.vsize, s.rawsize));
    uint32_t rva = PeAlign(m, pe.salign);
    uint32_t rawsize = PeAlign((uint32_t)data.size(), pe.falign);
    uint32_t last = 0; for (auto& s : pe.secs) last = std::max(last, s.rawptr + s.rawsize);
    uint32_t rawptr = PeAlign(last, pe.falign);
    if (pe.d.size() < rawptr) pe.d.resize(rawptr, 0);
    pe.d.resize(rawptr);                       // del d[rawptr:]
    pe.d.insert(pe.d.end(), data.begin(), data.end());
    pe.d.resize(rawptr + rawsize, 0);          // zero-pad up to rawsize
    size_t o = pe.sechdr + 40 * pe.nsec;
    // IMAGE_SECTION_HEADER: Name[8], VSize, VA, RawSize, RawPtr, 0, 0, 0(H), 0(H), Characteristics
    for (int i = 0; i < 8; ++i) pe.d[o + i] = (i < (int)name.size()) ? (uint8_t)name[i] : 0;
    pe.p32(o + 8, vsize); pe.p32(o + 12, rva); pe.p32(o + 16, rawsize); pe.p32(o + 20, rawptr);
    pe.p32(o + 24, 0); pe.p32(o + 28, 0); pe.p16(o + 32, 0); pe.p16(o + 34, 0); pe.p32(o + 36, chars);
    Sec s; s.name = name; s.vsize = vsize; s.rva = rva; s.rawsize = rawsize; s.rawptr = rawptr; s.chars = chars; s.hdr = o;
    pe.secs.push_back(s);
    pe.nsec += 1;
    pe.p16(pe.fh + 2, pe.nsec);
    pe.p32(pe.oh + 56, PeAlign(rva + vsize, pe.salign));                 // SizeOfImage
    size_t k = (chars & 0x20u) ? (pe.oh + 4) : (pe.oh + 8);             // SizeOfCode / SizeOfInitializedData
    pe.p32(k, pe.g32(k) + rawsize);
    return pe.secs.back();
}

// zero + recompute the checksum, return the final bytes.
inline std::vector<uint8_t> PeFinalize(PE& pe) {
    pe.p32(pe.oh + 64, 0);
    pe.p32(pe.oh + 64, PeChecksum(pe.d, pe.oh + 64));
    return pe.d;
}

}  // namespace hybrid
