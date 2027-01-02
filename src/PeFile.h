#pragma once
// PeFile.h -- a minimal, bounds-checked PE file reader for the `resources` verb and the SQL
// `resources` / `rich_header` tables (docs/RESOURCES.md). Reads the FILE (not a mapped image):
// section table, data directories, rva -> file offset, and the Rich header in the DOS stub.
// Header-only, no dependency on the rest of the tool, so the SQL builder can use it too.
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace pefile {

struct Sec { char name[9]; uint32_t va, vsize, raw, rawsize, ch; };

struct Rich { uint32_t prodid, build, count; };

struct Pe {
    std::vector<uint8_t> d;
    bool pe32plus = false;
    uint16_t machine = 0;
    uint64_t imageBase = 0;
    uint32_t nt = 0;                  // file offset of "PE\0\0"
    uint32_t dir[16][2] = {};         // data directories: rva, size
    std::vector<Sec> secs;

    bool ok(uint64_t off, uint64_t n) const { return off <= d.size() && n <= d.size() - off; }
    uint16_t u16(uint64_t o) const { return ok(o, 2) ? (uint16_t)(d[o] | d[o + 1] << 8) : 0; }
    uint32_t u32(uint64_t o) const { return ok(o, 4) ? (uint32_t)u16(o) | (uint32_t)u16(o + 2) << 16 : 0; }
    // file offset of an rva, 0 when it is in no section's raw data (headers: rva < first section)
    bool off(uint32_t rva, uint32_t& o) const {
        for (auto& s : secs) {
            uint32_t span = s.rawsize < s.vsize || !s.vsize ? s.rawsize : s.vsize;
            if (rva >= s.va && rva - s.va < span) { o = s.raw + (rva - s.va); return ok(o, 1); }
        }
        if (!secs.empty() && rva < secs[0].va) { o = rva; return ok(o, 1); }
        return false;
    }
    const uint8_t* at(uint32_t rva, uint32_t n) const {
        uint32_t o; if (!off(rva, o) || !ok(o, n)) return nullptr; return d.data() + o;
    }
};

inline bool Parse(Pe& pe, std::string& err);   // of pe.d

inline bool Load(const std::string& path, Pe& pe, std::string& err) {
    FILE* f = fopen(path.c_str(), "rb"); if (!f) { err = "cannot open " + path; return false; }
    std::vector<uint8_t>& b = pe.d; b.clear();
    uint8_t buf[1 << 16]; size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0) b.insert(b.end(), buf, buf + n);
    fclose(f);
    return Parse(pe, err);
}

inline bool Parse(Pe& pe, std::string& err) {
    std::vector<uint8_t>& b = pe.d;
    if (b.size() < 0x40 || b[0] != 'M' || b[1] != 'Z') { err = "not a PE file (no MZ header)"; return false; }
    pe.nt = pe.u32(0x3C);
    if (!pe.ok(pe.nt, 24) || memcmp(&b[pe.nt], "PE\0\0", 4) != 0) { err = "not a PE file (no PE signature)"; return false; }
    pe.machine = pe.u16(pe.nt + 4);
    uint16_t nsec = pe.u16(pe.nt + 6), optSize = pe.u16(pe.nt + 20);
    uint32_t opt = pe.nt + 24;
    uint16_t magic = pe.u16(opt);
    if (magic != 0x20B && magic != 0x10B) { err = "unknown optional-header magic"; return false; }
    pe.pe32plus = magic == 0x20B;
    pe.imageBase = pe.pe32plus ? ((uint64_t)pe.u32(opt + 28) << 32 | pe.u32(opt + 24)) : pe.u32(opt + 28);
    uint32_t ddOff = opt + (pe.pe32plus ? 112 : 96);
    uint32_t nrva = pe.u32(ddOff - 4); if (nrva > 16) nrva = 16;
    for (uint32_t i = 0; i < nrva; ++i) { pe.dir[i][0] = pe.u32(ddOff + i * 8); pe.dir[i][1] = pe.u32(ddOff + i * 8 + 4); }
    uint32_t sh = opt + optSize;
    for (uint16_t i = 0; i < nsec && pe.ok(sh + i * 40, 40); ++i) {
        Sec s{}; memcpy(s.name, &b[sh + i * 40], 8); s.name[8] = 0;
        s.vsize = pe.u32(sh + i * 40 + 8); s.va = pe.u32(sh + i * 40 + 12);
        s.rawsize = pe.u32(sh + i * 40 + 16); s.raw = pe.u32(sh + i * 40 + 20); s.ch = pe.u32(sh + i * 40 + 36);
        pe.secs.push_back(s);
    }
    return true;
}

// The Rich header: XOR-masked (compid, count) pairs between "DanS" and "Rich" in the DOS stub.
// compid = prodid << 16 | build. Empty when the file has none (non-MSVC linker, stripped).
inline std::vector<Rich> ParseRich(const Pe& pe) {
    std::vector<Rich> out;
    uint32_t end = pe.nt < pe.d.size() ? pe.nt : (uint32_t)pe.d.size(), rp = 0;
    for (uint32_t o = 0x80; o + 8 <= end; o += 4) if (!memcmp(&pe.d[o], "Rich", 4)) { rp = o; break; }
    if (!rp) return out;
    uint32_t key = pe.u32(rp + 4), dans = 0;
    for (uint32_t o = rp; o >= 0x84; o -= 4) if ((pe.u32(o - 4) ^ key) == 0x536E6144u) { dans = o - 4; break; }   // "DanS"
    if (!dans) return out;
    for (uint32_t o = dans + 16; o + 8 <= rp; o += 8) {      // 3 padding dwords follow DanS
        uint32_t comp = pe.u32(o) ^ key, cnt = pe.u32(o + 4) ^ key;
        if (comp == 0 && cnt == 0) continue;
        out.push_back({ comp >> 16, comp & 0xFFFF, cnt });
    }
    return out;
}

// What a prodid is (docs/BYTECMP.md: 255 cvtres, 256 export, 257 implib, 258 linker, 260/261 C/C++,
// 264/265 LTCG C/C++, 267-270 POGO). Empty when not in the table.
inline const char* ProdName(uint32_t id) {
    switch (id) {
    case 1: return "Import0";   case 255: return "Cvtres";   case 256: return "Export";   case 257: return "Implib";
    case 258: return "Linker";  case 259: return "Masm";     case 260: return "Utc C";    case 261: return "Utc C++";
    case 264: return "Utc LTCG C";  case 265: return "Utc LTCG C++";
    case 267: return "POGO I C";    case 268: return "POGO I C++";  case 269: return "POGO O C";  case 270: return "POGO O C++";
    default: return "";
    }
}
// Toolset hint from the compiler build number (the minor of 14.xx is only a range).
inline const char* ToolsetHint(uint32_t build) {
    switch (build / 1000) {
    case 23: return "VS2015 (14.0)";   case 24: return "VS2015 (14.0)";   case 25: return "VS2017 (14.10)";   case 26: return "VS2017 (14.1x)";
    case 27: return "VS2017 15.9 (14.16)";   case 28: case 29: return "VS2019 (14.2x)";   case 30: return "VS2019 16.11 (14.29)";
    case 31: return "VS2022 17.1 (14.31)";   case 32: case 33: case 34: case 35: return "VS2022 (14.3x/14.4x)";
    default: return "";
    }
}

} // namespace pefile
