// winapp/PeVersion.cpp -- the VERSIONINFO resource (RT_VERSION) of a PE: fixed file info and the string table.
#include "winapp/PeLite.h"

namespace wa {

static size_t UnitsZ(const uint8_t* p, size_t max) { size_t n = 0; while (n < max && (p[2 * n] || p[2 * n + 1])) ++n; return n; }

// Node layout: wLength, wValueLength, wType, szKey (UTF-16Z), pad to 4, value, pad to 4, children.
static void Walk(const uint8_t* b, size_t len, PeInfo& p, int depth, const std::string& parent) {
    if (len < 8 || depth > 5) return;
    size_t wl = std::min<size_t>(R16(b), len); if (wl < 8) return;
    size_t vlen = R16(b + 2), type = R16(b + 4);
    size_t ku = UnitsZ(b + 6, (wl - 6) / 2); std::string key = Utf16To8(b + 6, ku);
    size_t pos = (6 + 2 * ku + 2 + 3) & ~(size_t)3;
    if (pos > wl) return;
    if (key == "VS_VERSION_INFO" && vlen >= 52 && pos + 52 <= wl && R32(b + pos) == 0xFEEF04BD) {
        uint32_t ms = R32(b + pos + 8), ls = R32(b + pos + 12);
        p.fixedVersion = Fmt("%u.%u.%u.%u", ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF);
    }
    if (type == 1 && depth >= 3) {                                    // a String: value is vlen UTF-16 units
        size_t vu = std::min<size_t>(vlen, (wl - pos) / 2); std::string v = Utf16To8(b + pos, UnitsZ(b + pos, vu));
        if (key == "FileVersion") p.fileVersion = v; else if (key == "ProductVersion") p.productVersion = v;
        else if (key == "ProductName") p.product = v; else if (key == "CompanyName") p.company = v;
        else if (key == "FileDescription") p.description = v; else if (key == "OriginalFilename") p.originalName = v;
        else if (key == "InternalName") p.internalName = v; else if (key == "LegalCopyright") p.copyright = v;
        return;
    }
    size_t cpos = pos + (type == 0 ? vlen : 0); cpos = (cpos + 3) & ~(size_t)3;
    while (cpos + 8 <= wl) {
        size_t cl = R16(b + cpos); if (cl < 8 || cpos + cl > wl) break;
        Walk(b + cpos, cl, p, depth + 1, key); cpos = (cpos + cl + 3) & ~(size_t)3;
    }
    (void)parent;
}

// Resource directory: three levels (type, name, language); entries 8 bytes (name/id, offset|0x80000000 = subdir).
static bool Entry(FileCache& fc, uint64_t dirOff, int idx, bool wantId, uint32_t id, uint32_t& next, bool& sub, int pick) {
    uint8_t h[16]; if (!fc.read(dirOff, h, 16)) return false;
    uint32_t nn = R16(h + 12), ni = R16(h + 14), tot = nn + ni;
    int seen = 0;
    for (uint32_t i = 0; i < tot && i < 64; ++i) {
        uint8_t e[8]; if (!fc.read(dirOff + 16 + 8ull * i, e, 8)) return false;
        uint32_t name = R32(e), off = R32(e + 4);
        if (wantId && (name & 0x80000000u || name != id)) continue;
        if (!wantId && seen++ != pick) continue;
        next = off & 0x7FFFFFFFu; sub = (off & 0x80000000u) != 0; (void)idx; return true;
    }
    return false;
}

void ReadVersion(FileCache& fc, PeInfo& p) {
    uint32_t rva = p.dir[2][0]; uint64_t base = rva ? RvaToOff(p, rva) : 0; if (!base) return;
    uint32_t n1, n2, n3; bool s1, s2, s3;
    if (!Entry(fc, base, 0, true, 16, n1, s1, 0) || !s1) return;                   // RT_VERSION
    if (!Entry(fc, base + n1, 0, false, 0, n2, s2, 0) || !s2) return;              // first name (usually id 1)
    int pick = 0;
    for (; pick < 6; ++pick) {                                                     // prefer 0x409 or neutral, else first
        uint8_t h[16], e[8]; if (!fc.read(base + n2, h, 16)) return;
        uint32_t tot = R16(h + 12) + R16(h + 14); if ((uint32_t)pick >= tot) { pick = 0; break; }
        if (!fc.read(base + n2 + 16 + 8ull * pick, e, 8)) return;
        if (R32(e) == 0x409 || R32(e) == 0) break;
    }
    if (!Entry(fc, base + n2, 0, false, 0, n3, s3, pick) || s3) return;
    uint8_t de[16]; if (!fc.read(base + n3, de, 16)) return;
    uint32_t drva = R32(de), dsz = R32(de + 4); uint64_t doff = RvaToOff(p, drva);
    if (!doff || dsz < 40 || dsz > 0x20000) return;
    std::vector<uint8_t> buf(dsz); if (!fc.read(doff, buf.data(), dsz)) return;
    Walk(buf.data(), dsz, p, 0, "");
}

} // namespace wa
