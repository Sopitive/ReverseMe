#pragma once
// PeResDecode.h -- decoders for RT_VERSION, RT_STRING and RT_GROUP_ICON / RT_GROUP_CURSOR
// resource data (the bytes at Res::off). See PeRes.h for the directory walk.
#include "PeRes.h"
#include <cstdio>

namespace peres {

struct VerString { std::string key, value; };
struct VerTable { std::string lang; std::vector<VerString> strings; };   // lang = "040904B0"
struct VerInfo {
    bool fixedOk = false;
    uint32_t fvMS = 0, fvLS = 0, pvMS = 0, pvLS = 0, flagsMask = 0, flags = 0, os = 0, type = 0, subtype = 0, dateMS = 0, dateLS = 0;
    std::vector<VerTable> tables;
    std::vector<std::string> translations;                              // "0409,04B0" pairs from VarFileInfo
};

inline std::string Quad(uint32_t ms, uint32_t ls) {
    char b[48]; snprintf(b, sizeof b, "%u.%u.%u.%u", ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF); return b;
}
inline std::string FlagNames(uint32_t f) {
    static const struct { uint32_t m; const char* n; } k[] = { {1,"DEBUG"}, {2,"PRERELEASE"}, {4,"PATCHED"}, {8,"PRIVATEBUILD"}, {0x10,"INFOINFERRED"}, {0x20,"SPECIALBUILD"} };
    std::string o; for (auto& e : k) if (f & e.m) o += (o.empty() ? "" : "|") + std::string(e.n);
    return o.empty() ? "0" : o;
}
inline std::string OsName(uint32_t os) {
    switch (os) { case 0x40004: return "NT_WINDOWS32"; case 0x10001: return "DOS_WINDOWS16"; case 0x40000: return "NT";
                  case 4: return "WINDOWS32"; case 0x10000: return "DOS"; case 0: return "UNKNOWN"; default: { char b[16]; snprintf(b, sizeof b, "0x%X", os); return b; } }
}
inline std::string FileTypeName(uint32_t t) {
    switch (t) { case 1: return "APP"; case 2: return "DLL"; case 3: return "DRV"; case 4: return "FONT"; case 5: return "VXD";
                 case 7: return "STATIC_LIB"; default: return std::to_string(t); }
}

// One VS_VERSIONINFO node header at `o`: wLength, wValueLength, wType, then the UTF-16 key.
struct VNode { uint32_t len = 0, vlen = 0, type = 0, valOff = 0, end = 0; std::string key; bool ok = false; };
inline VNode ReadNode(const pefile::Pe& pe, uint32_t o, uint32_t limit) {
    VNode n; if (o + 6 > limit || !pe.ok(o, 6)) return n;
    n.len = pe.u16(o); n.vlen = pe.u16(o + 2); n.type = pe.u16(o + 4);
    if (n.len < 6 || o + n.len > limit) return n;
    uint32_t k = o + 6; std::vector<uint16_t> w;
    while (k + 2 <= o + n.len && pe.u16(k)) { w.push_back(pe.u16(k)); k += 2; }
    n.key = Utf8(w.data(), w.size());
    n.valOff = (k + 2 + 3) & ~3u;                 // value is DWORD-aligned after the key's NUL
    n.end = (o + n.len + 3) & ~3u; n.ok = true;
    return n;
}

inline bool ParseVersion(const pefile::Pe& pe, const Res& r, VerInfo& v) {
    if (!r.inFile || r.size < 6) return false;
    uint32_t lim = r.off + r.size;
    VNode root = ReadNode(pe, r.off, lim); if (!root.ok || root.key != "VS_VERSION_INFO") return false;
    uint32_t rootEnd = std::min(lim, r.off + root.len);
    if (root.vlen >= 52 && pe.u32(root.valOff) == 0xFEEF04BDu) {
        uint32_t f = root.valOff; v.fixedOk = true;
        v.fvMS = pe.u32(f + 8); v.fvLS = pe.u32(f + 12); v.pvMS = pe.u32(f + 16); v.pvLS = pe.u32(f + 20);
        v.flagsMask = pe.u32(f + 24); v.flags = pe.u32(f + 28); v.os = pe.u32(f + 32); v.type = pe.u32(f + 36);
        v.subtype = pe.u32(f + 40); v.dateMS = pe.u32(f + 44); v.dateLS = pe.u32(f + 48);
    }
    uint32_t c = root.valOff + (root.vlen >= 52 ? root.vlen : 0);
    c = (c + 3) & ~3u;
    while (c + 6 <= rootEnd) {
        VNode fi = ReadNode(pe, c, rootEnd); if (!fi.ok) break;
        uint32_t fiEnd = std::min(rootEnd, c + fi.len);
        if (fi.key == "StringFileInfo") {
            for (uint32_t t = fi.valOff; t + 6 <= fiEnd;) {
                VNode st = ReadNode(pe, t, fiEnd); if (!st.ok) break;
                VerTable tab; tab.lang = st.key; uint32_t stEnd = std::min(fiEnd, t + st.len);
                for (uint32_t s = st.valOff; s + 6 <= stEnd;) {
                    VNode sv = ReadNode(pe, s, stEnd); if (!sv.ok) break;
                    // wValueLength counts WORDS for text values
                    tab.strings.push_back({ sv.key, Utf16At(pe, sv.valOff, sv.vlen ? sv.vlen - (pe.u16(sv.valOff + (sv.vlen - 1) * 2) == 0 ? 1 : 0) : 0) });
                    s = sv.end;
                }
                v.tables.push_back(tab); t = st.end;
            }
        } else if (fi.key == "VarFileInfo") {
            for (uint32_t t = fi.valOff; t + 6 <= fiEnd;) {
                VNode var = ReadNode(pe, t, fiEnd); if (!var.ok) break;
                if (var.key == "Translation")
                    for (uint32_t k = 0; k + 4 <= var.vlen; k += 4) { char b[16]; snprintf(b, sizeof b, "%04X,%04X", pe.u16(var.valOff + k), pe.u16(var.valOff + k + 2)); v.translations.push_back(b); }
                t = var.end;
            }
        }
        c = fi.end;
    }
    return true;
}

struct StrEntry { uint32_t id; uint32_t lang; std::string text; };
// RT_STRING block `name` holds the 16 strings with ids (name-1)*16 .. +15: each a WORD length + UTF-16.
inline void ParseStrings(const pefile::Pe& pe, const Res& r, std::vector<StrEntry>& out) {
    if (!r.inFile || r.type.isStr || r.type.id != 6 || r.name.isStr) return;
    uint32_t o = r.off, end = r.off + r.size;
    for (uint32_t i = 0; i < 16 && o + 2 <= end; ++i) {
        uint32_t n = pe.u16(o); o += 2;
        if (o + n * 2 > end) break;
        if (n) out.push_back({ (r.name.id - 1) * 16 + i, r.lang.id, Utf16At(pe, o, n) });
        o += n * 2;
    }
}

struct IconEnt { uint32_t w, h, bpp, bytes, id, colors; };
// GRPICONDIR / GRPCURSORDIR: {reserved, type, count} + 14-byte entries. Cursor widths/heights are
// stored as WORDs and the height is doubled (XOR + AND mask); icons use BYTEs where 0 means 256.
inline void ParseIconGroup(const pefile::Pe& pe, const Res& r, std::vector<IconEnt>& out) {
    if (!r.inFile || r.size < 6) return;
    bool cur = !r.type.isStr && r.type.id == 12;
    uint32_t n = pe.u16(r.off + 4);
    for (uint32_t i = 0; i < n && 6 + (i + 1) * 14 <= r.size; ++i) {
        uint32_t e = r.off + 6 + i * 14; IconEnt x{};
        if (cur) { x.w = pe.u16(e); x.h = pe.u16(e + 2) / 2; x.bpp = pe.u16(e + 6); }
        else { x.w = pe.d[e] ? pe.d[e] : 256; x.h = pe.d[e + 1] ? pe.d[e + 1] : 256; x.colors = pe.d[e + 2]; x.bpp = pe.u16(e + 6); }
        x.bytes = pe.u32(e + 8); x.id = pe.u16(e + 12);
        out.push_back(x);
    }
}

} // namespace peres
