#pragma once
// PeRes.h -- the PE resource directory (type / name / language tree) and decoders for the
// resource kinds worth reading: VERSIONINFO, STRINGTABLE, icon / cursor groups, the manifest.
// Built on PeFile.h; used by the `resources` verb and the SQL `resources` table.
#include "PeFile.h"
#include <algorithm>
#include <functional>
#include <map>
#include <utility>

namespace peres {

struct Id { bool isStr = false; uint32_t id = 0; std::string str; };
struct Res {
    Id type, name, lang;
    uint32_t rva = 0, size = 0, codepage = 0;
    uint32_t off = 0; bool inFile = false;    // file offset of the data (when the rva maps)
};

inline std::string Utf8(const uint16_t* w, size_t n) {
    std::string o;
    for (size_t i = 0; i < n; ++i) {
        uint32_t c = w[i];
        if (c >= 0xD800 && c < 0xDC00 && i + 1 < n && w[i + 1] >= 0xDC00 && w[i + 1] < 0xE000) { c = 0x10000 + ((c - 0xD800) << 10) + (w[i + 1] - 0xDC00); ++i; }
        if (c < 0x80) o += (char)c;
        else if (c < 0x800) { o += (char)(0xC0 | c >> 6); o += (char)(0x80 | (c & 63)); }
        else if (c < 0x10000) { o += (char)(0xE0 | c >> 12); o += (char)(0x80 | ((c >> 6) & 63)); o += (char)(0x80 | (c & 63)); }
        else { o += (char)(0xF0 | c >> 18); o += (char)(0x80 | ((c >> 12) & 63)); o += (char)(0x80 | ((c >> 6) & 63)); o += (char)(0x80 | (c & 63)); }
    }
    return o;
}
inline std::string Utf16At(const pefile::Pe& pe, uint32_t off, size_t nchars) {
    std::vector<uint16_t> w; for (size_t i = 0; i < nchars && pe.ok(off + i * 2, 2); ++i) w.push_back(pe.u16(off + i * 2));
    return Utf8(w.data(), w.size());
}

static const char* const kTypeNames[25] = { "", "CURSOR", "BITMAP", "ICON", "MENU", "DIALOG", "STRING", "FONTDIR", "FONT",
    "ACCELERATOR", "RCDATA", "MESSAGETABLE", "GROUP_CURSOR", "", "GROUP_ICON", "", "VERSION", "DLGINCLUDE", "",
    "PLUGPLAY", "VXD", "ANICURSOR", "ANIICON", "HTML", "MANIFEST" };

// "VERSION" for 16, the string for a named type, "#<n>" for an unknown id.
inline std::string TypeName(const Id& t) {
    if (t.isStr) return t.str;
    if (t.id < 25 && *kTypeNames[t.id]) return kTypeNames[t.id];
    return "#" + std::to_string(t.id);
}
inline std::string IdName(const Id& n) { return n.isStr ? n.str : std::to_string(n.id); }

// Walk the resource directory. false only when the directory pointer itself is unusable;
// a damaged subtree just ends that branch. `note` receives the first oddity, if any.
inline bool Walk(const pefile::Pe& pe, std::vector<Res>& out, std::string& note) {
    uint32_t rrva = pe.dir[2][0], rsize = pe.dir[2][1], root;
    if (!rrva || !rsize) { note = "no resource directory"; return true; }
    if (!pe.off(rrva, root)) { note = "resource directory rva is outside every section"; return false; }
    size_t budget = 200000;
    auto readId = [&](uint32_t raw, Id& id) {
        if (raw & 0x80000000u) {
            uint32_t so = root + (raw & 0x7FFFFFFFu); id.isStr = true;
            id.str = Utf16At(pe, so + 2, pe.u16(so));
        } else id.id = raw;
    };
    std::function<void(uint32_t, int, Id, Id)> rec;
    rec = [&](uint32_t dOff, int level, Id type, Id name) {
        if (level > 2 || !pe.ok(dOff, 16)) return;
        uint32_t n = (uint32_t)pe.u16(dOff + 12) + pe.u16(dOff + 14);
        for (uint32_t i = 0; i < n && budget > 0; ++i, --budget) {
            uint32_t eo = dOff + 16 + i * 8; if (!pe.ok(eo, 8)) return;
            uint32_t nm = pe.u32(eo), tgt = pe.u32(eo + 4); Id id; readId(nm, id);
            if (tgt & 0x80000000u) {
                uint32_t sub = root + (tgt & 0x7FFFFFFFu);
                if (level == 0) rec(sub, 1, id, Id()); else if (level == 1) rec(sub, 2, type, id);
            } else if (level == 2) {
                uint32_t de = root + tgt; if (!pe.ok(de, 16)) continue;
                Res r; r.type = type; r.name = name; r.lang = id;
                r.rva = pe.u32(de); r.size = pe.u32(de + 4); r.codepage = pe.u32(de + 8);
                r.inFile = pe.off(r.rva, r.off) && pe.ok(r.off, r.size);
                out.push_back(r);
            }
        }
    };
    rec(root, 0, Id(), Id());
    if (out.empty()) note = "resource directory is empty";
    return true;
}

} // namespace peres
