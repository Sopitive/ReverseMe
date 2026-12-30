// hermes/HbcTables.cpp -- segment layout (the fixed visiting order of the format), string tables, regexps, module tables.
#include "hermes/HbcBundle.h"
#include <cstring>
namespace hbc {

static uint32_t U32(const uint8_t* p) { return p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24); }

bool Bundle::Tables(std::string& err) {
    size_t pos = 128;
    fhOff_ = Seg(pos, (size_t)h.functionCount * 16);
    kindsOff_ = Seg(pos, (size_t)h.stringKindCount * 4);
    identOff_ = Seg(pos, (size_t)h.identifierCount * 4);
    smallOff_ = Seg(pos, (size_t)h.stringCount * 4);
    ovfOff_ = Seg(pos, (size_t)h.overflowStringCount * 8);
    strStorageOff_ = Seg(pos, h.stringStorageSize);
    arrayBufOff = Seg(pos, h.arrayBufferSize);
    objKeyOff = Seg(pos, h.objKeyBufferSize);
    objValOff = Seg(pos, h.objValueBufferSize);
    bigTabOff_ = Seg(pos, (size_t)h.bigIntCount * 8);
    Seg(pos, h.bigIntStorageSize);
    regTabOff_ = Seg(pos, (size_t)h.regExpCount * 8);
    regStorageOff_ = Seg(pos, h.regExpStorageSize);
    cjsOff_ = Seg(pos, (size_t)h.cjsModuleCount * 8);
    fsrcOff_ = Seg(pos, (size_t)h.functionSourceCount * 8);
    if (pos > size) { err = "segment layout runs past the end of the file (" + std::to_string(pos) + " > " + std::to_string(size) + ")"; return false; }
    const uint8_t* d = data.data();
    for (uint32_t i = 0; i < h.regExpCount; ++i) regexps.push_back({ U32(d + regTabOff_ + 8 * i), U32(d + regTabOff_ + 8 * i + 4) });
    for (uint32_t i = 0; i < h.cjsModuleCount; ++i) cjs.push_back({ U32(d + cjsOff_ + 8 * i), U32(d + cjsOff_ + 8 * i + 4) });
    for (uint32_t i = 0; i < h.functionSourceCount; ++i) fnSources.push_back({ U32(d + fsrcOff_ + 8 * i), U32(d + fsrcOff_ + 8 * i + 4) });
    return true;
}

static void AppendUtf8(std::string& s, uint32_t c) {
    if (c < 0x80) s += (char)c;
    else if (c < 0x800) { s += (char)(0xC0 | (c >> 6)); s += (char)(0x80 | (c & 63)); }
    else if (c < 0x10000) { s += (char)(0xE0 | (c >> 12)); s += (char)(0x80 | ((c >> 6) & 63)); s += (char)(0x80 | (c & 63)); }
    else { s += (char)(0xF0 | (c >> 18)); s += (char)(0x80 | ((c >> 12) & 63)); s += (char)(0x80 | ((c >> 6) & 63)); s += (char)(0x80 | (c & 63)); }
}

void Bundle::Strings() {
    const uint8_t* d = data.data(); strs.assign(h.stringCount, StrEntry()); strText.assign(h.stringCount, std::string());
    uint32_t idx = 0, idn = 0;
    for (uint32_t k = 0; k < h.stringKindCount; ++k) {
        uint32_t e = U32(d + kindsOff_ + 4 * k), cnt = e & 0x7FFFFFFFu; bool ident = (e >> 31) != 0;
        for (uint32_t j = 0; j < cnt && idx < h.stringCount; ++j, ++idx) { strs[idx].ident = ident; if (ident && idn < h.identifierCount) strs[idx].hash = U32(d + identOff_ + 4 * idn++); }
    }
    for (uint32_t i = 0; i < h.stringCount; ++i) {
        uint32_t w = U32(d + smallOff_ + 4 * i); StrEntry& s = strs[i];
        s.utf16 = w & 1; s.off = (w >> 1) & 0x7FFFFF; s.len = w >> 24;
        if (s.len == 0xFF) { s.overflow = true; uint32_t o = s.off; s.off = 0; s.len = 0;
            if (o < h.overflowStringCount) { s.off = U32(d + ovfOff_ + 8 * o); s.len = U32(d + ovfOff_ + 8 * o + 4); } }
        size_t bytes = (size_t)s.len * (s.utf16 ? 2 : 1);
        if ((uint64_t)s.off + bytes > h.stringStorageSize) { strText[i] = "<bad string>"; continue; }
        const uint8_t* p = d + strStorageOff_ + s.off; std::string& out = strText[i];
        if (!s.utf16) { out.reserve(s.len); for (uint32_t j = 0; j < s.len; ++j) AppendUtf8(out, p[j]); }
        else for (uint32_t j = 0; j < s.len; ++j) {
            uint32_t c = p[2 * j] | (p[2 * j + 1] << 8);
            if (c >= 0xD800 && c < 0xDC00 && j + 1 < s.len) { uint32_t c2 = p[2 * j + 2] | (p[2 * j + 3] << 8); if (c2 >= 0xDC00 && c2 < 0xE000) { c = 0x10000 + ((c - 0xD800) << 10) + (c2 - 0xDC00); ++j; } }
            AppendUtf8(out, c); }
    }
}

std::string Bundle::RegExpText(uint32_t id) const {
    if (id >= regexps.size()) return "";
    const RegExpEntry& r = regexps[id]; if ((uint64_t)r.off + r.len > h.regExpStorageSize) return "";
    return std::string((const char*)data.data() + regStorageOff_ + r.off, r.len);   // pattern bytes, then flags (see docs)
}

} // namespace hbc
