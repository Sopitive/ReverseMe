// winapp/MdMeta.cpp -- Metadata::load (PE -> CLI header -> metadata root -> streams -> tables) and cell access.
#include "winapp/MdSchema.h"
#include "winapp/PeLite.h"
#include <fstream>

namespace wa {

static uint32_t Align4(uint32_t v) { return (v + 3) & ~3u; }

bool Metadata::load(const std::string& file, std::string& err) {
    path = file; PeInfo pe;
    if (!ReadPe(file, pe)) { err = file + ": " + pe.err; return false; }
    if (!pe.dir[14][0]) { err = file + ": no CLI header (not a .NET assembly or .winmd)"; return false; }
    std::ifstream f(file, std::ios::binary | std::ios::ate); if (!f) { err = "cannot open " + file; return false; }
    d_.resize((size_t)f.tellg()); f.seekg(0); f.read((char*)d_.data(), (std::streamsize)d_.size());
    uint64_t co = RvaToOff(pe, pe.dir[14][0]);
    if (!co || co + 16 > d_.size()) { err = "bad CLI header"; return false; }
    uint64_t mo = RvaToOff(pe, R32(&d_[co + 8])); uint32_t msz = R32(&d_[co + 12]);
    if (!mo || mo + 32 > d_.size() || R32(&d_[mo]) != 0x424A5342) { err = "bad metadata root (no BSJB)"; return false; }
    uint32_t vl = R32(&d_[mo + 12]); if (mo + 16 + vl + 4 > d_.size()) { err = "truncated metadata root"; return false; }
    runtimeVersion = std::string((const char*)&d_[mo + 16], strnlen((const char*)&d_[mo + 16], vl));
    uint32_t ns = R16(&d_[mo + 16 + vl + 2]); size_t sp = mo + 16 + vl + 4; size_t tblOff = 0, tblLen = 0;
    for (uint32_t i = 0; i < ns; ++i) {
        if (sp + 8 > d_.size()) { err = "truncated stream headers"; return false; }
        uint32_t so = R32(&d_[sp]), sz = R32(&d_[sp + 4]); std::string nm((const char*)&d_[sp + 8], strnlen((const char*)&d_[sp + 8], std::min<size_t>(32, d_.size() - sp - 8)));
        sp += 8 + Align4((uint32_t)nm.size() + 1); if (mo + so + (uint64_t)sz > d_.size()) { err = "stream out of range: " + nm; return false; }
        if (nm == "#~" || nm == "#-") { tblOff = mo + so; tblLen = sz; } else if (nm == "#Strings") { strOff_ = mo + so; strLen_ = sz; }
        else if (nm == "#Blob") { blobOff_ = mo + so; blobLen_ = sz; } else if (nm == "#GUID") { guidOff_ = mo + so; guidLen_ = sz; }
    }
    (void)msz;
    if (!tblOff || tblLen < 24) { err = "no #~ table stream"; return false; }
    const uint8_t* h = &d_[tblOff]; uint8_t hs = h[6]; uint64_t valid = R64(h + 8);
    std::vector<uint32_t> counts; size_t p = 24;
    for (int i = 0; i < 64; ++i) if (valid >> i & 1) { if (p + 4 > tblLen) { err = "truncated row counts"; return false; } counts.push_back(R32(h + p)); p += 4; }
    if (hs & 0x40) p += 4;
    wideStr_ = hs & 1; wideGuid_ = hs & 2; wideBlob_ = hs & 4;
    size_t ci = 0; for (int i = 0; i < 64 && i < T_Count; ++i) if (valid >> i & 1) t[i].rows = counts[ci++];
    layout(h + p, hs, valid, counts);
    uint64_t end = tblOff + p; for (int i = 0; i < T_Count; ++i) end += (uint64_t)t[i].rows * t[i].rowSize;
    if (end > d_.size()) { err = "table data runs past the end of the file"; return false; }
    for (int i = 0; i < T_Count; ++i) t[i].off += tblOff + p;
    return true;
}

void Metadata::layout(const uint8_t*, uint8_t, uint64_t, const std::vector<uint32_t>&) {
    size_t off = 0;
    for (int i = 0; i < T_Count; ++i) {
        MdTable& tb = t[i]; tb.width.clear(); tb.coff.clear(); uint32_t rs = 0; const char* s = MdSchemaOf(i);
        for (size_t k = 0; s[k];) {
            uint8_t w = 0; char c = s[k++];
            if (c == '1' || c == '2' || c == '4') w = (uint8_t)(c - '0');
            else if (c == 'S') w = wideStr_ ? 4 : 2; else if (c == 'G') w = wideGuid_ ? 4 : 2; else if (c == 'B') w = wideBlob_ ? 4 : 2;
            else if (c == 'T') { int n = (s[k] - '0') * 10 + (s[k + 1] - '0'); k += 2; w = t[n].rows >= 65536 ? 4 : 2; }
            else { int n = (s[k] - '0') * 10 + (s[k + 1] - '0'); k += 2; uint32_t mx = 0;
                   for (int q = 0; q < MdCodedCount(n); ++q) { int tb2 = MdCodedTable(n, q); if (tb2 >= 0) mx = std::max(mx, t[tb2].rows); }
                   w = mx < (1u << (16 - MdCodedBits(n))) ? 2 : 4; }
            tb.coff.push_back((uint8_t)rs); tb.width.push_back(w); rs += w;
        }
        tb.rowSize = rs; tb.off = off; off += (size_t)tb.rows * rs;
    }
}

uint32_t Metadata::cell(int tb, uint32_t row, int col) const {
    const MdTable& m = t[tb]; if (row == 0 || row > m.rows || col >= (int)m.width.size()) return 0;
    const uint8_t* p = &d_[m.off + (size_t)(row - 1) * m.rowSize + m.coff[col]];
    return m.width[col] == 1 ? p[0] : m.width[col] == 2 ? R16(p) : R32(p);
}

std::string Metadata::str(uint32_t i) const {
    if (i >= strLen_) return ""; const char* s = (const char*)&d_[strOff_ + i]; return std::string(s, strnlen(s, strLen_ - i));
}
std::vector<uint8_t> Metadata::blob(uint32_t i) const {
    if (i >= blobLen_) return {}; const uint8_t* p = &d_[blobOff_ + i]; size_t left = blobLen_ - i; uint32_t n; size_t hdr;
    if (!(p[0] & 0x80)) { n = p[0]; hdr = 1; } else if (!(p[0] & 0x40) && left >= 2) { n = ((p[0] & 0x3F) << 8) | p[1]; hdr = 2; }
    else if (left >= 4) { n = ((p[0] & 0x1F) << 24) | (p[1] << 16) | (p[2] << 8) | p[3]; hdr = 4; } else return {};
    if (hdr + n > left) return {}; return std::vector<uint8_t>(p + hdr, p + hdr + n);
}
std::string Metadata::guid(uint32_t i) const {
    if (!i || guidOff_ + (size_t)i * 16 > guidOff_ + guidLen_) return ""; const uint8_t* g = &d_[guidOff_ + (size_t)(i - 1) * 16];
    return Fmt("%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X", R32(g), R16(g + 4), R16(g + 6), g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]);
}
void Metadata::decode(int coded, uint32_t v, int& tb, uint32_t& row) const {
    int bits = MdCodedBits(coded); tb = MdCodedTable(coded, v & ((1u << bits) - 1)); row = v >> bits; if (tb < 0) row = 0;
}

} // namespace wa
