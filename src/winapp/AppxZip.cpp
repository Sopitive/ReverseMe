// winapp/AppxZip.cpp -- zip central directory (with zip64 sizes/offsets) and entry extraction.
#include "winapp/AppxZip.h"

namespace wa {

bool Zip::at(uint64_t off, void* p, size_t n) {
    f_.clear(); f_.seekg((std::streamoff)off); f_.read((char*)p, (std::streamsize)n); return (size_t)f_.gcount() == n;
}

bool Zip::open(const std::string& path, std::string& err) {
    f_.open(path, std::ios::binary | std::ios::ate);
    if (!f_) { err = "cannot open " + path; return false; }
    size_ = (uint64_t)f_.tellg();
    if (size_ < 22) { err = "not a zip (too small)"; return false; }
    size_t tail = (size_t)std::min<uint64_t>(size_, 65536 + 22); std::vector<uint8_t> t(tail);
    if (!at(size_ - tail, t.data(), tail)) { err = "read failed"; return false; }
    size_t e = std::string::npos;
    for (size_t i = tail - 22 + 1; i-- > 0;) if (R32(&t[i]) == 0x06054B50) { e = i; break; }
    if (e == std::string::npos) { err = "not a zip (no end-of-central-directory record; truncated?)"; return false; }
    uint64_t cnt = R16(&t[e + 10]), cdSize = R32(&t[e + 12]), cdOff = R32(&t[e + 16]);
    if (cnt == 0xFFFF || cdOff == 0xFFFFFFFFu || cdSize == 0xFFFFFFFFu) {                 // zip64
        uint8_t loc[20], z[56];
        if (size_ < tail - e + 20 || !at(size_ - (tail - e) - 20, loc, 20) || R32(loc) != 0x07064B50 || !at(R64(loc + 8), z, 56) || R32(z) != 0x06064B50) { err = "bad zip64 directory"; return false; }
        cnt = R64(z + 32); cdSize = R64(z + 40); cdOff = R64(z + 48);
    }
    if (cdOff + cdSize > size_ || cdSize > (256u << 20)) { err = "central directory out of range (truncated?)"; return false; }
    std::vector<uint8_t> cd((size_t)cdSize); if (!at(cdOff, cd.data(), cd.size())) { err = "central directory unreadable"; return false; }
    size_t p = 0;
    for (uint64_t k = 0; k < cnt; ++k) {
        if (p + 46 > cd.size() || R32(&cd[p]) != 0x02014B50) { err = "corrupt central directory"; return false; }
        ZipEntry z; uint16_t nl = R16(&cd[p + 28]), xl = R16(&cd[p + 30]), cl = R16(&cd[p + 32]);
        if (p + 46 + nl + xl + cl > cd.size()) { err = "corrupt central directory"; return false; }
        z.method = R16(&cd[p + 10]); z.crc = R32(&cd[p + 16]); z.csize = R32(&cd[p + 20]); z.usize = R32(&cd[p + 24]); z.off = R32(&cd[p + 42]);
        z.name.assign((const char*)&cd[p + 46], nl);
        const uint8_t* x = &cd[p + 46 + nl]; size_t xe = xl, xp = 0;
        while (xp + 4 <= xe) { uint16_t id = R16(x + xp), sz = R16(x + xp + 2); size_t q = xp + 4;
            if (id == 1 && q + sz <= xe) { if (z.usize == 0xFFFFFFFFu && q + 8 <= xp + 4 + sz) { z.usize = R64(x + q); q += 8; } if (z.csize == 0xFFFFFFFFu && q + 8 <= xp + 4 + sz) { z.csize = R64(x + q); q += 8; } if (z.off == 0xFFFFFFFFu && q + 8 <= xp + 4 + sz) z.off = R64(x + q); }
            xp += 4 + sz; }
        entries.push_back(z); p += 46 + nl + xl + cl;
    }
    return true;
}

const ZipEntry* Zip::find(const std::string& name) const {
    auto norm = [](std::string s) { for (auto& c : s) if (c == '\\') c = '/'; return Lower(s); }; std::string n = norm(name);
    for (auto& e : entries) if (norm(e.name) == n) return &e;
    return nullptr;
}

bool Zip::read(const ZipEntry& e, std::vector<uint8_t>& out, std::string& err, size_t maxOut) {
    uint8_t h[30];
    if (!at(e.off, h, 30) || R32(h) != 0x04034B50) { err = "bad local header for " + e.name; return false; }
    uint64_t data = e.off + 30 + R16(h + 26) + R16(h + 28);
    if (data + e.csize > size_ || e.usize > maxOut) { err = "entry out of range or too large: " + e.name; return false; }
    std::vector<uint8_t> raw((size_t)e.csize); if (!raw.empty() && !at(data, raw.data(), raw.size())) { err = "short read: " + e.name; return false; }
    if (e.method == 0) { out = std::move(raw); return true; }
    if (e.method != 8) { err = "unsupported compression method " + std::to_string(e.method) + " for " + e.name; return false; }
    return Inflate(raw.data(), raw.size(), out, maxOut, err);
}

} // namespace wa
