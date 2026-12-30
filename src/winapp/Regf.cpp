// winapp/Regf.cpp -- regf hive: open, cells, keys. Values are in RegfVal.cpp.
#include "winapp/Regf.h"
#include <fstream>

namespace wa {

bool Hive::open(const std::string& path, std::string& err) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) { err = "cannot open " + path; return false; }
    std::streamoff n = f.tellg(); f.seekg(0);
    if (n < 4096 + 32) { err = path + ": too small for a registry hive"; return false; }
    d_.resize((size_t)n);
    if (!f.read((char*)d_.data(), n)) { err = "read failed: " + path; d_.clear(); return false; }
    if (memcmp(d_.data(), "regf", 4)) { err = path + ": not a registry hive (no regf signature)"; d_.clear(); return false; }
    seq1 = R32(&d_[4]); seq2 = R32(&d_[8]); stamp = R64(&d_[12]); dirty = seq1 != seq2;
    root_ = R32(&d_[0x24]); filePath = path;
    if (0x1000ull + R32(&d_[0x28]) > d_.size()) { err = path + ": truncated hive (header says " + std::to_string(0x1000ull + R32(&d_[0x28])) + " bytes, file has " + std::to_string(d_.size()) + ")"; d_.clear(); return false; }
    const uint8_t* p; uint32_t l;
    if (!nk(root_, p, l)) { err = path + ": bad root key"; d_.clear(); return false; }
    hiveName = name(root_);
    return true;
}

const uint8_t* Hive::cell(uint32_t off, uint32_t& len) const {
    uint64_t at = 0x1000ull + off;
    if (off == kNone || at + 8 > d_.size()) return nullptr;
    int32_t sz = (int32_t)R32(&d_[at]); uint32_t n = sz < 0 ? (uint32_t)(-(int64_t)sz) : (uint32_t)sz;
    if (n < 8 || at + n > d_.size()) return nullptr;
    len = n - 4; return &d_[at + 4];
}

bool Hive::nk(Key k, const uint8_t*& p, uint32_t& len) const {
    p = cell(k, len);
    return p && len >= 0x4C && p[0] == 'n' && p[1] == 'k';
}

std::string Hive::name(Key k) const {
    const uint8_t* p; uint32_t l; if (!nk(k, p, l)) return "";
    uint32_t n = R16(p + 0x48); if (0x4C + n > l) n = l - 0x4C;
    return (R16(p + 2) & 0x20) ? Latin1To8(p + 0x4C, n) : Utf16To8(p + 0x4C, n / 2);
}

uint64_t Hive::lastWrite(Key k) const { const uint8_t* p; uint32_t l; return nk(k, p, l) ? R64(p + 4) : 0; }

void Hive::listKeys(uint32_t off, std::vector<Key>& out, int depth) const {
    uint32_t l; const uint8_t* p = cell(off, l);
    if (!p || l < 4 || depth > 4) return;
    uint32_t n = R16(p + 2);
    if ((p[0] == 'l' && (p[1] == 'f' || p[1] == 'h')) && 4 + (uint64_t)n * 8 <= l) { for (uint32_t i = 0; i < n; ++i) out.push_back(R32(p + 4 + i * 8)); }
    else if (p[0] == 'l' && p[1] == 'i' && 4 + (uint64_t)n * 4 <= l) { for (uint32_t i = 0; i < n; ++i) out.push_back(R32(p + 4 + i * 4)); }
    else if (p[0] == 'r' && p[1] == 'i' && 4 + (uint64_t)n * 4 <= l) { for (uint32_t i = 0; i < n; ++i) listKeys(R32(p + 4 + i * 4), out, depth + 1); }
}

std::vector<Hive::Key> Hive::subkeys(Key k) const {
    std::vector<Key> r; const uint8_t* p; uint32_t l; if (!nk(k, p, l)) return r;
    uint32_t n = R32(p + 0x14); if (!n) return r;
    r.reserve(n); listKeys(R32(p + 0x1C), r, 0);
    r.erase(std::remove_if(r.begin(), r.end(), [&](Key c) { const uint8_t* q; uint32_t m; return !nk(c, q, m); }), r.end());
    return r;
}

size_t Hive::subkeyCount(Key k) const { const uint8_t* p; uint32_t l; return nk(k, p, l) ? R32(p + 0x14) : 0; }

Hive::Key Hive::child(Key k, const std::string& nm) const {
    if (subkeyCount(k) > 24) {                       // big keys (CLSID, Interface): index once, then O(1)
        auto it = idx_.find(k);
        if (it == idx_.end()) { auto& m = idx_[k]; for (Key c : subkeys(k)) m.emplace(Lower(name(c)), c); it = idx_.find(k); }
        auto f = it->second.find(Lower(nm)); return f == it->second.end() ? kNone : f->second;
    }
    for (Key c : subkeys(k)) if (IEq(name(c), nm)) return c;
    return kNone;
}

Hive::Key Hive::find(const std::string& path, Key from) const {
    Key k = from == kNone ? root_ : from;
    for (auto& part : Split(path, '\\')) { if (part.empty()) continue; k = child(k, part); if (k == kNone) return kNone; }
    return k;
}

std::string Hive::path(Key k) const {
    std::vector<std::string> parts; Key cur = k;
    for (int i = 0; i < 64 && cur != kNone && cur != root_; ++i) {
        const uint8_t* p; uint32_t l; if (!nk(cur, p, l)) break;
        parts.push_back(name(cur)); cur = R32(p + 0x10);
    }
    std::reverse(parts.begin(), parts.end()); return Join(parts, "\\");
}

} // namespace wa
