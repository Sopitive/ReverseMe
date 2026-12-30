// winapp/RegfVal.cpp -- regf values (vk cells, big-data blocks) and RegValue rendering.
#include "winapp/Regf.h"

namespace wa {

bool Hive::readData(const uint8_t* vk, std::vector<uint8_t>& out) const {
    uint32_t len = R32(vk + 4), off = R32(vk + 8); out.clear();
    if (len & 0x80000000u) { uint32_t n = len & 0x7FFFFFFFu; if (n > 4) return false; out.assign(vk + 8, vk + 8 + n); return true; }
    if (!len) return true;
    uint32_t l; const uint8_t* p = cell(off, l); if (!p) return false;
    if (p[0] == 'd' && p[1] == 'b' && l >= 8) {                       // big data: list of <= 16344-byte segments
        uint32_t cnt = R16(p + 2), ll; const uint8_t* lst = cell(R32(p + 4), ll);
        if (!lst || 4ull * cnt > ll) return false;
        for (uint32_t i = 0; i < cnt && out.size() < len; ++i) {
            uint32_t sl; const uint8_t* sp = cell(R32(lst + 4 * i), sl); if (!sp) return false;
            size_t take = std::min<size_t>(sl, len - out.size()); out.insert(out.end(), sp, sp + take);
        }
        return out.size() == len;
    }
    if (len > l) len = l;
    out.assign(p, p + len); return true;
}

std::vector<RegValue> Hive::values(Key k) const {
    std::vector<RegValue> r; const uint8_t* p; uint32_t l; if (!nk(k, p, l)) return r;
    uint32_t n = R32(p + 0x24); if (!n || n > 100000) return r;
    uint32_t ll; const uint8_t* lst = cell(R32(p + 0x28), ll); if (!lst || 4ull * n > ll) return r;
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t vl; const uint8_t* v = cell(R32(lst + 4 * i), vl);
        if (!v || vl < 0x14 || v[0] != 'v' || v[1] != 'k') continue;
        RegValue rv; uint32_t nl = R16(v + 2); if (0x14 + nl > vl) nl = vl - 0x14;
        rv.name = (R16(v + 0x10) & 1) ? Latin1To8(v + 0x14, nl) : Utf16To8(v + 0x14, nl / 2);
        rv.type = R32(v + 0xC); readData(v, rv.data); r.push_back(std::move(rv));
    }
    return r;
}

bool Hive::value(Key k, const std::string& nm, RegValue& out) const {
    for (auto& v : values(k)) if (IEq(v.name, nm)) { out = std::move(v); return true; }
    return false;
}

std::string Hive::getStr(Key k, const std::string& nm, const std::string& def) const {
    RegValue v; if (k == kNone || !value(k, nm, v)) return def; return v.str();
}

bool Hive::getNum(Key k, const std::string& nm, uint64_t& out) const {
    RegValue v; if (k == kNone || !value(k, nm, v) || v.data.empty()) return false; out = v.num(); return true;
}

std::vector<std::string> RegValue::multi() const {
    std::vector<std::string> r;
    if (!isString() && type != REG_MULTI_SZ) return r;
    size_t units = data.size() / 2, s = 0;
    for (size_t i = 0; i <= units; ++i) {
        if (i == units || R16(&data[2 * i]) == 0) {
            if (i > s) r.push_back(Utf16To8(&data[2 * s], i - s));
            else if (type != REG_MULTI_SZ && i == s && i == 0) r.push_back("");
            s = i + 1; if (type != REG_MULTI_SZ) break;
        }
    }
    return r;
}

uint64_t RegValue::num() const {
    uint64_t v = 0; size_t n = std::min<size_t>(data.size(), 8);
    if (type == REG_DWORD_BE) { for (size_t i = 0; i < std::min<size_t>(n, 4); ++i) v = (v << 8) | data[i]; return v; }
    for (size_t i = 0; i < n; ++i) v |= (uint64_t)data[i] << (8 * i); return v;
}

std::string RegValue::str() const {
    if (isString()) { auto m = multi(); return m.empty() ? "" : m[0]; }
    if (type == REG_MULTI_SZ) return Join(multi(), "; ");
    if (type == REG_DWORD || type == REG_QWORD || type == REG_DWORD_BE) return std::to_string(num());
    return display();
}

const char* RegValue::typeName() const {
    switch (type) { case REG_NONE: return "REG_NONE"; case REG_SZ: return "REG_SZ"; case REG_EXPAND_SZ: return "REG_EXPAND_SZ"; case REG_BINARY: return "REG_BINARY";
                    case REG_DWORD: return "REG_DWORD"; case REG_DWORD_BE: return "REG_DWORD_BE"; case REG_LINK: return "REG_LINK";
                    case REG_MULTI_SZ: return "REG_MULTI_SZ"; case REG_QWORD: return "REG_QWORD"; default: return "REG_?"; }
}

std::string RegValue::display() const {
    if (isString() || type == REG_MULTI_SZ) return str();
    if (type == REG_DWORD || type == REG_DWORD_BE) return Fmt("0x%08llX (%llu)", (unsigned long long)num(), (unsigned long long)num());
    if (type == REG_QWORD) return Fmt("0x%llX", (unsigned long long)num());
    std::string h; size_t n = std::min<size_t>(data.size(), 32);
    for (size_t i = 0; i < n; ++i) h += Fmt("%02x", data[i]);
    return h + (data.size() > n ? Fmt("... (%zu bytes)", data.size()) : "");
}

} // namespace wa
