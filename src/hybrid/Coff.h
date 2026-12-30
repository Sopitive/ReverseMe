#pragma once
// hybrid/Coff.h -- read an x64 COFF object (clang's assembled .o): sections, relocations, symbols.
// A direct port of tools/hybrid/rmh/coff.py -- enough to link the recompiled chunks by hand.
// The hybrid engine assembles trial/real objects with clang and reads back section sizes and the
// value (offset within its section) of each named symbol; that is all this needs to expose.
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <unordered_map>

namespace hybrid {

struct CReloc { uint32_t off = 0; uint32_t sym = 0; std::string type; };

struct CSec {
    int idx = 0;
    std::string name;
    uint32_t flags = 0;
    std::vector<uint8_t> data;   // empty for BSS
    uint32_t size = 0;
    std::vector<CReloc> relocs;
    bool isCode() const { return (flags & 0x20u) != 0; }
    bool isBss()  const { return (flags & 0x80u) != 0; }
    uint32_t align() const { uint32_t a = (flags >> 20) & 15; return a ? (1u << (a - 1)) : 16; }
};

struct CSym {
    uint32_t idx = 0;
    std::string name;
    uint32_t value = 0;
    int16_t sec = 0;
    uint16_t type = 0;
    uint8_t cls = 0;
    bool undefined() const { return sec == 0 && cls == 2; }
};

// IMAGE_REL_AMD64_* code -> name (parity with rmh/coff.py REL).
inline std::string CoffRelName(uint16_t ty) {
    switch (ty) {
        case 1: return "ADDR64"; case 2: return "ADDR32"; case 3: return "ADDR32NB";
        case 4: return "REL32";  case 5: return "REL32_1"; case 6: return "REL32_2";
        case 7: return "REL32_3"; case 8: return "REL32_4"; case 9: return "REL32_5";
        case 10: return "SECTION"; case 11: return "SECREL";
        default: return "T" + std::to_string(ty);
    }
}

class Coff {
public:
    std::string err;
    std::vector<CSec> secs;                       // secs[0] is a placeholder (1-based, like the python)
    std::unordered_map<uint32_t, CSym> syms;      // by symbol index
    std::unordered_map<std::string, CSym> byName; // defined function/static symbols (cls 2/3, sec>0)

    // true on success; false sets `err`.
    bool parse(const std::vector<uint8_t>& d) {
        data_ = d;
        if (d.size() < 20) { err = "COFF too small"; return false; }
        uint16_t mach = rd16(0); uint16_t nsec = rd16(2);
        uint32_t symptr = rd32(8); uint32_t nsym = rd32(12); uint16_t optsz = rd16(16);
        if (mach != 0x8664) { err = "not an x64 COFF object"; return false; }
        strtab_off_ = symptr + 18u * nsym;
        strtab_len_ = (nsym && strtab_off_ + 4 <= d.size()) ? rd32(strtab_off_) : 0;

        secs.clear(); secs.emplace_back();   // index 0 placeholder
        for (uint16_t i = 0; i < nsec; ++i) {
            size_t o = 20u + optsz + 40u * i;
            if (o + 40 > d.size()) { err = "section header past EOF"; return false; }
            CSec s; s.idx = i + 1; s.name = sectionNameAt(o);
            s.size = rd32(o + 16); uint32_t rawp = rd32(o + 20);
            uint32_t relp = rd32(o + 24); uint16_t nrel = rd16(o + 32);
            s.flags = rd32(o + 36);
            if (!(s.flags & 0x80u) && rawp && (size_t)rawp + s.size <= d.size())
                s.data.assign(d.begin() + rawp, d.begin() + rawp + s.size);
            for (uint16_t r = 0; r < nrel; ++r) {
                size_t ro = relp + 10u * r; if (ro + 10 > d.size()) break;
                CReloc rl; rl.off = rd32(ro); rl.sym = rd32(ro + 4); rl.type = CoffRelName(rd16(ro + 8));
                s.relocs.push_back(std::move(rl));
            }
            secs.push_back(std::move(s));
        }
        for (uint32_t i = 0; i < nsym; ) {
            size_t o = symptr + 18u * i; if (o + 18 > d.size()) break;
            CSym sy; sy.idx = i; sy.name = nameAt(o);
            sy.value = rd32(o + 8); sy.sec = (int16_t)rd16(o + 12); sy.type = rd16(o + 14);
            sy.cls = d[o + 16]; uint8_t aux = d[o + 17];
            syms[i] = sy;
            if ((sy.cls == 2 || sy.cls == 3) && sy.sec > 0) byName[sy.name] = sy;
            i += 1u + aux;
        }
        return true;
    }

    // all sections with this name (clang emits one `.rmc_fi_ci` section per chunk).
    std::vector<const CSec*> section(const std::string& name) const {
        std::vector<const CSec*> out;
        for (size_t i = 1; i < secs.size(); ++i) if (secs[i].name == name) out.push_back(&secs[i]);
        return out;
    }
    // the value (offset within its section) of a defined symbol, or -1.
    long symValue(const std::string& name) const {
        auto it = byName.find(name); return it == byName.end() ? -1 : (long)it->second.value;
    }

private:
    std::vector<uint8_t> data_;
    uint32_t strtab_off_ = 0, strtab_len_ = 0;
    uint16_t rd16(size_t o) const { return data_[o] | (uint16_t)data_[o + 1] << 8; }
    uint32_t rd32(size_t o) const { return (uint32_t)data_[o] | (uint32_t)data_[o+1] << 8 | (uint32_t)data_[o+2] << 16 | (uint32_t)data_[o+3] << 24; }
    // A SECTION header's name: inline (<= 8 bytes) or "/<decimal string-table offset>" -- not the symbol form below. Read as a
    // symbol name, every `.rmc_<fi>_<ci>` longer than 8 bytes came back "/4": the planner found no chunk section, sized every
    // continuation / hook chunk 0, and pointed the patched entries at empty .rmx space (haloreach: LoadLibrary error 998).
    std::string sectionNameAt(size_t o) const {
        if (data_[o] == '/') {
            uint32_t off = 0; size_t k = o + 1;
            while (k < o + 8 && data_[k] >= '0' && data_[k] <= '9') off = off * 10 + (data_[k++] - '0');
            uint32_t so = strtab_off_ + off;
            if (k > o + 1 && so < data_.size()) {
                size_t e = so; while (e < data_.size() && data_[e]) ++e;
                return std::string((const char*)&data_[so], e - so);
            }
        }
        return nameAt(o);
    }
    // an 8-byte COFF name field: inline (NUL-padded) or `\0\0\0\0` + 4-byte string-table offset.
    std::string nameAt(size_t o) const {
        if (data_[o] == 0 && data_[o+1] == 0 && data_[o+2] == 0 && data_[o+3] == 0) {
            uint32_t so = strtab_off_ + rd32(o + 4);
            if (so >= data_.size()) return "";
            size_t e = so; while (e < data_.size() && data_[e]) ++e;
            return std::string((const char*)&data_[so], e - so);
        }
        size_t e = o; while (e < o + 8 && data_[e]) ++e;
        return std::string((const char*)&data_[o], e - o);
    }
};

}  // namespace hybrid
