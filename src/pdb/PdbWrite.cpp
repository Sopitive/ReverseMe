// pdb/PdbWrite.cpp -- see PdbWrite.h.
#include "PdbWrite.h"
#include "Pdb.h"
#include <array>
#include <cctype>
#include <cstdio>
#include <functional>

namespace rmpdb {
namespace {

template <class T> void put(std::string& s, T v) { s.append((const char*)&v, sizeof v); }
void zstr(std::string& s, const std::string& t) { s.append(t, 0, 4000); s.push_back(0); }   // a record holds at most 64 KB
void pad4(std::string& s) { while (s.size() & 3) s.push_back(0); }
void leafPad(std::string& s) { for (size_t n = (4 - (s.size() & 3)) & 3; n; --n) s.push_back((char)(0xF0 + n)); }   // LF_PADn, inside type records

void number(std::string& s, uint64_t v) {
    if (v < 0x8000) put<uint16_t>(s, (uint16_t)v);
    else if (v <= 0xFFFF) { put<uint16_t>(s, LF_USHORT); put<uint16_t>(s, (uint16_t)v); }
    else if (v <= 0xFFFFFFFFu) { put<uint16_t>(s, LF_ULONG); put<uint32_t>(s, (uint32_t)v); }
    else { put<uint16_t>(s, LF_UQUADWORD); put<uint64_t>(s, v); }
}
void snumber(std::string& s, int64_t v) {
    if (v >= 0) { number(s, (uint64_t)v); return; }
    if (v >= -128) { put<uint16_t>(s, LF_CHAR); put<int8_t>(s, (int8_t)v); }
    else if (v >= -32768) { put<uint16_t>(s, LF_SHORT); put<int16_t>(s, (int16_t)v); }
    else if (v >= INT32_MIN) { put<uint16_t>(s, LF_LONG); put<int32_t>(s, (int32_t)v); }
    else { put<uint16_t>(s, LF_QUADWORD); put<int64_t>(s, v); }
}
uint32_t nameHash(const std::string& s) {             // the format's string hash, version 1
    uint32_t r = 0; size_t i = 0; const uint8_t* p = (const uint8_t*)s.data();
    for (; i + 4 <= s.size(); i += 4) r ^= rd32(p + i);
    if (i + 2 <= s.size()) { r ^= rd16(p + i); i += 2; }
    if (i < s.size()) r ^= p[i];
    r |= 0x20202020u; r ^= r >> 11; return r ^ (r >> 16);
}
uint32_t crc(const std::string& s) {                  // CRC-32 with start value 0 and no final inversion: how records without a name are hashed
    static uint32_t t[256]; static const bool made = [] { for (uint32_t i = 0; i < 256; ++i) { uint32_t c = i; for (int k = 0; k < 8; ++k) c = (c >> 1) ^ (c & 1 ? 0xEDB88320u : 0); t[i] = c; } return true; }(); (void)made;
    uint32_t c = 0; for (unsigned char ch : s) c = t[(c ^ ch) & 0xFF] ^ (c >> 8); return c;
}

// A symbol record: length, kind, data, padded to four bytes.
void symbol(std::string& out, uint16_t kind, const std::string& d) {
    std::string r; put<uint16_t>(r, 0); put<uint16_t>(r, kind); r += d; pad4(r);
    const uint16_t n = (uint16_t)(r.size() - 2); memcpy(&r[0], &n, 2); out += r;
}

// The hash table over symbol records that debuggers look names up in (globals and publics use the same one).
struct SymHash {
    struct E { std::string name; uint32_t off; }; std::vector<E> e;
    static int cmp(const std::string& a, const std::string& b) {       // the order inside a bucket: length, then text without regard to case
        if (a.size() != b.size()) return a.size() < b.size() ? -1 : 1;
        for (size_t i = 0; i < a.size(); ++i) { const int x = tolower((unsigned char)a[i]), y = tolower((unsigned char)b[i]); if (x != y) return x < y ? -1 : 1; }
        return 0;
    }
    std::string bytes() const {
        std::vector<std::vector<uint32_t>> b(4096); for (uint32_t i = 0; i < e.size(); ++i) b[nameHash(e[i].name) % 4096].push_back(i);
        std::string recs, bits(516, '\0'), starts; uint32_t n = 0;     // 4097 buckets' bits, rounded up to whole words
        for (uint32_t k = 0; k < 4096; ++k) {
            if (b[k].empty()) continue;
            std::sort(b[k].begin(), b[k].end(), [&](uint32_t x, uint32_t y) { const int c = cmp(e[x].name, e[y].name); return c ? c < 0 : e[x].off < e[y].off; });
            bits[k / 8] = (char)(bits[k / 8] | (1 << (k & 7))); put<uint32_t>(starts, n * 12);     // 12: the record's size in the 32-bit original
            for (uint32_t i : b[k]) { put<uint32_t>(recs, e[i].off + 1); put<uint32_t>(recs, 1); ++n; }
        }
        std::string s; put<uint32_t>(s, 0xFFFFFFFFu); put<uint32_t>(s, 0xEFFE0000u + 19990810u); put<uint32_t>(s, (uint32_t)recs.size()); put<uint32_t>(s, (uint32_t)(bits.size() + starts.size()));
        return s + recs + bits + starts;
    }
};

std::string stringTable() {                            // an empty /names table
    std::string s; put<uint32_t>(s, 0xEFFEEFFEu); put<uint32_t>(s, 1); put<uint32_t>(s, 1); s.push_back(0); put<uint32_t>(s, 1); put<uint32_t>(s, 0); put<uint32_t>(s, 0); return s;
}

// The container: blocks of 4 KB (larger for big files, as the block map must fit), streams, directory.
bool container(const std::string& path, const std::vector<std::string>& st, std::string& err) {
    uint64_t total = 0; for (auto& s : st) total += s.size();
    const uint32_t B = total > (1ull << 30) ? 16384 : 4096;     // the free-block map and a 32-bit block number reach far enough with these
    std::vector<uint8_t> f(3ull * B, 0); uint32_t next = 3;
    auto skip = [&] { while (next % B == 1 || next % B == 2) ++next; };                     // every interval has its two free-block-map blocks
    auto take = [&](const std::string& s, std::vector<uint32_t>& at) {
        for (size_t p = 0; p < s.size(); p += B) { skip(); at.push_back(next); f.resize((size_t)(next + 1) * B, 0); memcpy(&f[(size_t)next * B], s.data() + p, std::min<size_t>(B, s.size() - p)); ++next; }
    };
    std::string dir, lists; put<uint32_t>(dir, (uint32_t)st.size()); for (auto& s : st) put<uint32_t>(dir, (uint32_t)s.size());
    for (auto& s : st) { std::vector<uint32_t> at; take(s, at); for (uint32_t b : at) put<uint32_t>(lists, b); }
    dir += lists; std::vector<uint32_t> d, m; take(dir, d); std::string map; for (uint32_t b : d) put<uint32_t>(map, b);
    if (map.size() > B) { err = "too much data for one PDB"; return false; }
    take(map, m); skip(); const uint32_t blocks = next; f.resize((size_t)blocks * B, 0);
    for (uint32_t i = 0; i < (blocks + B - 1) / B; ++i) for (uint32_t k = 1; k <= 2; ++k) if ((uint64_t)(i * (uint64_t)B + k) < blocks) memset(&f[(size_t)(i * (uint64_t)B + k) * B], 0xFF, B);
    for (uint32_t b = 0; b < blocks; ++b) { const uint32_t fpm = (b / (8 * B)) * B + 1; f[(size_t)fpm * B + (b % (8 * B)) / 8] &= (uint8_t)~(1u << (b & 7)); }   // used
    static const char magic[] = "Microsoft C/C++ MSF 7.00\r\n\x1a""DS\0\0"; memcpy(&f[0], magic, 32);
    const uint32_t head[6] = { B, 1, blocks, (uint32_t)dir.size(), 0, m[0] }; memcpy(&f[32], head, sizeof head);
    FILE* o = fopen(path.c_str(), "wb"); if (!o) { err = "cannot write " + path; return false; }
    const bool ok = fwrite(f.data(), 1, f.size(), o) == f.size(); if (fclose(o) != 0 || !ok) { err = "cannot write " + path; return false; }
    return true;
}

} // namespace

uint32_t Writer::add(std::string r, const std::string& udt) {
    for (size_t n = (4 - ((r.size() + 2) & 3)) & 3; n; --n) r.push_back((char)(0xF0 + n));   // a multiple of four together with the two length bytes in front
    auto it = same_.find(r); if (it != same_.end()) return it->second;
    std::string whole; put<uint16_t>(whole, (uint16_t)r.size()); whole += r;
    hash_.push_back((udt.empty() ? crc(whole) : nameHash(udt)) % 0x3FFFF);
    const uint32_t ti = 0x1000 + (uint32_t)recs_.size(); recs_.push_back(whole); same_.emplace(std::move(r), ti); return ti;
}
uint32_t Writer::pointer(uint32_t to) {
    if (to < 0x1000 && !(to & 0xF00)) return to | 0x600;                                                       // the built-in "64-bit pointer to" forms
    std::string r; put<uint16_t>(r, LF_POINTER); put<uint32_t>(r, to); put<uint32_t>(r, 0x1000C); return add(r);   // 64-bit, 8 bytes
}
uint32_t Writer::array(uint32_t elem, uint64_t bytes) { std::string r; put<uint16_t>(r, LF_ARRAY); put<uint32_t>(r, elem); put<uint32_t>(r, 0x23); number(r, bytes); zstr(r, ""); return add(r); }
uint32_t Writer::forward(const std::string& name, bool isUnion) {
    std::string r; put<uint16_t>(r, isUnion ? LF_UNION : LF_STRUCTURE); put<uint16_t>(r, 0); put<uint16_t>(r, 0x80); put<uint32_t>(r, 0);
    if (!isUnion) { put<uint32_t>(r, 0); put<uint32_t>(r, 0); } number(r, 0); zstr(r, name); return add(r);
}
// A field list longer than one record goes on in another, which has to be written first.
static uint32_t fieldList(const std::vector<std::string>& f, const std::function<uint32_t(const std::string&)>& add) {
    std::vector<std::string> parts(1); for (auto& s : f) { if (parts.back().size() + s.size() > 0xF000) parts.emplace_back(); parts.back() += s; }
    uint32_t next = 0;
    for (size_t i = parts.size(); i-- > 0;) { std::string r; put<uint16_t>(r, LF_FIELDLIST); r += parts[i]; if (next) { put<uint16_t>(r, LF_INDEX); put<uint16_t>(r, 0); put<uint32_t>(r, next); } next = add(r); }
    return next;
}
void Writer::define(const std::string& name, bool isUnion, uint64_t size, const std::vector<WMember>& m) {
    std::vector<std::string> f;
    for (auto& x : m) { std::string s; put<uint16_t>(s, LF_MEMBER); put<uint16_t>(s, 3); put<uint32_t>(s, x.type); number(s, x.off); zstr(s, x.name); leafPad(s); f.push_back(s); }
    const uint32_t list = fieldList(f, [&](const std::string& r) { return add(r); });
    std::string r; put<uint16_t>(r, isUnion ? LF_UNION : LF_STRUCTURE); put<uint16_t>(r, (uint16_t)std::min<size_t>(m.size(), 0xFFFF)); put<uint16_t>(r, 0); put<uint32_t>(r, list);
    if (!isUnion) { put<uint32_t>(r, 0); put<uint32_t>(r, 0); } number(r, size); zstr(r, name); alias(name, add(r, name));
}
uint32_t Writer::enumeration(const std::string& name, uint32_t base, const std::vector<std::pair<std::string, int64_t>>& v) {
    std::vector<std::string> f;
    for (auto& x : v) { std::string s; put<uint16_t>(s, LF_ENUMERATE); put<uint16_t>(s, 3); snumber(s, x.second); zstr(s, x.first); leafPad(s); f.push_back(s); }
    const uint32_t list = fieldList(f, [&](const std::string& r) { return add(r); });
    std::string r; put<uint16_t>(r, LF_ENUM); put<uint16_t>(r, (uint16_t)std::min<size_t>(v.size(), 0xFFFF)); put<uint16_t>(r, 0); put<uint32_t>(r, base); put<uint32_t>(r, list); zstr(r, name);
    const uint32_t ti = add(r, name); alias(name, ti); return ti;
}
uint32_t Writer::procedure(uint32_t ret, const std::vector<uint32_t>& args, bool variadic) {
    std::string a; put<uint16_t>(a, LF_ARGLIST); put<uint32_t>(a, (uint32_t)(args.size() + variadic)); for (uint32_t t : args) put<uint32_t>(a, t); if (variadic) put<uint32_t>(a, 0);
    const uint32_t list = add(a);
    std::string r; put<uint16_t>(r, LF_PROCEDURE); put<uint32_t>(r, ret); put<uint16_t>(r, 0); put<uint16_t>(r, (uint16_t)(args.size() + variadic)); put<uint32_t>(r, list); return add(r);
}

std::string Writer::typeStream(uint16_t hs, bool ids, std::string& hashes) const {
    std::string body, index; uint32_t n = ids ? 0 : (uint32_t)recs_.size(), mark = 0; hashes.clear();
    for (uint32_t i = 0; i < n; ++i) { if (i == 0 || body.size() >= mark + 8192) { mark = (uint32_t)body.size(); put<uint32_t>(index, 0x1000 + i); put<uint32_t>(index, mark); } body += recs_[i]; put<uint32_t>(hashes, hash_[i]); }
    std::string s; const uint32_t hv = (uint32_t)hashes.size(); hashes += index;
    for (uint32_t v : { 20040203u, 56u, 0x1000u, 0x1000u + n, (uint32_t)body.size() }) put<uint32_t>(s, v);
    put<uint16_t>(s, hs); put<uint16_t>(s, 0xFFFF); for (uint32_t v : { 4u, 0x3FFFFu, 0u, hv, hv, (uint32_t)index.size(), (uint32_t)hashes.size(), 0u }) put<uint32_t>(s, v);
    return s + body;
}

bool Writer::Write(const std::string& path, std::string& err) {
    struct Sec { uint32_t va, vs, ch; }; std::vector<Sec> sec;
    for (size_t p = 0; p + 40 <= sectionHeaders.size(); p += 40) { const uint8_t* h = &sectionHeaders[p]; sec.push_back({ rd32(h + 12), std::max(rd32(h + 8), rd32(h + 16)), rd32(h + 36) }); }
    if (sec.empty()) { err = "no section table"; return false; }
    auto where = [&](uint32_t rva, uint16_t& seg, uint32_t& off) { for (size_t i = 0; i < sec.size(); ++i) if (rva >= sec[i].va && rva - sec[i].va < sec[i].vs) { seg = (uint16_t)(i + 1); off = rva - sec[i].va; return true; } return false; };
    std::stable_sort(funcs.begin(), funcs.end(), [](const WFunc& a, const WFunc& b) { return a.rva < b.rva; });
    std::stable_sort(data.begin(), data.end(), [](const WData& a, const WData& b) { return a.rva < b.rva; });

    enum { S_OLD, S_INFO, S_TPI, S_DBI, S_IPI, S_NAMES, S_GSI, S_PSI, S_REC, S_TPIHASH, S_IPIHASH, S_SECT, S_MOD };
    std::string rec; SymHash glob, pub; std::vector<std::array<uint32_t, 3>> byAddr;     // segment, offset, record
    auto pubSym = [&](const std::string& n, uint32_t rva, bool fn) { uint16_t g; uint32_t o; if (!where(rva, g, o)) return; std::string d; put<uint32_t>(d, fn ? 2 : 0); put<uint32_t>(d, o); put<uint16_t>(d, g); zstr(d, n);
        pub.e.push_back({ n.substr(0, 4000), (uint32_t)rec.size() }); byAddr.push_back({ g, o, (uint32_t)rec.size() }); symbol(rec, S_PUB32, d); };
    for (auto& f : funcs) pubSym(f.name, f.rva, true);
    for (auto& v : data) pubSym(v.name, v.rva, false);

    // Functions in groups of up to 2,000, each group one "module" that owns the code from its first function to the next group's first: a
    // debugger finds a function by address through these ranges, then reads that one group.
    struct Mod { std::string sym; uint16_t seg = 0; uint32_t off = 0, size = 0; }; std::vector<Mod> mods; size_t inMod = 0;
    for (auto& f : funcs) {
        uint16_t g; uint32_t o; if (!where(f.rva, g, o)) continue;
        if (mods.empty() || mods.back().seg != g || inMod == 2000) { if (!mods.empty() && mods.back().seg == g) mods.back().size = o - mods.back().off; mods.emplace_back(); Mod& m = mods.back(); m.seg = g; m.off = mods.size() > 1 && mods[mods.size() - 2].seg == g ? o : 0; m.size = sec[g - 1].vs - m.off; put<uint32_t>(m.sym, 4); inMod = 0; }
        Mod& m = mods.back(); const uint32_t at = (uint32_t)m.sym.size(); ++inMod; const uint32_t nameLen = (uint32_t)std::min<size_t>(f.name.size(), 4000) + 1, end = at + ((4 + 35 + nameLen + 3) & ~3u);
        std::string d; for (uint32_t v : { 0u, end, 0u, f.len, 0u, f.len, f.type, o }) put<uint32_t>(d, v); put<uint16_t>(d, g); d.push_back(0); zstr(d, f.name); symbol(m.sym, S_GPROC32, d); symbol(m.sym, S_END, "");
        std::string r; put<uint32_t>(r, 0); put<uint32_t>(r, at); put<uint16_t>(r, (uint16_t)mods.size()); zstr(r, f.name); glob.e.push_back({ f.name.substr(0, 4000), (uint32_t)rec.size() }); symbol(rec, S_PROCREF, r);
    }
    if (mods.empty()) { mods.emplace_back(); mods[0].seg = 1; mods[0].size = sec[0].vs; put<uint32_t>(mods[0].sym, 4); }
    if (mods.size() + S_MOD > 0xFFF0) { err = "too many functions for one PDB"; return false; }
    for (auto& v : data) { uint16_t g; uint32_t o; if (!v.type || !where(v.rva, g, o)) continue; std::string d; put<uint32_t>(d, v.type); put<uint32_t>(d, o); put<uint16_t>(d, g); zstr(d, v.name); glob.e.push_back({ v.name.substr(0, 4000), (uint32_t)rec.size() }); symbol(rec, S_GDATA32, d); }
    for (auto& u : udts_) { std::string d; put<uint32_t>(d, u.second); zstr(d, u.first); glob.e.push_back({ u.first.substr(0, 4000), (uint32_t)rec.size() }); symbol(rec, S_UDT, d); }

    std::vector<std::string> st(S_MOD);
    { std::string& s = st[S_INFO]; put<uint32_t>(s, 20000404); put<uint32_t>(s, stamp); put<uint32_t>(s, age); s.append((const char*)guid, 16);       // named streams: only /names
      const std::string nm("/names", 7); put<uint32_t>(s, (uint32_t)nm.size()); s += nm; put<uint32_t>(s, 1); put<uint32_t>(s, 8); put<uint32_t>(s, 1); put<uint32_t>(s, 1u << ((uint16_t)nameHash("/names") % 8)); put<uint32_t>(s, 0); put<uint32_t>(s, 0); put<uint32_t>(s, S_NAMES); put<uint32_t>(s, 20140508); }
    st[S_TPI] = typeStream(S_TPIHASH, false, st[S_TPIHASH]); st[S_IPI] = typeStream(S_IPIHASH, true, st[S_IPIHASH]);
    st[S_NAMES] = stringTable(); st[S_REC] = rec; st[S_GSI] = glob.bytes(); st[S_SECT].assign((const char*)sectionHeaders.data(), sectionHeaders.size() / 40 * 40);
    { std::stable_sort(byAddr.begin(), byAddr.end()); const std::string h = pub.bytes(); std::string& s = st[S_PSI];
      put<uint32_t>(s, (uint32_t)h.size()); put<uint32_t>(s, (uint32_t)byAddr.size() * 4); for (int i = 0; i < 2; ++i) put<uint32_t>(s, 0); put<uint16_t>(s, 0); put<uint16_t>(s, 0); put<uint32_t>(s, 0); put<uint32_t>(s, 0); s += h; for (auto& a : byAddr) put<uint32_t>(s, a[2]); }

    std::string modi, contr, map, files, dbg; put<uint32_t>(contr, 0xF12EBA2Du);
    for (size_t i = 0; i < mods.size(); ++i) {
        Mod& m = mods[i]; std::string c; put<uint16_t>(c, m.seg); put<uint16_t>(c, 0); put<uint32_t>(c, m.off); put<uint32_t>(c, m.size); put<uint32_t>(c, sec[m.seg - 1].ch); put<uint16_t>(c, (uint16_t)i); put<uint16_t>(c, 0); put<uint32_t>(c, 0); put<uint32_t>(c, 0); contr += c;
        put<uint32_t>(modi, 0); modi += c; put<uint16_t>(modi, 0); put<uint16_t>(modi, (uint16_t)(S_MOD + i)); put<uint32_t>(modi, (uint32_t)m.sym.size()); for (int k = 0; k < 2; ++k) put<uint32_t>(modi, 0); put<uint32_t>(modi, 0); for (int k = 0; k < 3; ++k) put<uint32_t>(modi, 0);
        const std::string n = "reverseme" + std::to_string(i + 1) + ".obj"; zstr(modi, n); zstr(modi, n); pad4(modi);
        put<uint32_t>(m.sym, 0); st.push_back(m.sym);      // no lines; no global references
    }
    const uint16_t ns = (uint16_t)sec.size(); put<uint16_t>(map, ns + 1); put<uint16_t>(map, ns + 1);
    for (uint16_t i = 0; i <= ns; ++i) { const bool last = i == ns; const uint32_t ch = last ? 0 : sec[i].ch; put<uint16_t>(map, last ? 0x208 : (uint16_t)(0x108 | (ch >> 30 & 1) | (ch >> 31 & 1) << 1 | (ch >> 29 & 1) << 2)); put<uint16_t>(map, 0); put<uint16_t>(map, 0); put<uint16_t>(map, i + 1); put<uint16_t>(map, 0xFFFF); put<uint16_t>(map, 0xFFFF); put<uint32_t>(map, 0); put<uint32_t>(map, last ? 0xFFFFFFFFu : sec[i].vs); }
    put<uint16_t>(files, (uint16_t)mods.size()); put<uint16_t>(files, 0); files.append(mods.size() * 4, '\0'); pad4(files);
    for (int i = 0; i < 11; ++i) put<uint16_t>(dbg, i == 5 ? (uint16_t)S_SECT : 0xFFFF);
    { const std::string ec = stringTable(); std::string& s = st[S_DBI]; put<uint32_t>(s, 0xFFFFFFFFu); put<uint32_t>(s, 19990903); put<uint32_t>(s, age);
      for (int v : { (int)S_GSI, 0x8E0B, (int)S_PSI, 0, (int)S_REC, 0 }) put<uint16_t>(s, (uint16_t)v);
      for (size_t v : { modi.size(), contr.size(), map.size(), files.size(), (size_t)0, (size_t)0, dbg.size(), ec.size() }) put<uint32_t>(s, (uint32_t)v);
      put<uint16_t>(s, 0); put<uint16_t>(s, 0x8664); put<uint32_t>(s, 0); s += modi + contr + map + files + ec + dbg; }
    return container(path, st, err);
}

} // namespace rmpdb
