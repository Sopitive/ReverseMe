// LibSig.cpp -- see LibSig.h and docs/SIGS.md.
#include <unistd.h>   // getpid: two processes may write at once
#include "LibSig.h"

#include <capstone/capstone.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <set>
#include <sstream>

namespace libsig {

static uint64_t Fnv(const uint8_t* p, size_t n, uint64_t h = 1469598103934665603ull) {
    for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 1099511628211ull; }
    return h;
}

void Db::Add(Sig s) {
    s.mask.assign(s.bytes.size(), 1);
    for (auto& r : s.refs)
        for (uint32_t i = r.off; i < r.off + r.size && i < s.mask.size(); ++i) s.mask[i] = 0;
    s.concrete = 0;
    for (size_t i = 0; i < s.bytes.size(); ++i) { if (s.mask[i]) ++s.concrete; else s.bytes[i] = 0; }
    s.hash = Fnv(s.bytes.data(), s.bytes.size());
    sigs.push_back(std::move(s));
}

// Signatures are found by the hash of their leading concrete bytes (up to 8; fewer when a
// relocation starts early). A target probes all eight prefix lengths.
static uint64_t PrefixKey(const uint8_t* p, uint32_t L) { return Fnv(p, L) * 16 + L; }

void Db::Index() {
    byPrefix.clear(); byName.clear();
    for (uint32_t i = 0; i < sigs.size(); ++i) {
        const Sig& s = sigs[i]; if (s.bytes.empty()) continue;
        uint32_t L = 0; while (L < 8 && L < s.bytes.size() && s.mask[L]) ++L;
        if (L == 0) continue;                       // starts with a relocated byte: never matched
        byPrefix[PrefixKey(s.bytes.data(), L)].push_back(i);
        byName[s.name].push_back(i);
    }
}

// ---- text format -------------------------------------------------------------
static std::string Esc(const std::string& s) {
    std::string o; for (unsigned char c : s) {
        if (c == '%' || c == ';' || c == ',' || c == '\t' || c < 0x20 || c == 0x7F) { char b[4]; snprintf(b, sizeof b, "%%%02X", c); o += b; }
        else o += (char)c; }
    return o;
}
static std::string Unesc(const std::string& s) {
    std::string o; for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size()) { o += (char)strtoul(s.substr(i + 1, 2).c_str(), nullptr, 16); i += 2; }
        else o += s[i]; }
    return o;
}
static const char* kHex = "0123456789ABCDEF";
static std::string Hex(const uint8_t* p, size_t n) { std::string o; o.reserve(n * 2); for (size_t i = 0; i < n; ++i) { o += kHex[p[i] >> 4]; o += kHex[p[i] & 15]; } return o; }
static int Nib(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'A' && c <= 'F' ? c - 'A' + 10 : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; }
static bool Unhex(const std::string& h, std::vector<uint8_t>& out) {
    if (h.size() & 1) return false; out.resize(h.size() / 2);
    for (size_t i = 0; i < out.size(); ++i) {
        if (h[2 * i] == '.' && h[2 * i + 1] == '.') { out[i] = 0; continue; }
        int a = Nib(h[2 * i]), b = Nib(h[2 * i + 1]); if (a < 0 || b < 0) return false; out[i] = (uint8_t)(a << 4 | b); }
    return true;
}
static std::vector<std::string> Split(const std::string& s, char sep) {
    std::vector<std::string> v; size_t p = 0;
    while (true) { size_t q = s.find(sep, p); v.push_back(s.substr(p, q == std::string::npos ? std::string::npos : q - p)); if (q == std::string::npos) break; p = q + 1; }
    return v;
}

bool SaveDb(const Db& db, const std::string& path, std::string& err) {
    std::string tmp = path + "." + std::to_string((long)::getpid()) + ".tmp";
    std::ofstream f(tmp, std::ios::binary);
    if (!f) { err = "can't write " + tmp; return false; }
    f << "# reverseme libsig v1 -- one function per F line: name, length, masked bytes (.. = relocated), refs\n";
    f << "lib\t" << db.lib << "\n";
    for (auto& kv : db.meta) f << "meta\t" << kv.first << "\t" << kv.second << "\n";
    for (auto& s : db.sigs) {
        std::string pat; pat.reserve(s.bytes.size() * 2);
        for (size_t i = 0; i < s.bytes.size(); ++i) { if (s.mask[i]) { pat += kHex[s.bytes[i] >> 4]; pat += kHex[s.bytes[i] & 15]; } else pat += ".."; }
        f << "F\t" << Esc(s.name) << "\t" << s.bytes.size() << "\t" << pat << "\t";
        for (size_t i = 0; i < s.refs.size(); ++i) { const Ref& r = s.refs[i];
            f << (i ? ";" : "") << std::hex << r.off << std::dec << "," << (int)r.size << "," << (int)r.kind << "," << (int)r.enc << "," << (int)r.k;
            if (r.kind == RK_FUNC || r.kind == RK_IMPORT) f << "," << Esc(r.name);
            else if (r.kind == RK_DATA) f << "," << Hex(r.data.data(), r.data.size()); }
        f << "\n";
    }
    f.close();
    if (!f) { err = "write failed: " + tmp; return false; }
    if (std::rename(tmp.c_str(), path.c_str()) != 0) { err = "rename failed: " + path; return false; }
    return true;
}

bool LoadDb(const std::string& path, Db& db, std::string& err) {
    std::ifstream f(path, std::ios::binary);
    if (!f) { err = "can't read " + path; return false; }
    std::string line, lib; size_t ln = 0;
    while (std::getline(f, line)) {
        ++ln; if (line.empty() || line[0] == '#') continue;
        auto c = Split(line, '\t');
        if (c[0] == "lib" && c.size() >= 2) { lib = c[1]; if (db.lib.empty()) db.lib = lib; continue; }
        if (c[0] == "meta" && c.size() >= 3) { db.meta[c[1]] = c[2]; continue; }
        if (c[0] != "F" || c.size() < 5) continue;
        Sig s; s.name = Unesc(c[1]); s.lib = lib;
        if (!Unhex(c[3], s.bytes) || s.bytes.size() != strtoul(c[2].c_str(), nullptr, 10)) { err = path + ":" + std::to_string(ln) + ": bad pattern"; return false; }
        if (!c[4].empty()) for (auto& rs : Split(c[4], ';')) {
            auto p = Split(rs, ','); if (p.size() < 5) { err = path + ":" + std::to_string(ln) + ": bad ref"; return false; }
            Ref r; r.off = (uint32_t)strtoul(p[0].c_str(), nullptr, 16); r.size = (uint8_t)atoi(p[1].c_str());
            r.kind = (uint8_t)atoi(p[2].c_str()); r.enc = (uint8_t)atoi(p[3].c_str()); r.k = (uint8_t)atoi(p[4].c_str());
            if (p.size() >= 6) { if (r.kind == RK_DATA) Unhex(p[5], r.data); else r.name = Unesc(p[5]); }
            s.refs.push_back(std::move(r));
        }
        db.Add(std::move(s));
    }
    return true;
}

// ---- COFF objects ---------------------------------------------------------------
namespace {
template <class T> T Rd(const uint8_t* p) { T v; memcpy(&v, p, sizeof v); return v; }

struct CSec { std::string name; uint32_t rawSize = 0, rawPtr = 0, relPtr = 0, nRel = 0, ch = 0; };
struct CSym { std::string name; uint32_t value = 0; int32_t sec = 0; uint16_t type = 0; uint8_t cls = 0, naux = 0; bool aux = false; };
struct CRel { uint32_t va, sym; uint16_t type; };

struct Coff {
    const uint8_t* d = nullptr; size_t n = 0;
    std::vector<CSec> secs; std::vector<CSym> syms;
    bool Parse(const uint8_t* data, size_t size, bool big) {
        d = data; n = size;
        uint32_t nsec, symPtr, nsym, hdr; size_t symSz;
        if (big) { if (n < 56) return false; nsec = Rd<uint32_t>(d + 44); symPtr = Rd<uint32_t>(d + 48); nsym = Rd<uint32_t>(d + 52); hdr = 56; symSz = 20; }
        else { if (n < 20) return false; nsec = Rd<uint16_t>(d + 2); symPtr = Rd<uint32_t>(d + 8); nsym = Rd<uint32_t>(d + 12); hdr = 20 + Rd<uint16_t>(d + 16); symSz = 18; }
        if ((uint64_t)hdr + (uint64_t)nsec * 40 > n || (uint64_t)symPtr + (uint64_t)nsym * symSz > n) return false;
        const uint8_t* strtab = d + symPtr + (size_t)nsym * symSz; size_t strMax = n - (strtab - d);
        auto nm = [&](const uint8_t* p) -> std::string {
            if (Rd<uint32_t>(p) == 0) { uint32_t o = Rd<uint32_t>(p + 4); if (o >= strMax) return ""; return std::string((const char*)strtab + o, strnlen((const char*)strtab + o, strMax - o)); }
            return std::string((const char*)p, strnlen((const char*)p, 8)); };
        for (uint32_t i = 0; i < nsec; ++i) { const uint8_t* s = d + hdr + i * 40; CSec c;
            c.name = std::string((const char*)s, strnlen((const char*)s, 8));
            c.rawSize = Rd<uint32_t>(s + 16); c.rawPtr = Rd<uint32_t>(s + 20); c.relPtr = Rd<uint32_t>(s + 24);
            c.nRel = Rd<uint16_t>(s + 32); c.ch = Rd<uint32_t>(s + 36);
            if ((c.ch & 0x01000000u) && c.nRel == 0xFFFF && c.relPtr + 10 <= n) c.nRel = Rd<uint32_t>(d + c.relPtr);   // NRELOC_OVFL
            if ((uint64_t)c.rawPtr + c.rawSize > n) c.rawSize = 0;
            if ((uint64_t)c.relPtr + (uint64_t)c.nRel * 10 > n) c.nRel = 0;
            secs.push_back(c); }
        syms.resize(nsym);
        for (uint32_t i = 0; i < nsym; ++i) { const uint8_t* p = d + symPtr + (size_t)i * symSz; CSym& y = syms[i];
            y.name = nm(p); y.value = Rd<uint32_t>(p + 8);
            if (big) { y.sec = Rd<int32_t>(p + 12); y.type = Rd<uint16_t>(p + 16); y.cls = p[18]; y.naux = p[19]; }
            else { y.sec = Rd<int16_t>(p + 12); y.type = Rd<uint16_t>(p + 14); y.cls = p[16]; y.naux = p[17]; }
            for (uint32_t a = 0; a < y.naux && i + 1 < nsym; ++a) { ++i; syms[i].aux = true; syms[i].sec = 0; }
        }
        return true;
    }
    std::vector<CRel> Relocs(const CSec& s) const {
        std::vector<CRel> v; const uint8_t* p = d + s.relPtr; uint32_t cnt = s.nRel, start = 0;
        if ((s.ch & 0x01000000u) && cnt > 0) start = 1;
        for (uint32_t i = start; i < cnt; ++i) v.push_back({ Rd<uint32_t>(p + i * 10), Rd<uint32_t>(p + i * 10 + 4), Rd<uint16_t>(p + i * 10 + 8) });
        std::sort(v.begin(), v.end(), [](const CRel& a, const CRel& b) { return a.va < b.va; });
        return v;
    }
};

const uint8_t kBigObjClsid[16] = { 0xC7, 0xA1, 0xBA, 0xD1, 0xEE, 0xBA, 0xA9, 0x4B, 0xAF, 0x20, 0xFA, 0xF6, 0x6A, 0xA4, 0xDC, 0xB8 };

uint8_t RelSize(uint16_t t) {
    switch (t) { case 1: return 8; case 2: case 3: case 4: case 5: case 6: case 7: case 8: case 9: case 0xB: case 0xD: case 0xE: case 0x10: return 4;
                 case 0xA: return 2; case 0xC: return 1; default: return 0; }
}

bool IsCodeSec(const CSec& s) { return (s.ch & 0x20) != 0; }
bool IsRoData(const CSec& s) { return (s.ch & 0x40) && !(s.ch & 0x80000000u) && !(s.ch & 0x20) && s.rawSize > 0; }

// Function bytes of every code section of one object.
void FunctionsOf(const Coff& c, Db& db, GenStats& st, size_t minLen) {
    for (size_t si = 0; si < c.secs.size(); ++si) {
        const CSec& S = c.secs[si];
        if (!IsCodeSec(S) || S.rawSize == 0) continue;
        // function symbols in this section: type 0x20 first; else (assembler objects) externals
        std::map<uint32_t, const CSym*> at; bool anyTyped = false;
        for (auto& y : c.syms) if (!y.aux && y.sec == (int32_t)si + 1 && y.type == 0x20 && !y.name.empty() && y.name[0] != '$' && y.name[0] != '.') anyTyped = true;
        for (auto& y : c.syms) {
            if (y.aux || y.sec != (int32_t)si + 1 || y.name.empty() || y.name[0] == '$' || y.name[0] == '.') continue;
            if (anyTyped ? y.type != 0x20 : y.cls != 2) continue;
            if (y.cls != 2 && y.cls != 3) continue;
            auto it = at.find(y.value);
            if (it == at.end()) at[y.value] = &y;
            else { const CSym* o = it->second;   // aliases: prefer external, then the shorter name
                   if ((y.cls == 2 && o->cls != 2) || (y.cls == o->cls && y.name.size() < o->name.size())) it->second = &y; }
        }
        if (at.empty()) continue;
        std::vector<CRel> rels = c.Relocs(S);
        const uint8_t* raw = c.d + S.rawPtr;
        for (auto it = at.begin(); it != at.end(); ++it) {
            uint32_t b = it->first, e = std::next(it) == at.end() ? S.rawSize : std::next(it)->first;
            if (b >= S.rawSize || e > S.rawSize || e <= b) continue;
            while (e > b && raw[e - 1] == 0xCC) --e;
            ++st.functions;
            if (e - b < minLen) { ++st.tooSmall; continue; }
            Sig s; s.name = it->second->name; s.lib = db.lib; s.bytes.assign(raw + b, raw + e);
            for (auto& r : rels) {
                if (r.va < b || r.va >= e) continue;
                uint8_t sz = RelSize(r.type); if (!sz) continue;
                Ref ref; ref.off = r.va - b; ref.size = (uint8_t)std::min<uint32_t>(sz, e - r.va);
                if (r.type >= 4 && r.type <= 9) { ref.enc = RE_REL32; ref.k = (uint8_t)(r.type - 4); }
                else if (r.type == 1) ref.enc = RE_ABS64; else if (r.type == 3) ref.enc = RE_RVA32; else ref.enc = RE_OTHER;
                if (r.sym < c.syms.size() && ref.enc != RE_OTHER && ref.size == sz) {
                    const CSym& T = c.syms[r.sym];
                    int64_t A = sz == 8 ? Rd<int64_t>(raw + r.va) : (int64_t)Rd<int32_t>(raw + r.va);
                    if (T.name.compare(0, 6, "__imp_") == 0) { ref.kind = RK_IMPORT; ref.name = T.name.substr(6); }
                    else if (T.sec > 0 && (size_t)T.sec <= c.secs.size()) {
                        const CSec& TS = c.secs[T.sec - 1];
                        if (IsCodeSec(TS)) { if (!T.name.empty() && T.name[0] != '.' && T.name[0] != '$' && A == 0) { ref.kind = RK_FUNC; ref.name = T.name; } }
                        else if (IsRoData(TS)) {
                            int64_t off = (int64_t)T.value + A;
                            if (off >= 0 && off < TS.rawSize) {
                                uint32_t lim = (uint32_t)std::min<int64_t>(24, TS.rawSize - off);
                                for (auto& tr : c.Relocs(TS)) if (tr.va + 8 > (uint64_t)off && tr.va < off + lim) lim = tr.va > off ? (uint32_t)(tr.va - off) : 0;
                                if (lim >= 4) { ref.kind = RK_DATA; ref.data.assign(c.d + TS.rawPtr + off, c.d + TS.rawPtr + off + lim); }
                            }
                        }
                    } else if (T.sec == 0 && T.cls == 2 && ref.enc == RE_REL32 && ref.k == 0 && A == 0 && ref.off >= 1) {
                        uint8_t op = raw[r.va - 1];
                        if (op == 0xE8 || op == 0xE9) { ref.kind = RK_FUNC; ref.name = T.name; }   // call/jmp to an external function
                    }
                }
                s.refs.push_back(std::move(ref));
            }
            db.Add(std::move(s));
            ++st.kept;
        }
    }
}
} // namespace

static void ObjectMember(const uint8_t* p, size_t n, Db& db, GenStats& st, size_t minLen) {
    if (n < 20) { ++st.otherObjs; return; }
    uint16_t s1 = Rd<uint16_t>(p), s2 = Rd<uint16_t>(p + 2);
    Coff c;
    if (s1 == 0 && s2 == 0xFFFF) {
        uint16_t ver = Rd<uint16_t>(p + 4);
        if (ver == 0) { ++st.importObjs; return; }                       // short import record
        if (n >= 56 && ver >= 2 && memcmp(p + 12, kBigObjClsid, 16) == 0) {
            if (Rd<uint16_t>(p + 6) != 0x8664 || !c.Parse(p, n, true)) { ++st.otherObjs; return; }
            ++st.bigObjs; FunctionsOf(c, db, st, minLen); return; }
        ++st.ltcgObjs; return;                                           // /GL IL object: no machine code
    }
    if ((s1 != 0x8664 && s1 != 0) || !c.Parse(p, n, false)) { ++st.otherObjs; return; }   // 0 = machine-independent object
    ++st.coffObjs; FunctionsOf(c, db, st, minLen);
}

bool GenFromArchive(const std::string& path, Db& db, GenStats& st, std::string& err, size_t minLen) {
    std::ifstream f(path, std::ios::binary);
    if (!f) { err = "can't read " + path; return false; }
    std::vector<uint8_t> buf((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    size_t before = db.sigs.size();
    if (buf.size() >= 8 && memcmp(buf.data(), "!<arch>\n", 8) == 0) {
        size_t p = 8;
        while (p + 60 <= buf.size()) {
            const char* h = (const char*)buf.data() + p;
            std::string name(h, 16), szs(h + 48, 10);
            size_t sz = strtoull(szs.c_str(), nullptr, 10), body = p + 60;
            if (body + sz > buf.size()) break;
            ++st.members;
            bool special = name.compare(0, 2, "/ ") == 0 || name.compare(0, 3, "// ") == 0 || name.compare(0, 16, "/               ") == 0 ||
                           name.compare(0, 16, "//              ") == 0 || name.compare(0, 11, "/<ECSYMBOLS") == 0;
            if (!special) ObjectMember(buf.data() + body, sz, db, st, minLen);
            p = body + sz + (sz & 1);
        }
    } else ObjectMember(buf.data(), buf.size(), db, st, minLen);
    // identical (name, bytes) twice in one set (the same object in two archives) -> once
    std::set<std::pair<std::string, uint64_t>> seen;
    for (size_t i = 0; i < before; ++i) seen.insert({ db.sigs[i].name, db.sigs[i].hash ^ db.sigs[i].bytes.size() });
    std::vector<Sig> keep(std::make_move_iterator(db.sigs.begin() + before), std::make_move_iterator(db.sigs.end()));
    db.sigs.resize(before);
    for (auto& s : keep) { if (!seen.insert({ s.name, s.hash ^ s.bytes.size() }).second) { ++st.dupSame; --st.kept; continue; } db.sigs.push_back(std::move(s)); }
    return true;
}

// ---- PE image -------------------------------------------------------------------
bool Image::Load(const std::string& path, std::string& err) {
    std::ifstream f(path, std::ios::binary);
    if (!f) { err = "can't read " + path; return false; }
    std::vector<uint8_t> file((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    if (file.size() < 0x200 || file[0] != 'M' || file[1] != 'Z') { err = "not a PE file: " + path; return false; }
    uint32_t pe = Rd<uint32_t>(&file[0x3C]);
    if ((uint64_t)pe + 24 + 240 > file.size() || memcmp(&file[pe], "PE\0\0", 4) != 0) { err = "bad PE header"; return false; }
    uint16_t nsec = Rd<uint16_t>(&file[pe + 6]), optSz = Rd<uint16_t>(&file[pe + 20]);
    const uint8_t* opt = &file[pe + 24];
    if (Rd<uint16_t>(opt) != 0x20B) { err = "not PE32+ (x64)"; return false; }
    base = Rd<uint64_t>(opt + 24);
    uint32_t sizeOfImage = Rd<uint32_t>(opt + 56), sizeOfHdr = Rd<uint32_t>(opt + 60), nDirs = Rd<uint32_t>(opt + 108);
    if (sizeOfImage > (1u << 31)) { err = "SizeOfImage too large"; return false; }
    img.assign(sizeOfImage, 0);
    memcpy(img.data(), file.data(), std::min<size_t>({ (size_t)sizeOfHdr, file.size(), img.size() }));
    const uint8_t* sh = opt + optSz;
    for (uint16_t i = 0; i < nsec; ++i, sh += 40) {
        if ((size_t)(sh - file.data()) + 40 > file.size()) break;
        Sec s; s.name = std::string((const char*)sh, strnlen((const char*)sh, 8));
        s.vs = Rd<uint32_t>(sh + 8); s.va = Rd<uint32_t>(sh + 12); s.ch = Rd<uint32_t>(sh + 36);
        uint32_t rs = Rd<uint32_t>(sh + 16), rp = Rd<uint32_t>(sh + 20);
        size_t n = std::min<size_t>(rs, s.vs ? s.vs : rs);
        if (rp < file.size() && s.va < img.size()) memcpy(&img[s.va], &file[rp], std::min({ n, file.size() - rp, img.size() - s.va }));
        if (!s.vs) s.vs = rs;
        secs.push_back(s);
    }
    auto dir = [&](int k, uint32_t& va, uint32_t& sz) { va = sz = 0; if ((uint32_t)k < nDirs) { va = Rd<uint32_t>(opt + 112 + 8 * k); sz = Rd<uint32_t>(opt + 116 + 8 * k); } };
    uint32_t iva, isz; dir(1, iva, isz);
    for (uint32_t d = iva; iva && In(d, 20); d += 20) {                     // import descriptors
        uint32_t ilt = Rd<uint32_t>(&img[d]), name = Rd<uint32_t>(&img[d + 12]), iatv = Rd<uint32_t>(&img[d + 16]);
        if (!name && !iatv) break;
        uint32_t look = ilt ? ilt : iatv;
        for (uint32_t k = 0; In(look + 8 * k, 8); ++k) {
            uint64_t e = Rd<uint64_t>(&img[look + 8 * k]); if (!e) break;
            std::string nm;
            if (e >> 63) nm = "#" + std::to_string(e & 0xFFFF);
            else if (In((uint32_t)e + 2, 1)) nm = std::string((const char*)&img[(uint32_t)e + 2], strnlen((const char*)&img[(uint32_t)e + 2], img.size() - (uint32_t)e - 2));
            iat[iatv + 8 * k] = nm;
        }
    }
    uint32_t rva_, rsz; dir(5, rva_, rsz);
    for (uint32_t p = rva_; rva_ && p + 8 <= rva_ + rsz && In(p, 8); ) {   // base relocations
        uint32_t page = Rd<uint32_t>(&img[p]), bs = Rd<uint32_t>(&img[p + 4]);
        if (bs < 8) break;
        for (uint32_t q = p + 8; q + 2 <= p + bs && In(q, 2); q += 2) { uint16_t e = Rd<uint16_t>(&img[q]); if ((e >> 12) == 10) relocs.push_back(page + (e & 0xFFF)); }
        p += bs;
    }
    std::sort(relocs.begin(), relocs.end());
    return true;
}

const Image::Sec* Image::SecOf(uint32_t rva) const {
    for (auto& s : secs) if (rva >= s.va && rva < s.va + s.vs) return &s;
    return nullptr;
}
bool Image::IsCode(uint32_t rva) const { auto s = SecOf(rva); return s && (s->ch & 0x20000000u); }
bool Image::IsReadOnly(uint32_t rva) const { auto s = SecOf(rva); return s && !(s->ch & 0x80000000u) && !(s->ch & 0x20000000u); }

// ---- matching -----------------------------------------------------------------
static bool IsFnStart(const std::vector<Fn>* fns, uint32_t rva) {
    if (!fns) return false;
    auto it = std::lower_bound(fns->begin(), fns->end(), rva, [](const Fn& f, uint32_t r) { return f.begin < r; });
    return it != fns->end() && it->begin == rva;
}

bool PatternAt(const Sig& s, const Image& im, uint32_t rva, const std::vector<Fn>* fns, bool exactEnd) {
    size_t n = s.bytes.size();
    if (!n || !im.In(rva, (uint32_t)n)) return false;
    const uint8_t* p = &im.img[rva];
    for (size_t i = 0; i < n; ++i) if (s.mask[i] && p[i] != s.bytes[i]) return false;
    if (!exactEnd) return true;
    uint32_t next = rva + (uint32_t)n;
    if (!im.In(next, 1)) return true;
    if (im.img[next] == 0xCC) return true;               // linker padding
    if (IsFnStart(fns, next)) return true;               // the next function starts right here
    return false;
}

static bool RefTarget(const Ref& r, const Image& im, uint32_t field, uint32_t& t) {
    if (!im.In(field, r.size)) return false;
    if (r.enc == RE_REL32 && r.size == 4) { int32_t d; memcpy(&d, &im.img[field], 4); t = (uint32_t)((int64_t)field + 4 + r.k + d); return true; }
    if (r.enc == RE_ABS64 && r.size == 8) { uint64_t v; memcpy(&v, &im.img[field], 8); if (v < im.base || v - im.base >= im.img.size()) return false; t = (uint32_t)(v - im.base); return true; }
    if (r.enc == RE_RVA32 && r.size == 4) { memcpy(&t, &im.img[field], 4); return t < im.img.size(); }
    return false;
}

struct Check { int verified = 0, soft = 0; bool hard = false; std::string ev; };

// Reference facts: an import or a constant that disagrees is a DIFFERENT function (hard);
// a callee whose own signature does not fit is weaker evidence (soft): that callee may
// differ between toolset versions while the caller did not.
static Check CheckRefs(const Db& db, const Sig& s, const Image& im, uint32_t rva, const std::vector<Fn>& fns) {
    Check c;
    for (auto& r : s.refs) {
        if (r.kind == RK_WILD) continue;
        uint32_t t = 0;
        if (!RefTarget(r, im, rva + r.off, t)) { if (r.enc != RE_OTHER) c.hard = true; continue; }
        if (r.kind == RK_IMPORT) {
            auto it = im.iat.find(t);
            if (it == im.iat.end() || it->second != r.name) { c.hard = true; c.ev = "import " + r.name + " differs"; return c; }
            ++c.verified;
        } else if (r.kind == RK_DATA) {
            if (!im.In(t, (uint32_t)r.data.size()) || memcmp(&im.img[t], r.data.data(), r.data.size()) != 0) { c.hard = true; c.ev = "constant differs"; return c; }
            ++c.verified;
        } else if (r.kind == RK_FUNC) {
            auto it = db.byName.find(r.name);
            if (it == db.byName.end()) continue;                   // callee not in the set: unverifiable
            bool ok = false;
            for (uint32_t id : it->second) if (PatternAt(db.sigs[id], im, t, &fns, true)) { ok = true; break; }
            if (ok) ++c.verified; else ++c.soft;
        }
    }
    return c;
}

MatchResult Match(const Db& db, const Image& im, const std::vector<Fn>& fns, const MatchOpts& o) {
    MatchResult R;
    struct Cand { uint32_t id; Check c; };
    std::vector<uint32_t> ids; std::vector<Cand> cands;
    for (const Fn& fn : fns) {
        uint32_t rva = fn.begin;
        if (!im.IsCode(rva) || !im.In(rva, 8)) continue;
        ++R.fnsScanned;
        ids.clear(); cands.clear();
        for (uint32_t L = 1; L <= 8; ++L) {
            auto it = db.byPrefix.find(PrefixKey(&im.img[rva], L));
            if (it != db.byPrefix.end()) ids.insert(ids.end(), it->second.begin(), it->second.end());
        }
        static const char* dbgEnv = getenv("REVERSEME_SIG_DEBUG");
        bool dbg = dbgEnv && strtoul(dbgEnv, nullptr, 16) == rva;
        if (dbg) fprintf(stderr, "[sig] +0x%X: %zu prefix candidate(s)\n", rva, ids.size());
        for (uint32_t id : ids) {
            const Sig& s = db.sigs[id];
            if (dbg) { Check c = CheckRefs(db, s, im, rva, fns); fprintf(stderr, "[sig]   %-60s %-22s len %zu pat %d end %d  hard %d soft %d ver %d %s\n", s.name.substr(0, 60).c_str(), s.lib.c_str(), s.bytes.size(),
                                 (int)PatternAt(s, im, rva, &fns, false), (int)PatternAt(s, im, rva, &fns, true), (int)c.hard, c.soft, c.verified, c.ev.c_str()); }
            if (s.bytes.size() < o.minLen) continue;
            if (!PatternAt(s, im, rva, &fns, o.exactEnd)) { if (o.exactEnd && PatternAt(s, im, rva, &fns, false)) ++R.endRejected; continue; }
            ++R.byteMatches;
            Check c = CheckRefs(db, s, im, rva, fns);
            if (c.hard) { ++R.refRejected; continue; }
            cands.push_back({ id, c });
        }
        if (cands.empty()) continue;
        auto distinct = [&]() { std::set<std::string> n; for (auto& c : cands) n.insert(db.sigs[c.id].name); return n; };
        if (distinct().size() > 1) {   // narrow: fewest callee disagreements, then most confirmed facts
            int ms = 1 << 30; for (auto& c : cands) ms = std::min(ms, c.c.soft);
            cands.erase(std::remove_if(cands.begin(), cands.end(), [&](const Cand& c) { return c.c.soft != ms; }), cands.end());
            int mv = -1; for (auto& c : cands) mv = std::max(mv, c.c.verified);
            cands.erase(std::remove_if(cands.begin(), cands.end(), [&](const Cand& c) { return c.c.verified != mv; }), cands.end());
        }
        auto names = distinct();
        if (names.size() > 1) { R.ambiguous.push_back({ rva, std::vector<std::string>(names.begin(), names.end()) }); continue; }
        const Cand* best = &cands[0];
        for (auto& c : cands) if (c.c.verified > best->c.verified || (c.c.verified == best->c.verified && db.sigs[c.id].concrete > db.sigs[best->id].concrete)) best = &c;
        const Sig& s = db.sigs[best->id];
        // Strength: concrete bytes, plus 8 per confirmed reference (an import name, a constant,
        // a callee that matches its own signature). A 7-byte `jmp [__imp_X]` wrapper scores 11
        // and stays unnamed: any function that tail-jumps to X looks exactly like it.
        if (s.concrete + 8u * (uint32_t)best->c.verified < o.minConcrete) { ++R.tooWeak; continue; }
        if (best->c.soft > 0 && best->c.verified == 0 && s.concrete < 2 * o.minConcrete) { ++R.tooWeak; continue; }
        Hit h; h.rva = rva; h.name = s.name; h.lib = s.lib; h.sigLen = (uint32_t)s.bytes.size(); h.concrete = s.concrete; h.verified = best->c.verified;
        char b[160]; snprintf(b, sizeof b, "%u-byte signature (%u concrete), %d reference(s) confirmed%s", h.sigLen, h.concrete, h.verified,
                              best->c.soft ? (", " + std::to_string(best->c.soft) + " callee(s) differ").c_str() : "");
        h.evidence = b;
        R.hits.push_back(std::move(h));
    }
    // A library function is linked once: a name that lands on several functions is a
    // generic body (getter, thunk) that happens to equal the library's -- name none of them.
    std::map<std::string, int> uses; for (auto& h : R.hits) ++uses[h.name];
    std::vector<Hit> keep;
    for (auto& h : R.hits) { if (uses[h.name] > 1) { ++R.multiSite; continue; } keep.push_back(std::move(h)); }
    R.hits.swap(keep);
    return R;
}

// ---- signatures from a named build --------------------------------------------------
// Relocated fields are found by decoding: rel32 branch targets, RIP-relative displacements,
// base-relocated absolute addresses, and 32-bit displacements that are image RVAs (MSVC's
// `[base + idx*4 + rva]` switch tables).
size_t GenFromImage(const Image& im, const std::vector<Fn>& fns, const std::map<uint32_t, std::string>& names,
                    const std::string& lib, Db& db, GenStats& st, size_t minLen) {
    csh h = 0; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) return 0;
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    cs_insn* insn = cs_malloc(h);
    size_t made = 0;
    for (const Fn& fn : fns) {
        auto nit = names.find(fn.begin); if (nit == names.end()) continue;
        ++st.functions;
        uint32_t b = fn.begin, e = fn.end;
        if (e <= b || !im.In(b, e - b)) continue;
        while (e > b && im.img[e - 1] == 0xCC) --e;
        if (e - b < minLen) { ++st.tooSmall; continue; }
        Sig s; s.name = nit->second; s.lib = lib; s.bytes.assign(im.img.begin() + b, im.img.begin() + e);
        std::vector<uint8_t> covered(e - b, 0);
        auto add = [&](Ref r) { if (r.off + r.size > e - b) return; for (uint32_t i = 0; i < r.size; ++i) if (covered[r.off + i]) return;
                                for (uint32_t i = 0; i < r.size; ++i) covered[r.off + i] = 1; s.refs.push_back(std::move(r)); };
        const uint8_t* code = &im.img[b]; size_t left = e - b; uint64_t addr = b;
        while (left && cs_disasm_iter(h, &code, &left, &addr, insn)) {
            uint32_t ia = (uint32_t)insn->address, end = ia + insn->size; const cs_x86& x = insn->detail->x86;
            if (x.encoding.imm_size == 4 && x.encoding.imm_offset && (cs_insn_group(h, insn, CS_GRP_JUMP) || cs_insn_group(h, insn, CS_GRP_CALL))) {
                Ref r; r.off = ia - b + x.encoding.imm_offset; r.size = 4; r.enc = RE_REL32; r.k = (uint8_t)(end - (ia + x.encoding.imm_offset + 4));
                uint32_t t = 0; RefTarget(r, im, b + r.off, t);
                if (t >= b && t < e) continue;                                  // intra-function branch: keep concrete
                auto cn = names.find(t); if (cn != names.end()) { r.kind = RK_FUNC; r.name = cn->second; }
                add(std::move(r)); continue;
            }
            for (uint8_t i = 0; i < x.op_count; ++i) {
                const cs_x86_op& op = x.operands[i]; if (op.type != X86_OP_MEM || !x.encoding.disp_offset || x.encoding.disp_size != 4) continue;
                Ref r; r.off = ia - b + x.encoding.disp_offset; r.size = 4;
                if (op.mem.base == X86_REG_RIP) {
                    r.enc = RE_REL32; r.k = (uint8_t)(end - (ia + x.encoding.disp_offset + 4));
                    uint32_t t = 0; RefTarget(r, im, b + r.off, t);
                    auto ii = im.iat.find(t); auto cn = names.find(t);
                    if (ii != im.iat.end()) { r.kind = RK_IMPORT; r.name = ii->second; }
                    else if (cn != names.end() && im.IsCode(t)) { r.kind = RK_FUNC; r.name = cn->second; }
                    else if (im.IsReadOnly(t) && im.In(t, 4)) {                 // a C string: its bytes up to the NUL
                        size_t n = 0; while (n < 24 && im.In(t + (uint32_t)n, 1) && im.img[t + n] >= 0x20 && im.img[t + n] < 0x7F) ++n;
                        if (n >= 4 && (n == 24 || (im.In(t + (uint32_t)n, 1) && im.img[t + n] == 0))) {
                            r.kind = RK_DATA; r.data.assign(im.img.begin() + t, im.img.begin() + t + std::min<size_t>(n + 1, 24)); }
                    }
                    add(std::move(r));
                } else if ((uint64_t)(uint32_t)x.disp >= 0x1000 && (uint64_t)(uint32_t)x.disp < im.img.size() && x.disp > 0) add(std::move(r));
                break;
            }
        }
        // base-relocated absolute addresses (mov r64, imm64 of a global, ...)
        for (auto it = std::lower_bound(im.relocs.begin(), im.relocs.end(), b); it != im.relocs.end() && *it < e; ++it) {
            Ref r; r.off = *it - b; r.size = 8; r.enc = RE_ABS64; add(std::move(r)); }
        db.Add(std::move(s)); ++st.kept; ++made;
    }
    cs_free(insn, 1); cs_close(&h);
    return made;
}

} // namespace libsig
