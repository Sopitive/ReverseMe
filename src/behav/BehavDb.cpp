// behav/BehavDb.cpp -- the database file of `behaves` (Behav.h): little-endian, one program.
//
//   "RMBEHAVE" u32 version u32 functions | str module | str sha
//   function: u32 begin u32 end u64 code  u8 done u8 slow u8 bad  str name  u32 n, n * 5 bytes features (rising)  u32 n, n * u32 callees (rising)
//   str: u16 length, bytes
#include "behav/Behav.h"
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>

namespace bhv {
namespace {
constexpr char kMagic[] = "RMBEHAVE";
struct Out {
    std::string b;
    void n(uint64_t v, int bytes) { for (int i = 0; i < bytes; ++i) b += (char)(v >> (8 * i)); }
    void s(const std::string& x) { size_t k = std::min<size_t>(x.size(), 4096); n(k, 2); b.append(x, 0, k); }
};
struct In {
    const std::string& b; size_t at = 0; bool ok = true;
    uint64_t n(int bytes) { if (b.size() - at < (size_t)bytes) { ok = false; at = b.size(); return 0; } uint64_t v = 0; for (int i = 0; i < bytes; ++i) v |= (uint64_t)(uint8_t)b[at + i] << (8 * i); at += bytes; return v; }
    // names reach the screen and the store: no control characters
    std::string s() { size_t k = (size_t)n(2); if (k > 4096 || b.size() - at < k) { ok = false; return {}; } std::string x = b.substr(at, k); at += k; for (char& c : x) if ((uint8_t)c < 32 || c == 127) c = '_'; return x; }
    bool fits(uint64_t count, int bytes) { if (count > (b.size() - at) / (size_t)bytes) ok = false; return ok; }
};
}  // namespace

bool IsDatabase(const std::string& path) {
    char m[8] = {}; std::ifstream f(path, std::ios::binary); f.read(m, 8);
    return f.gcount() == 8 && memcmp(m, kMagic, 8) == 0;
}

bool Save(const std::string& path, const Program& p, std::string& err) {
    Out o; o.b.append(kMagic, 8); o.n(kPrintVersion, 4); o.n(p.fns.size(), 4); o.s(p.module); o.s(p.sha);
    for (size_t i = 0; i < p.fns.size(); ++i) {
        const Fn& f = p.fns[i]; const Print& x = p.prints[i];
        o.n(f.begin, 4); o.n(f.end, 4); o.n(x.code, 8); o.n(x.done, 1); o.n(x.slow, 1); o.n(x.bad, 1); o.s(f.name);
        o.n(x.f.size(), 4); for (uint64_t v : x.f) o.n(v, 5);
        o.n(x.calls.size(), 4); for (uint32_t c : x.calls) o.n(c, 4);
    }
    // whole or not at all: another run may be reading it
    std::string tmp = path + ".tmp"; std::error_code ec;
    { std::ofstream f(tmp, std::ios::binary | std::ios::trunc); f.write(o.b.data(), (std::streamsize)o.b.size()); f.close(); if (!f) { err = "cannot write " + tmp; std::filesystem::remove(tmp, ec); return false; } }
    (std::filesystem::rename)(tmp, path, ec);
    if (ec) { err = "cannot write " + path + ": " + ec.message(); return false; }
    return true;
}

bool Load(const std::string& path, Program& p, std::string& err) {
    std::ifstream f(path, std::ios::binary); if (!f) { err = "cannot open " + path; return false; }
    std::string b((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    if (b.size() < 16 || memcmp(b.data(), kMagic, 8)) { err = path + " is not a `behaves` database"; return false; }
    In in{ b, 8 }; uint32_t version = (uint32_t)in.n(4); uint64_t count = in.n(4);
    if (version != kPrintVersion) { err = path + " was made by another version of this command; make it again with `behaves index`"; return false; }
    p = {}; p.module = in.s(); p.sha = in.s();
    if (in.fits(count, 33)) { p.fns.reserve(count); p.prints.reserve(count); }
    for (uint64_t i = 0; in.ok && i < count; ++i) {
        Fn g; Print x; g.begin = x.rva = (uint32_t)in.n(4); g.end = (uint32_t)in.n(4); x.code = in.n(8); x.done = (uint8_t)in.n(1); x.slow = (uint8_t)in.n(1); x.bad = (uint8_t)in.n(1); g.name = in.s();
        if (g.end < g.begin || (i && g.begin <= p.fns.back().begin)) in.ok = false;
        x.size = g.end - g.begin;
        uint64_t n = in.n(4); if (in.fits(n, 5)) for (uint64_t k = 0; k < n; ++k) { uint64_t v = in.n(5); if (k && v <= x.f.back()) { in.ok = false; break; } x.f.push_back(v); }
        n = in.n(4); if (in.fits(n, 4)) for (uint64_t k = 0; k < n; ++k) { uint32_t c = (uint32_t)in.n(4); if (c >= count || (k && c <= x.calls.back())) { in.ok = false; break; } x.calls.push_back(c); }
        p.fns.push_back(std::move(g)); p.prints.push_back(std::move(x));
    }
    if (!in.ok || in.at != b.size()) { err = path + " is damaged"; p = {}; return false; }
    return true;
}
}  // namespace bhv
