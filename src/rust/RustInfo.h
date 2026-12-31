#pragma once
// rust/RustInfo.h -- Rust binaries: the compiler, the crates with their versions, and where in the source each panic is, read from
// what every Rust program carries even when stripped. Header-only; no Rust toolchain needed.
//
//   /rustc/<commit>/library/...   paths of the standard library: the commit names the compiler release (kReleases)
//   .../registry/src/<index>/<crate>-<version>/src/...   paths of the dependencies
//   core::panic::Location         { file: &str, line: u32, col: u32 } for every place that can panic, read-only data the code points at.
// The Locations are found by their shape (a pointer to text ending in .rs, its exact length, a plausible line and column), and the
// functions using one by the x64 `lea reg, [rip + x]` that hits it; function starts are from .pdata or .eh_frame_hdr.
#include "golang/GoPcln.h"
#include <map>
#include <set>

namespace rustinfo {

struct Release { uint64_t commit; const char* version; };      // the first 48 bits of the commit; versions without the "1."
inline const Release kReleases[] = {                           // tags of github.com/rust-lang/rust (`git ls-remote --tags`), December 2026
    {0xabe02cefd6cd,"31.0"}, {0xb6c32da9b048,"31.1"}, {0x9fda7c2237db,"32.0"}, {0x2aa4c46cfdd7,"33.0"}, {0x91856ed52c58,"34.0"},
    {0xfc50f328b035,"34.1"}, {0x6c2484dc3c53,"34.2"}, {0x3c235d560039,"35.0"}, {0xa53f9df32fbb,"36.0"}, {0xeae3437dfe99,"37.0"},
    {0x625451e376bb,"38.0"}, {0x4560ea788cb7,"39.0"}, {0x73528e339aae,"40.0"}, {0x5e1a799842ba,"41.0"}, {0xf3e1a954d2ea,"41.1"},
    {0xb8cedc00407a,"42.0"}, {0x4fb7144ed159,"43.0"}, {0x8d69840ab92e,"43.1"}, {0x49cae55760da,"44.0"}, {0xc7087fe00d2b,"44.1"},
    {0x5c1f21c3b822,"45.0"}, {0xc367798cfd38,"45.1"}, {0xd3fb005a39e6,"45.2"}, {0x04488afe3451,"46.0"}, {0x18bf6b4f01a6,"47.0"},
    {0x7eac88abb2e5,"48.0"}, {0xe1884a8e3c3e,"49.0"}, {0xcb75ad5db027,"50.0"}, {0x2fd73fabe469,"51.0"}, {0x88f19c6dab71,"52.0"},
    {0x9bc8c42bb2f1,"52.1"}, {0x53cb7b09b00c,"53.0"}, {0xa178d0322ce2,"54.0"}, {0xc8dfcfe046a7,"55.0"}, {0x09c42c45858d,"56.0"},
    {0x59eed8a2aac0,"56.1"}, {0xf1edd0429582,"57.0"}, {0x02072b482a8b,"58.0"}, {0xdb9d1b20bba1,"58.1"}, {0x9d1b2106e23b,"59.0"},
    {0x7737e0b5c410,"60.0"}, {0xfe5b13d681f2,"61.0"}, {0xa8314ef7d0ec,"62.0"}, {0xe092d0b6b43f,"62.1"}, {0x4b91a6ea7258,"63.0"},
    {0xa55dd71d5fb0,"64.0"}, {0x897e37553bba,"65.0"}, {0x69f9c33d71c8,"66.0"}, {0x90743e7298ac,"66.1"}, {0xfc594f156696,"67.0"},
    {0xd5a82bbd26e1,"67.1"}, {0x2c8cc343237b,"68.0"}, {0x8460ca823e83,"68.1"}, {0x9eb3afe9ebe9,"68.2"}, {0x84c898d65adf,"69.0"},
    {0x90c541806f23,"70.0"}, {0x8ede3aae28fe,"71.0"}, {0xeb26296b556c,"71.1"}, {0x5680fa18feaa,"72.0"}, {0xd5c2e9c342b3,"72.1"},
    {0xcc66ad468955,"73.0"}, {0x79e9716c9805,"74.0"}, {0xa28077b28a02,"74.1"}, {0x82e1608dfa6e,"75.0"}, {0x07dca489ac2d,"76.0"},
    {0xaedd173a2c08,"77.0"}, {0x7cf61ebde7b2,"77.1"}, {0x25ef9e3d85d9,"77.2"}, {0x9b00956e5600,"78.0"}, {0x129f3b9964af,"79.0"},
    {0x051478957371,"80.0"}, {0x3f5fd8dd4115,"80.1"}, {0xeeb90cda1969,"81.0"}, {0xf6e511eec734,"82.0"}, {0x90b35a6239c3,"83.0"},
    {0x9fc6b4312646,"84.0"}, {0xe71f9a9a98b0,"84.1"}, {0x4d91de4e4819,"85.0"}, {0x4eb161250e34,"85.1"}, {0x05f9846f893b,"86.0"},
    {0x17067e9ac6d7,"87.0"}, {0x6b00bc388019,"88.0"}, {0x29483883eed6,"89.0"}, {0x1159e78c4747,"90.0"}, {0xf8297e351a40,"91.0"},
    {0xed61e7d7e242,"91.1"}, {0xded5c06cf21d,"92.0"}, {0x254b59607d44,"93.0"}, {0x01f6ddf7588f,"93.1"}, {0x4a4ef493e3a1,"94.0"},
    {0xe408947bfd20,"94.1"}, {0x59807616e1fa,"95.0"}, {0xac68faa20c58,"96.0"}, {0x31fca3adb283,"96.1"}, {0x2d8144b78805,"97.0"},
    {0x8bab26f4f68e,"97.1"}, {0x88d9e12ae178,"98.0"}, {0x48a229ceaefd,"98.1"}, {0xb940084d7eb6,"99.0"}, {0x58cf8f9c35b3,"99.1"},
    {0x0ef1bc386059,"100.0"}, {0x20ddd01716a8,"100.1"}, {0x4fe83d837d4f,"101.0"},
};

struct Location { uint64_t va = 0; std::string file; uint32_t line = 0, col = 0; std::vector<uint64_t> users; };   // users: function starts
struct Crate { std::string name, version; size_t files = 0, locations = 0; };
struct Info {
    bool found = false, x64 = false; std::string commit, version, format; uint64_t imageBase = 0;
    std::vector<Location> locations; std::vector<Crate> crates; std::map<std::string, size_t> own;   // own: the program's source files -> locations
    size_t starts = 0;
};

namespace detail {
using gopcln::detail::Rd;

// "<crate>-<version>" as cargo names a downloaded crate's folder: the version starts at the last "-<digit>" with a dot after it
inline bool SplitCrate(const std::string& d, std::string& name, std::string& ver) {
    for (size_t i = d.find('-'); i != std::string::npos; i = d.find('-', i + 1)) {
        size_t e = i + 1; while (e < d.size() && isdigit((unsigned char)d[e])) ++e;
        if (i && e > i + 1 && e < d.size() && d[e] == '.') { name = d.substr(0, i); ver = d.substr(i + 1); return true; }
    }
    return false;
}

struct Path { enum Kind { Std, Crate, Own } kind = Own; std::string crate, version, shown; };
inline Path Classify(std::string p) {
    Path r; for (char& c : p) if (c == '\\') c = '/';
    size_t k = p.find("/rustc/"); if (k != std::string::npos) { size_t e = p.find('/', k + 7); r.kind = Path::Std; r.shown = e == std::string::npos ? p : p.substr(e + 1); return r; }
    auto folder = [&](size_t at) { size_t e = p.find('/', at); return e != std::string::npos && SplitCrate(p.substr(at, e - at), r.crate, r.version); };
    for (const char* mark : { "registry/src/", "/vendor/", "git/checkouts/" }) {
        k = p.find(mark); if (k == std::string::npos) continue;
        size_t at = k + strlen(mark); const bool git = mark[0] == 'g';
        if (mark[0] == 'r' && !folder(at)) { at = p.find('/', at); if (at == std::string::npos) continue; ++at; }   // the index's own folder comes first
        if (git) { size_t e = p.find('/', at), f = e == std::string::npos ? e : p.find('/', e + 1); if (f == std::string::npos) continue; r.crate = p.substr(at, e - at); size_t h = r.crate.rfind('-'); if (h != std::string::npos) r.crate.resize(h); r.version = "git " + p.substr(e + 1, f - e - 1); r.kind = Path::Crate; r.shown = r.crate + p.substr(f); return r; }
        if (!folder(at)) { size_t e = p.find('/', at); if (e == std::string::npos || mark[0] == 'r') continue; r.crate = p.substr(at, e - at); }
        r.kind = Path::Crate; r.shown = p.substr(at); return r;
    }
    for (const char* mark : { "library/std/", "library/core/", "library/alloc/", "library/panic_abort/", "library/panic_unwind/", "library/backtrace/", "library/test/", "library/portable-simd/", "library/stdarch/", "library/compiler-builtins/", "library/proc_macro/" }) if (p.compare(0, strlen(mark), mark) == 0) r.kind = Path::Std;
    r.shown = p; return r;
}

struct Image {
    const std::vector<uint8_t>& b; std::vector<gopcln::Seg> segs; std::vector<bool> exec; std::vector<uint64_t> starts; std::unordered_map<uint64_t, uint64_t> rela;
    uint64_t base = 0; bool pe = false, ok = false, x64 = false; int P = 8; std::string format;

    explicit Image(const std::vector<uint8_t>& bytes) : b(bytes) {
        ok = gopcln::detail::Segments(b, segs, base, pe); if (!ok) return;
        rela = gopcln::detail::Relative(b);
        if (pe) {
            format = "PE"; uint32_t h = (uint32_t)Rd(&b[0x3C], 4); x64 = Rd(&b[h + 4], 2) == 0x8664; const bool wide = Rd(&b[h + 24], 2) == 0x20B; P = wide ? 8 : 4;
            size_t sh = h + 24 + (size_t)Rd(&b[h + 20], 2); for (auto& s : segs) { bool x = false; for (int i = 0; i < (int)Rd(&b[h + 6], 2) && sh + 40 * (size_t)(i + 1) <= b.size(); ++i) if (base + Rd(&b[sh + 40 * i + 12], 4) == s.va) x = b[sh + 40 * i + 39] & 0x20; exec.push_back(x); }
            if (wide && h + 24 + 112 + 32 <= b.size()) { uint64_t va = base + Rd(&b[h + 24 + 112 + 24], 4), n = Rd(&b[h + 24 + 112 + 28], 4); if (const uint8_t* p = x64 ? at(va, n) : nullptr) for (uint64_t i = 0; i + 12 <= n; i += 12) starts.push_back(base + Rd(p + i, 4)); }
        } else if (b[0] == 0x7F) {
            format = "ELF"; const bool wide = b[4] == 2; P = wide ? 8 : 4; x64 = Rd(&b[18], 2) == 62; uint64_t ph = wide ? Rd(&b[0x20], 8) : Rd(&b[0x1C], 4), each = Rd(&b[wide ? 0x36 : 0x2A], 2), n = Rd(&b[wide ? 0x38 : 0x2C], 2);
            exec.assign(segs.size(), false);
            for (uint64_t i = 0; i < n && ph + (i + 1) * each <= b.size(); ++i) {
                const uint8_t* p = &b[ph + i * each]; uint64_t va = wide ? Rd(p + 16, 8) : Rd(p + 8, 4); uint32_t type = (uint32_t)Rd(p, 4), fl = (uint32_t)Rd(p + (wide ? 4 : 24), 4);
                if (type == 1 && (fl & 1)) for (size_t k = 0; k < segs.size(); ++k) if (segs[k].va == va) exec[k] = true;
                if (type != 0x6474E550) continue;               // PT_GNU_EH_FRAME: a sorted table of (function, unwind record), 32-bit offsets from its start
                const uint8_t* t = at(va, 12); if (!t || t[0] != 1 || t[2] != 3 || t[3] != 0x3B) continue;
                uint64_t c = Rd(t + 8, 4); if (const uint8_t* q = at(va + 12, c * 8)) for (uint64_t k = 0; k < c; ++k) starts.push_back(va + (int64_t)(int32_t)Rd(q + k * 8, 4));
            }
        } else { format = "Mach-O"; x64 = Rd(&b[4], 4) == 0x01000007; exec.assign(segs.size(), false); if (!segs.empty()) exec[0] = true; }
        std::sort(starts.begin(), starts.end());
    }
    const uint8_t* at(uint64_t va, uint64_t n) const { for (auto& s : segs) if (va >= s.va && va - s.va < s.size) return n <= s.size - (va - s.va) ? &b[s.off + (va - s.va)] : nullptr; return nullptr; }
};
} // namespace detail

inline Info Read(const std::vector<uint8_t>& b) {
    Info in; detail::Image m(b); if (!m.ok) return in;
    in.format = m.format; in.imageBase = m.base; in.x64 = m.x64; in.starts = m.starts.size();
    static const std::string mark = "/rustc/"; std::map<std::string, size_t> commits;
    for (auto i = b.begin(); (i = std::search(i, b.end(), mark.begin(), mark.end())) != b.end(); ++i) {
        if (b.end() - i < 48) break;
        std::string h(i + 7, i + 47); if (h.find_first_not_of("0123456789abcdef") == std::string::npos && (i[47] == '/' || i[47] == '\\')) ++commits[h];
    }
    size_t most = 0; for (auto& [h, n] : commits) if (n > most) { most = n; in.commit = h; }
    if (!in.commit.empty()) for (auto& r : kReleases) if (r.commit == strtoull(in.commit.substr(0, 12).c_str(), nullptr, 16)) in.version = std::string("1.") + r.version;
    if (in.version.empty()) {                                  // a distribution's compiler has no commit in its paths; an ELF file's .comment may name it
        static const std::string v = "rustc version "; auto i = std::search(b.begin(), b.end(), v.begin(), v.end());
        for (; b.end() - i > 24 && (isdigit(i[14]) || i[14] == '.'); ++i) in.version += (char)i[14];
    }

    // the Locations: pointer, length, line, column. Paths are not NUL-terminated (before 1.89), so the length is what ends them
    auto location = [&](uint64_t va, uint64_t ptr, const uint8_t* rest) {
        uint64_t n = detail::Rd(rest, m.P); uint32_t line = (uint32_t)detail::Rd(rest + m.P, 4), col = (uint32_t)detail::Rd(rest + m.P + 4, 4);
        if (n < 4 || n > 1024 || !line || line > 2000000 || !col || col > 100000) return;
        const uint8_t* t = m.at(ptr, n); if (t && !t[n - 1]) --n;                    // (counts a final NUL since then)
        if (!t || memcmp(t + n - 3, ".rs", 3) != 0) return;
        for (uint64_t i = 0; i < n; ++i) if (t[i] < 0x20 || t[i] == 0x7F) return;
        in.locations.push_back({ va, std::string((const char*)t, (size_t)n), line, col, {} });
    };
    const uint64_t P = (uint64_t)m.P;
    for (size_t k = 0; k < m.segs.size(); ++k) {
        auto& s = m.segs[k]; if (m.exec[k] && m.format != "Mach-O") continue;
        for (uint64_t va = (s.va + P - 1) / P * P; va + 2 * P + 8 <= s.va + s.size; va += P) {
            const uint8_t* p = &b[s.off + (va - s.va)]; uint64_t v = detail::Rd(p, m.P);
            if (!v && !m.rela.empty()) { auto i = m.rela.find(va); if (i != m.rela.end()) v = i->second; }
            if (v) location(va, v, p + P);
        }
    }
    // who points at them
    if (m.x64 && !in.locations.empty()) {
        std::unordered_map<uint64_t, size_t> at; uint64_t lo = ~0ull, hi = 0; for (size_t i = 0; i < in.locations.size(); ++i) { at[in.locations[i].va] = i; lo = std::min(lo, in.locations[i].va); hi = std::max(hi, in.locations[i].va); }
        for (size_t k = 0; k < m.segs.size(); ++k) if (m.exec[k]) {
            auto& s = m.segs[k]; const uint8_t* p = &b[s.off];
            for (uint64_t i = 0; i + 7 <= s.size; ++i) {
                if ((p[i] & 0xFB) != 0x48 || p[i + 1] != 0x8D || (p[i + 2] & 0xC7) != 5) continue;
                uint64_t t = s.va + i + 7 + (int64_t)(int32_t)detail::Rd(p + i + 3, 4); if (t < lo || t > hi) continue;
                auto f = at.find(t); if (f == at.end()) continue;
                auto u = std::upper_bound(m.starts.begin(), m.starts.end(), s.va + i); if (u == m.starts.begin()) continue;
                auto& us = in.locations[f->second].users; if (std::find(us.begin(), us.end(), u[-1]) == us.end()) us.push_back(u[-1]);
            }
        }
    }
    // crates: from the Locations and from any other path to their sources (a build without panic locations still names some)
    std::map<std::pair<std::string, std::string>, std::pair<std::set<std::string>, size_t>> crates;
    for (auto& l : in.locations) { auto p = detail::Classify(l.file); if (p.kind == detail::Path::Crate) { auto& c = crates[{ p.crate, p.version }]; c.first.insert(p.shown); ++c.second; } else if (p.kind == detail::Path::Own) ++in.own[p.shown]; }
    static const std::string reg = "registry"; auto isPath = [](uint8_t c) { return c > 0x20 && c < 0x7F && c != '"' && c != '\'' && c != ':' && c != ','; };
    for (auto i = b.begin(); (i = std::search(i, b.end(), reg.begin(), reg.end())) != b.end(); ++i) {
        auto e = i; while (e != b.end() && e - i < 300 && isPath(*e)) ++e;
        std::string t(i, e); size_t rs = t.find(".rs"); if (rs == std::string::npos) continue;
        auto p = detail::Classify(t.substr(0, rs + 3)); if (p.kind == detail::Path::Crate && !p.version.empty()) crates[{ p.crate, p.version }].first.insert(p.shown);
    }
    for (auto& [k, v] : crates) in.crates.push_back({ k.first, k.second, v.first.size(), v.second });
    in.found = !in.commit.empty() || !in.crates.empty() || in.locations.size() >= 3;
    return in;
}

} // namespace rustinfo
