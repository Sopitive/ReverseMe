#pragma once
// ---------------------------------------------------------------------------
// live/ProfSymbols.h -- the profiler's shared symbolizer: turn a sampled address into a
// module!name label, with the two auto-features that make a game's frames readable with no flags:
//
//   * CONTENT AUTO-MATCH -- a loaded image whose own annotation store is empty, but whose on-disk
//     backing file is the same size and >=98.5% of its 64 KiB chunks identical to a module ReverseMe
//     already remembers (dllpaths.txt) whose store holds names, is treated as that module (its name +
//     on-disk path drive rmnames::For, which hashes the known path -> loads the right SHA-keyed store).
//     Bridges a game a loader maps under an internal name (VIctory's victory-image-<hash>.dll, a lightly
//     patched copy of game_scarlett_master.exe). --map LOADED=KNOWN is the manual override of this.
//
//   * AUTO-FIND PDBs -- a module's real function names (your own Rust/MSVC code) are read from its
//     .pdb, found next to the module (and on REVERSEME_PDB_PATH) and loaded ONLY when its GUID matches
//     the module's CodeView RSDS debug record, so a sibling build's .pdb is never applied wrongly.
//     --pdb MODULE=FILE is the manual override.
//
// Both the CLI `profile` verb (src/LiveLinux.cpp) and the live-server's in-process profiler
// (src/live/Server.cpp) build a profsym::Resolver so they symbolize identically.
// ---------------------------------------------------------------------------
#include <string>
#include <vector>
#include <map>
#include <set>
#include <functional>
#include <fstream>
#include <cstdint>
#include <cstring>
#include <algorithm>
#include <array>
#include <tuple>
#include <sys/stat.h>

#include "Profile.h"          // liveprof::FrameSym
#include "../Names.h"         // rmnames::For / Shown  (+ annot:: and rmstore:: transitively)
#include "../pdb/Pdb.h"       // rmpdb::Pdb
#include "../SymStore.h"      // symstore::FindPdb: PDBs of rebuilt modules

namespace profsym {

// A module as the symbolizer sees it: a name, its on-disk PE path, and its loaded [base,end).
struct Mod { std::string name, path; uint64_t base = 0, end = 0; };

inline std::string Lower(std::string s) { for (char& c : s) c = (char)tolower((unsigned char)c); return s; }

// ---- content fingerprint -------------------------------------------------------------------
struct FileFp { uint64_t size = 0; std::vector<uint64_t> chunks; bool ok = false; };

inline uint64_t Fnv1a(const unsigned char* p, size_t n) {
    uint64_t h = 1469598103934665603ull;
    for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 1099511628211ull; }
    return h;
}
// 64-bit FNV-1a per 64 KiB chunk + total size, cached by path (files run to hundreds of MB).
inline const FileFp& FpOf(const std::string& path) {
    static std::map<std::string, FileFp> cache;
    auto it = cache.find(path); if (it != cache.end()) return it->second;
    FileFp fp;
    std::ifstream f(path, std::ios::binary);
    if (f) {
        const size_t CH = 64 * 1024;
        std::vector<unsigned char> buf(CH);
        for (;;) {
            f.read((char*)buf.data(), (std::streamsize)CH);
            std::streamsize got = f.gcount();
            if (got <= 0) break;
            fp.size += (uint64_t)got;
            fp.chunks.push_back(Fnv1a(buf.data(), (size_t)got));
            if (got < (std::streamsize)CH) break;
        }
        fp.ok = true;
    }
    return cache.emplace(path, std::move(fp)).first->second;
}
inline uint64_t FileSize(const std::string& p) {
    struct stat st; return (::stat(p.c_str(), &st) == 0) ? (uint64_t)st.st_size : 0;
}
// "Same program, lightly patched": identical size and <= tol (1.5% of chunks, >=16) chunks differ.
inline bool ContentMatch(const std::string& a, const std::string& b) {
    const FileFp& fa = FpOf(a);
    const FileFp& fb = FpOf(b);
    if (!fa.ok || !fb.ok || fa.size == 0 || fa.size != fb.size) return false;
    if (fa.chunks.size() != fb.chunks.size()) return false;
    size_t diff = 0;
    for (size_t i = 0; i < fa.chunks.size(); ++i) if (fa.chunks[i] != fb.chunks[i]) ++diff;
    size_t tol = fa.chunks.size() / 64; if (tol < 16) tol = 16;
    return diff <= tol;
}

// ---- known modules (dllpaths.txt) and store presence ---------------------------------------
inline std::vector<std::pair<std::string, std::string>> DllPaths() {
    std::vector<std::pair<std::string, std::string>> out;
    std::ifstream f(rmstore::SubDir("dllpaths.txt"));
    std::string l;
    while (std::getline(f, l)) {
        while (!l.empty() && (l.back() == '\r' || l.back() == '\n')) l.pop_back();
        size_t tab = l.find('\t'); if (tab == std::string::npos) continue;
        std::string bn = l.substr(0, tab), full = l.substr(tab + 1);
        if (!bn.empty() && !full.empty()) out.push_back({ bn, full });
    }
    return out;
}
inline bool StoreHasNames(const std::string& path) {
    std::string sha = annot::Sha256File(path);
    if (sha.empty()) return false;
    return !annot::Load(sha).empty();
}

// ---- PE CodeView RSDS debug record (GUID + age + embedded pdb path) -------------------------
struct PeDbgId { uint8_t guid[16] = {0}; uint32_t age = 0; std::string pdbPath; bool ok = false; };

inline bool ReadAt(std::ifstream& f, uint64_t off, void* buf, size_t n) {
    f.clear(); f.seekg((std::streamoff)off); f.read((char*)buf, (std::streamsize)n);
    return (size_t)f.gcount() == n;
}
inline PeDbgId PeDebugId(const std::string& path) {
    PeDbgId id;
    std::ifstream f(path, std::ios::binary); if (!f) return id;
    auto r16 = [](const uint8_t* p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8); };
    auto r32 = [](const uint8_t* p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); };
    uint8_t dos[64]; if (!ReadAt(f, 0, dos, 64) || dos[0] != 'M' || dos[1] != 'Z') return id;
    uint32_t pe = r32(dos + 0x3C);
    uint8_t sig[4]; if (!ReadAt(f, pe, sig, 4) || memcmp(sig, "PE\0\0", 4)) return id;
    uint8_t coff[20]; if (!ReadAt(f, pe + 4, coff, 20)) return id;
    uint16_t nsec = (uint16_t)r16(coff + 2); uint16_t osz = (uint16_t)r16(coff + 16);
    if (osz < 0x60 || osz > 0x400) return id;
    std::vector<uint8_t> o(osz); if (!ReadAt(f, pe + 24, o.data(), osz)) return id;
    uint16_t magic = (uint16_t)r16(o.data()); bool is64 = magic == 0x20b;
    if (magic != 0x20b && magic != 0x10b) return id;
    size_t dd = is64 ? 112 : 96; if (dd + 8 * 6 + 8 > o.size()) return id;
    uint32_t ndirs = r32(&o[dd - 4]); if (ndirs <= 6) return id;
    uint32_t dbgRva = r32(&o[dd + 8 * 6]), dbgSz = r32(&o[dd + 8 * 6 + 4]);
    if (!dbgRva || !dbgSz) return id;
    struct Sec { uint32_t vsize, vaddr, rawsize, rawptr; };
    std::vector<Sec> secs;
    for (uint16_t i = 0; i < nsec && i < 96; ++i) {
        uint8_t s[40]; if (!ReadAt(f, pe + 24 + osz + 40ull * i, s, 40)) break;
        secs.push_back({ r32(s + 8), r32(s + 12), r32(s + 16), r32(s + 20) });
    }
    auto rvaToOff = [&](uint32_t rva) -> uint64_t {
        for (auto& s : secs) { uint32_t span = std::max(s.vsize, s.rawsize);
            if (rva >= s.vaddr && rva < s.vaddr + span) { uint32_t d = rva - s.vaddr; return d < s.rawsize ? (uint64_t)s.rawptr + d : 0; } }
        return rva < 0x400 ? rva : 0;
    };
    uint64_t dbgOff = rvaToOff(dbgRva); if (!dbgOff) return id;
    for (uint32_t i = 0; i * 28 + 28 <= dbgSz && i < 16; ++i) {
        uint8_t e[28]; if (!ReadAt(f, dbgOff + i * 28, e, 28)) break;
        if (r32(e + 12) != 2) continue;                          // IMAGE_DEBUG_TYPE_CODEVIEW
        uint32_t ptr = r32(e + 24);                              // PointerToRawData (file offset)
        uint8_t rsds[24]; if (!ReadAt(f, ptr, rsds, 24) || memcmp(rsds, "RSDS", 4)) continue;
        memcpy(id.guid, rsds + 4, 16); id.age = r32(rsds + 20);
        char pbuf[520] = {0};
        f.clear(); f.seekg((std::streamoff)(ptr + 24)); f.read(pbuf, sizeof pbuf - 1);
        id.pdbPath = pbuf; id.ok = true; return id;
    }
    return id;
}
inline std::vector<std::string> PdbSearchDirs() {
    std::vector<std::string> out;
    if (const char* e = getenv("REVERSEME_PDB_PATH"); e && *e) {
        std::string s = e, cur;
        for (char c : s) { if (c == ':') { if (!cur.empty()) out.push_back(cur); cur.clear(); } else cur += c; }
        if (!cur.empty()) out.push_back(cur);
    }
    return out;
}

// ---- native (ELF) code: Wine's Unix side, the GPU driver, libc -------------------------------
// A sample inside Unix-side code would otherwise be a bare address. Each executable file-backed mapping that
// is not a PE image gets its ELF FUNC symbols (.symtab, else .dynsym) so the frame reads libc.so.6!__futex_wait
// or libnvidia-glcore.so!<sym>, folded by symbol start; unexported code reads lib+0xOFF.
struct ElfSyms { std::vector<std::pair<uint64_t, uint64_t>> fn; std::vector<std::string> name; std::vector<std::pair<uint64_t, uint64_t>> loads; bool ok = false; };
//            fn = (vaddr, size) sorted, name parallel; loads = (p_offset - p_vaddr delta helpers: offset, vaddr) per PT_LOAD
inline const ElfSyms& ElfOf(const std::string& path) {
    static std::map<std::string, ElfSyms> cache;
    auto it = cache.find(path); if (it != cache.end()) return it->second;
    ElfSyms es;
    std::ifstream f(path, std::ios::binary);
    auto rd = [&](uint64_t off, void* b, size_t n) { return ReadAt(f, off, b, n); };
    uint8_t eh[64];
    if (f && rd(0, eh, 64) && !memcmp(eh, "\x7f" "ELF", 4) && eh[4] == 2) {
        auto u16 = [](const uint8_t* p) { uint16_t v; memcpy(&v, p, 2); return v; };
        auto u32 = [](const uint8_t* p) { uint32_t v; memcpy(&v, p, 4); return v; };
        auto u64 = [](const uint8_t* p) { uint64_t v; memcpy(&v, p, 8); return v; };
        uint64_t phoff = u64(eh + 0x20), shoff = u64(eh + 0x28);
        uint16_t phn = u16(eh + 0x38), shn = u16(eh + 0x3C);
        for (uint16_t i = 0; i < phn && i < 64; ++i) {
            uint8_t ph[56]; if (!rd(phoff + 56ull * i, ph, 56)) break;
            if (u32(ph) == 1) es.loads.push_back({ u64(ph + 8), u64(ph + 0x10) });   // PT_LOAD: (offset, vaddr)
        }
        std::vector<std::array<uint8_t, 64>> sh;
        for (uint16_t i = 0; i < shn && i < 512; ++i) { std::array<uint8_t, 64> h; if (!rd(shoff + 64ull * i, h.data(), 64)) break; sh.push_back(h); }
        auto pick = [&](uint32_t type) -> int { for (size_t i = 0; i < sh.size(); ++i) if (u32(sh[i].data() + 4) == type) return (int)i; return -1; };
        int si = pick(2); if (si < 0) si = pick(11);            // SHT_SYMTAB, else SHT_DYNSYM
        if (si >= 0) {
            const uint8_t* h = sh[si].data();
            uint64_t off = u64(h + 0x18), sz = u64(h + 0x20); uint32_t link = u32(h + 0x28);
            if (link < sh.size() && sz < (512ull << 20)) {
                const uint8_t* sth = sh[link].data();
                uint64_t soff = u64(sth + 0x18), ssz = u64(sth + 0x20);
                std::vector<uint8_t> syms(sz), strs(ssz < (256ull << 20) ? ssz : 0);
                if (rd(off, syms.data(), sz) && !strs.empty() && rd(soff, strs.data(), strs.size())) {
                    std::vector<std::tuple<uint64_t, uint64_t, uint32_t>> v;
                    for (uint64_t k = 0; k + 24 <= sz; k += 24) {
                        const uint8_t* e = &syms[k];
                        uint8_t t = e[4] & 0xF; uint64_t val = u64(e + 8), size = u64(e + 16); uint32_t nm = u32(e);
                        if ((t == 2 || t == 10) && val && nm < strs.size()) v.emplace_back(val, size, nm);
                    }
                    std::sort(v.begin(), v.end());
                    for (auto& [val, size, nm] : v) {
                        if (!es.fn.empty() && es.fn.back().first == val) continue;
                        es.fn.push_back({ val, size }); es.name.emplace_back((const char*)&strs[nm]);
                    }
                }
            }
        }
        es.ok = true;
    }
    return cache.emplace(path, std::move(es)).first->second;
}
struct NativeMod { std::string name, path; uint64_t lo = 0, hi = 0, off = 0; };
// Executable file-backed mappings of pid that are not PE images (ELF libraries / executables).
inline std::vector<NativeMod> NativeMods(int pid) {
    std::vector<NativeMod> out;
    std::ifstream f("/proc/" + std::to_string(pid) + "/maps");
    std::string l;
    while (std::getline(f, l)) {
        unsigned long long a, b, off; char perms[8] = {0}; char path[768] = {0};
        if (sscanf(l.c_str(), "%llx-%llx %7s %llx %*s %*d %767[^\n]", &a, &b, perms, &off, path) < 5) continue;
        if (perms[2] != 'x' || (path[0] != '/' && strcmp(path, "[vdso]") != 0)) continue;
        std::string p = path; size_t sp = p.find(" (deleted)"); if (sp != std::string::npos) p.erase(sp);
        size_t sl = p.find_last_of('/');
        out.push_back({ sl == std::string::npos ? p : p.substr(sl + 1), p, a, b, off });
    }
    return out;
}

// ---- the resolver --------------------------------------------------------------------------
struct Resolver {
    using Log = std::function<void(const std::string&)>;
    std::vector<Mod> mods;
    std::map<std::string, std::pair<std::string, std::string>> modEff;   // modLower -> (effName, effPath)
    std::map<std::string, std::map<uint32_t, std::string>> pdbNames;     // modLower -> rva -> name

    std::vector<NativeMod> natives;   // ELF code (fill with NativeMods(pid)); PE images in `mods` win
    const Mod* modOf(uint64_t a) const { for (auto& m : mods) if (a >= m.base && a < m.end) return &m; return nullptr; }

    // A native pc -> {symbol start (as a process address), "lib!sym" | "lib+0xOFF"}; false when not native code.
    bool nativeLabel(uint64_t pc, uint64_t& func, std::string& label) const {
        for (auto& n : natives) {
            if (pc < n.lo || pc >= n.hi) continue;
            uint64_t foff = pc - n.lo + n.off;
            const ElfSyms& es = ElfOf(n.path);
            uint64_t va = foff; bool haveVa = false;
            for (auto& [o, v] : es.loads) if (foff >= o) { va = foff - o + v; haveVa = true; }   // last PT_LOAD at/below
            if (haveVa && !es.fn.empty()) {
                auto it = std::upper_bound(es.fn.begin(), es.fn.end(), std::make_pair(va, (uint64_t)~0ull));
                if (it != es.fn.begin()) {
                    --it; size_t i = (size_t)(it - es.fn.begin());
                    if (va < it->first + (it->second ? it->second : 0x10000)) {
                        func = pc - (va - it->first); label = n.name + "!" + es.name[i]; return true;
                    }
                }
            }
            char hx[48]; snprintf(hx, sizeof hx, "+0x%llX", (unsigned long long)foff);
            func = 0; label = n.name + hx; return true;
        }
        return false;
    }

    // "0xADDR" | "MODULE+0xRVA" | "MODULE!name" (PDB names, then the name store / exports) -> a process address.
    bool resolveName(const std::string& expr, uint64_t& addr, std::string& err) const {
        if (expr.rfind("0x", 0) == 0 || expr.rfind("0X", 0) == 0) { addr = strtoull(expr.c_str(), nullptr, 16); return addr != 0; }
        size_t bang = expr.find('!'), plus = expr.find('+');
        std::string modName = expr.substr(0, bang != std::string::npos ? bang : plus);
        const Mod* m = nullptr;
        for (auto& x : mods) if (Lower(x.name) == Lower(modName)) { m = &x; break; }
        if (!m) for (auto& x : mods) { auto me = modEff.find(Lower(x.name)); if (me != modEff.end() && Lower(me->second.first) == Lower(modName)) { m = &x; break; } }
        if (!m) { err = "module '" + modName + "' is not loaded"; return false; }
        if (bang == std::string::npos && plus != std::string::npos) { addr = m->base + strtoull(expr.c_str() + plus + 1, nullptr, 16); return true; }
        if (bang == std::string::npos) { err = "expected MODULE!name, MODULE+0xRVA or 0xADDR"; return false; }
        std::string want = expr.substr(bang + 1), wl = Lower(want);
        auto pit = pdbNames.find(Lower(m->name));
        if (pit != pdbNames.end()) {
            std::vector<uint32_t> exact, sub;
            for (auto& [rva, nm] : pit->second) { std::string nl = Lower(nm); if (nl == wl) exact.push_back(rva); else if (nl.find(wl) != std::string::npos) sub.push_back(rva); }
            if (exact.size() == 1 || (exact.empty() && sub.size() == 1)) { addr = m->base + (exact.empty() ? sub[0] : exact[0]); return true; }
            if (exact.size() > 1 || sub.size() > 1) {
                err = "'" + want + "' is ambiguous in " + m->name + "'s PDB (" + std::to_string(exact.size() + sub.size()) + " matches), e.g.";
                int k = 0; for (auto& [rva, nm] : pit->second) { if (Lower(nm).find(wl) != std::string::npos) { err += " " + nm + ";"; if (++k == 4) break; } }
                return false;
            }
        }
        std::string effName = m->name, effPath = m->path;
        auto me = modEff.find(Lower(m->name)); if (me != modEff.end()) { effName = me->second.first; effPath = me->second.second; }
        const rmnames::Provider& p = rmnames::For(effName, effPath, m->base);
        auto bl = p.byLower.find(wl);
        if (bl != p.byLower.end() && !bl->second.empty()) { addr = m->base + bl->second[0]; return true; }
        err = "no function named '" + want + "' in " + m->name; return false;
    }

    // Build modEff (explicit --map + content auto-match) and pdbNames (explicit --pdb + auto-find).
    //   aliasMap : loadedLower -> known module name   (from --map)
    //   pdbMap   : (module, pdb file) pairs            (from --pdb)
    void build(const std::map<std::string, std::string>& aliasMap,
               const std::vector<std::pair<std::string, std::string>>& pdbMap,
               const Log& log = {}) {
        auto say = [&](const std::string& s) { if (log) log(s); };
        char tmp[600];

        // 1) explicit --pdb (takes precedence over everything for its module)
        for (auto& pr : pdbMap) {
            rmpdb::Pdb pb;
            if (!pb.load(pr.second)) { snprintf(tmp, sizeof tmp, "--pdb %s: %s", pr.second.c_str(), pb.err.c_str()); say(tmp); continue; }
            auto c = pb.collect(); auto& dst = pdbNames[Lower(pr.first)];
            for (auto& fn : c.funcs) if (!fn.name.empty() && fn.rva) dst[fn.rva] = fn.name;
            snprintf(tmp, sizeof tmp, "--pdb %s -> %zu functions for %s", pr.second.c_str(), dst.size(), pr.first.c_str()); say(tmp);
        }

        // 2) effective (name, path) per module: explicit --map, else content auto-match
        auto dllPaths = DllPaths();
        auto knownPathFor = [&](const std::string& name) -> std::string {
            std::string want = Lower(name);
            for (auto& pr : dllPaths) if (Lower(pr.first) == want) return pr.second;
            return std::string();
        };
        for (auto& m : mods) {
            std::string ml = Lower(m.name);
            auto a = aliasMap.find(ml);
            if (a != aliasMap.end()) {
                std::string kp = knownPathFor(a->second);
                modEff[ml] = { a->second, kp.empty() ? m.path : kp };
                if (kp.empty()) { snprintf(tmp, sizeof tmp, "--map %s=%s: no on-disk path known for %s; names may not resolve "
                                           "(run a reverseme verb on it once, or pass --dll, so its path is remembered)", m.name.c_str(), a->second.c_str(), a->second.c_str()); say(tmp); }
                else            { snprintf(tmp, sizeof tmp, "--map %s -> %s (%s)", m.name.c_str(), a->second.c_str(), kp.c_str()); say(tmp); }
                continue;
            }
            if (m.path.empty() || m.path[0] == '[') continue;
            uint64_t sz = FileSize(m.path); if (!sz) continue;
            for (auto& pr : dllPaths) {
                if (Lower(pr.first) == ml) continue;
                if (FileSize(pr.second) != sz) continue;              // cheap gate before hashing
                if (StoreHasNames(m.path)) break;                     // own store already names it
                if (!StoreHasNames(pr.second)) continue;
                if (ContentMatch(m.path, pr.second)) {
                    modEff[ml] = { pr.first, pr.second };
                    snprintf(tmp, sizeof tmp, "auto-match %s -> %s by content (same size, >=98.5%% chunks identical); names from its store", m.name.c_str(), pr.first.c_str()); say(tmp);
                    break;
                }
            }
        }

        // 3) auto-find a PDB for each module without an explicit --pdb, GUID-validated
        auto dirOf  = [](const std::string& p) -> std::string { size_t s = p.find_last_of("/\\"); return s == std::string::npos ? std::string(".") : p.substr(0, s); };
        auto baseOf = [](const std::string& p) -> std::string { size_t s = p.find_last_of("/\\"); return s == std::string::npos ? p : p.substr(s + 1); };
        auto stemOf = [](const std::string& n) -> std::string { size_t d = n.rfind('.'); return d == std::string::npos ? n : n.substr(0, d); };
        auto isFile = [](const std::string& p) { struct stat st; return ::stat(p.c_str(), &st) == 0 && S_ISREG(st.st_mode); };
        auto searchDirs = PdbSearchDirs();
        for (auto& m : mods) {
            std::string ml = Lower(m.name);
            if (pdbNames.count(ml)) continue;
            if (m.path.empty() || m.path[0] == '[') continue;
            PeDbgId dbg = PeDebugId(m.path);
            if (!dbg.ok) continue;
            std::string effName = m.name;
            auto me = modEff.find(ml); if (me != modEff.end()) effName = me->second.first;
            std::vector<std::string> cands;
            if (const std::string rec = safepath::Recorded(dbg.pdbPath); !rec.empty()) cands.push_back(rec);
            std::string pbase = dbg.pdbPath.empty() ? std::string() : baseOf(dbg.pdbPath);
            std::vector<std::string> dirs = { dirOf(m.path) };
            for (auto& d : searchDirs) dirs.push_back(d);
            for (auto& d : dirs) {
                if (!pbase.empty()) cands.push_back(d + "/" + pbase);
                cands.push_back(d + "/" + stemOf(effName) + ".pdb");
                cands.push_back(d + "/" + stemOf(m.name) + ".pdb");
            }
            { symstore::Rsds r; memcpy(r.guid, dbg.guid, 16); r.age = dbg.age; r.pdbPath = dbg.pdbPath; r.ok = true;
              cands.push_back(symstore::FindPdb(r)); }                // an archived build (`reverseme symstore add`)
            std::set<std::string> tried; bool warned = false;
            for (auto& c : cands) {
                if (c.empty() || !tried.insert(c).second || !isFile(c)) continue;
                rmpdb::Pdb pb; if (!pb.load(c)) continue;
                if (!pb.hasGuid || memcmp(pb.pdbGuid, dbg.guid, 16) != 0) {
                    if (!warned) { snprintf(tmp, sizeof tmp, "auto-pdb %s: %s is a different build (GUID mismatch), skipped", m.name.c_str(), c.c_str()); say(tmp); warned = true; }
                    continue;
                }
                auto col = pb.collect(); auto& dst = pdbNames[ml];
                for (auto& fn : col.funcs) if (!fn.name.empty() && fn.rva) dst[fn.rva] = fn.name;
                snprintf(tmp, sizeof tmp, "auto-pdb %s -> %s (%zu functions, GUID matched)", m.name.c_str(), c.c_str(), dst.size()); say(tmp);
                break;
            }
        }
    }

    // pc -> {func, module, "module!name" | "module+0xRVA" | "0xADDR"}. `module` is the frame's module
    // name (for display + the pdbNames/modEff key); `func` is the resolved function start (0 if none).
    liveprof::FrameSym label(uint64_t pc, uint64_t func, const std::string& module) const {
        liveprof::FrameSym fs; fs.func = func; fs.module = module;
        const std::string modLower = Lower(module);
        char hx[48];
        if (func) {
            const Mod* m = modOf(func);
            uint32_t rva = m ? (uint32_t)(func - m->base) : 0;
            std::string nm, disp = module;
            auto pit = pdbNames.find(modLower);                       // 1) PDB debug symbols win
            if (m && pit != pdbNames.end()) { auto n = pit->second.find(rva); if (n != pit->second.end()) nm = n->second; }
            if (nm.empty() && m) {                                    // 2) name store / exports, via effective (name,path)
                std::string effName = module, effPath = m->path;
                auto me = modEff.find(modLower);
                if (me != modEff.end()) { effName = me->second.first; effPath = me->second.second; disp = effName; }
                const rmnames::Provider& p = rmnames::For(effName, effPath, m->base);
                auto e = p.find(rva); if (e) nm = rmnames::Shown(*e);
            }
            if (nm.empty()) { snprintf(hx, sizeof hx, "sub_%llX", (unsigned long long)(m ? func - m->base : func)); nm = hx; }
            fs.label = (disp.empty() ? "" : disp + "!") + nm;
        } else if (const Mod* m0 = modOf(pc); !m0 && nativeLabel(pc, fs.func, fs.label)) {
            size_t b = fs.label.find_first_of("!+"); fs.module = fs.label.substr(0, b);
        } else if (const Mod* m = modOf(pc)) {
            snprintf(hx, sizeof hx, "+0x%llX", (unsigned long long)(pc - m->base));
            fs.label = m->name + hx;
        } else {
            snprintf(hx, sizeof hx, "0x%llX", (unsigned long long)pc);
            fs.label = hx;
        }
        return fs;
    }
};

} // namespace profsym
