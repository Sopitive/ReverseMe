#pragma once
// =============================================================================
// SymStore.h -- a local symbol store: keep every build's exe + pdb so a crash dump or a profile of an
// OLD build still symbolizes after the file at its recorded path has been rebuilt.
//
// The failure this exists for: a dump of victory.exe (TimeDateStamp 6B18A5D6) written at 18:37, analysed after
// an 18:55 rebuild overwrote target/.../release/victory.{exe,pdb}. Neither file matches any more, so neither
// the .pdata (unwinding) nor the PDB (names) can be trusted, and every tool, ReverseMe included, could only
// print victory.exe+0xC79FF7.
//
// Layout = Microsoft symsrv (so WinDbg / symchk / Sentry symbolicator read the same tree):
//   <store>/<file.exe>/<TIMEDATESTAMP %08X><SIZEOFIMAGE %X>/<file.exe>
//   <store>/<file.pdb>/<GUID %08X%04X%04X%02X*8><AGE %X>/<file.pdb>
// Store roots: $REVERSEME_SYMSTORE (':'-separated; the first is where `add` writes), else
// ~/.cache/reverseme/symstore. Copies are reflinks on btrfs/xfs (no extra space until the source changes),
// else plain copies.
// =============================================================================
#include <string>
#include <vector>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <functional>
#include <filesystem>
#include <fstream>
#include <algorithm>
#include "pdb/Msf.h"
#include "SafePath.h"
#ifdef __linux__
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <linux/fs.h>
#endif

namespace symstore {

struct Rsds { uint8_t guid[16] = {0}; uint32_t age = 0; std::string pdbPath; bool ok = false; };
struct PeId { uint32_t ts = 0, soi = 0; Rsds rsds; bool ok = false; };

// Read a PE's TimeDateStamp / SizeOfImage / CodeView RSDS through `rd(rva, dst, n)` (image layout: an RVA,
// not a file offset), so the same code serves a mapped file, dump memory, or a live process.
using ReadRva = std::function<bool(uint32_t rva, void* dst, size_t n)>;
inline PeId ParseImage(const ReadRva& rd) {
    PeId id; uint8_t h[0x400];
    if (!rd(0, h, sizeof h) || h[0] != 'M' || h[1] != 'Z') return id;
    uint32_t e; memcpy(&e, h + 0x3C, 4); if ((uint64_t)e + 24 + 0xF0 > sizeof h || memcmp(h + e, "PE\0\0", 4)) return id;
    memcpy(&id.ts, h + e + 8, 4); memcpy(&id.soi, h + e + 24 + 56, 4); id.ok = true;
    uint16_t magic; memcpy(&magic, h + e + 24, 2);
    size_t dd = e + 24 + (magic == 0x20B ? 112 : 96);
    if (dd + 7 * 8 > sizeof h) return id;
    uint32_t drva, dsz; memcpy(&drva, h + dd + 6 * 8, 4); memcpy(&dsz, h + dd + 6 * 8 + 4, 4);
    for (uint32_t i = 0; drva && i * 28 + 28 <= dsz && i < 16; ++i) {
        uint8_t ent[28]; if (!rd(drva + i * 28, ent, 28)) break;
        uint32_t type, size, rva; memcpy(&type, ent + 12, 4); memcpy(&size, ent + 16, 4); memcpy(&rva, ent + 20, 4);
        if (type != 2 || size < 24 || size > 4096 || !rva) continue;          // IMAGE_DEBUG_TYPE_CODEVIEW, mapped
        std::vector<uint8_t> cv(size); if (!rd(rva, cv.data(), size) || memcmp(cv.data(), "RSDS", 4)) continue;
        memcpy(id.rsds.guid, &cv[4], 16); memcpy(&id.rsds.age, &cv[20], 4);
        id.rsds.pdbPath.assign((const char*)&cv[24], strnlen((const char*)&cv[24], size - 24)); id.rsds.ok = true; break;
    }
    return id;
}
// A minidump MINIDUMP_MODULE CvRecord (when the writer filled it; Wine's leaves it empty).
inline bool ParseCvRecord(const uint8_t* p, size_t n, Rsds& r) {
    if (n < 25 || memcmp(p, "RSDS", 4)) return false;
    memcpy(r.guid, p + 4, 16); memcpy(&r.age, p + 20, 4);
    r.pdbPath.assign((const char*)p + 24, strnlen((const char*)p + 24, n - 24)); r.ok = true; return true;
}
// Same for a PE file on disk (file layout -> RVAs through the section table).
inline PeId ParseFile(const std::string& path) {
    std::ifstream f(path, std::ios::binary); if (!f) return {};
    std::vector<uint8_t> hdr(0x1000); f.read((char*)hdr.data(), hdr.size()); hdr.resize((size_t)f.gcount());
    if (hdr.size() < 0x200) return {};
    uint32_t e; memcpy(&e, &hdr[0x3C], 4); if ((uint64_t)e + 24 + 0xF0 > hdr.size()) return {};
    uint16_t ns, os; memcpy(&ns, &hdr[e + 6], 2); memcpy(&os, &hdr[e + 20], 2);
    struct S { uint32_t va, vs, rp, rs; }; std::vector<S> secs;
    for (int i = 0; i < ns; ++i) { size_t s = (size_t)e + 24 + os + i * 40; if (s + 40 > hdr.size()) break;
        S x; memcpy(&x.vs, &hdr[s + 8], 4); memcpy(&x.va, &hdr[s + 12], 4); memcpy(&x.rs, &hdr[s + 16], 4); memcpy(&x.rp, &hdr[s + 20], 4); secs.push_back(x); }
    return ParseImage([&](uint32_t rva, void* dst, size_t n) -> bool {
        uint64_t off = rva;
        if (rva >= 0x1000 || rva + n > hdr.size()) { bool hit = false;
            for (auto& s : secs) if (rva >= s.va && rva + n <= s.va + std::max(s.vs, s.rs)) { if (rva - s.va + n > s.rs) return false; off = (uint64_t)s.rp + (rva - s.va); hit = true; break; }
            if (!hit) return false; }
        f.clear(); f.seekg((std::streamoff)off); f.read((char*)dst, (std::streamsize)n); return (size_t)f.gcount() == n;
    });
}

inline std::string ExeKey(uint32_t ts, uint32_t soi) { char b[32]; snprintf(b, sizeof b, "%08X%X", ts, soi); return b; }
inline std::string GuidStr(const uint8_t g[16]) {
    uint32_t d1; uint16_t d2, d3; memcpy(&d1, g, 4); memcpy(&d2, g + 4, 2); memcpy(&d3, g + 6, 2);
    char b[40]; snprintf(b, sizeof b, "%08X%04X%04X", d1, d2, d3);
    std::string s = b; for (int i = 8; i < 16; ++i) { snprintf(b, sizeof b, "%02X", g[i]); s += b; } return s;
}
inline std::string PdbKey(const Rsds& r) { char b[16]; snprintf(b, sizeof b, "%X", r.age); return GuidStr(r.guid) + b; }
inline std::string BaseOf(const std::string& p) { size_t s = p.find_last_of("/\\"); return s == std::string::npos ? p : p.substr(s + 1); }
inline std::string Lc(std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s; }

inline std::vector<std::string> Roots() {
    std::vector<std::string> out;
    if (const char* e = getenv("REVERSEME_SYMSTORE"); e && *e) {
        std::string s = e, cur; for (char c : s) { if (c == ':') { if (!cur.empty()) out.push_back(cur); cur.clear(); } else cur += c; }
        if (!cur.empty()) out.push_back(cur);
    }
    if (out.empty()) { const char* h = getenv("HOME"); out.push_back(std::string(h ? h : ".") + "/.cache/reverseme/symstore"); }
    return out;
}
// <root>/<name>/<key>/<name>; directory names compared case-insensitively (symsrv trees copied off Windows).
inline std::string Lookup(const std::string& name, const std::string& key) {
    if (!safepath::IsPlainName(name)) return "";
    std::error_code ec;
    for (auto& r : Roots()) {
        std::string p = r + "/" + name + "/" + key + "/" + name;
        if (std::filesystem::is_regular_file(p, ec)) return p;
        std::string ln = Lc(name), lk = Lc(key);
        for (auto& e1 : std::filesystem::directory_iterator(r, ec)) { if (Lc(e1.path().filename().string()) != ln) continue;
            for (auto& e2 : std::filesystem::directory_iterator(e1.path(), ec)) { if (Lc(e2.path().filename().string()) != lk) continue;
                for (auto& e3 : std::filesystem::directory_iterator(e2.path(), ec)) if (Lc(e3.path().filename().string()) == ln && e3.is_regular_file(ec)) return e3.path().string(); } }
    }
    return "";
}
inline std::string FindExe(const std::string& name, uint32_t ts, uint32_t soi) { return Lookup(BaseOf(name), ExeKey(ts, soi)); }
inline std::string FindPdb(const Rsds& r) { return r.ok && !r.pdbPath.empty() ? Lookup(BaseOf(r.pdbPath), PdbKey(r)) : std::string(); }

// Reflink when the filesystem can (btrfs/xfs: shares extents, costs nothing until the source is rewritten), else copy.
inline bool CloneFile(const std::string& src, const std::string& dst, std::string& how) {
    std::error_code ec; std::filesystem::create_directories(std::filesystem::path(dst).parent_path(), ec);
    std::string tmp = dst + ".part";
#ifdef __linux__
    int in = ::open(src.c_str(), O_RDONLY | O_CLOEXEC);
    if (in >= 0) {
        int out = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (out >= 0) {
            bool ok = ::ioctl(out, FICLONE, in) == 0; ::close(out);
            if (ok) { ::close(in); std::filesystem::rename(tmp, dst, ec); how = "reflink"; return !ec; }
        }
        ::close(in);
    }
#endif
    std::filesystem::copy_file(src, tmp, std::filesystem::copy_options::overwrite_existing, ec);
    if (ec) { how = ec.message(); return false; }
    (std::filesystem::rename)(tmp, dst, ec); how = "copy"; return !ec;   // parens: dodge the win_posix rename() macro (3-arg fs overload)
}

// The PDB info stream's GUID (stream 1, +12) equals the exe's RSDS GUID only for the same link.
inline bool PdbGuidIs(const std::string& pdb, const uint8_t guid[16]) {
    rmpdb::Msf m; std::vector<uint8_t> s;
    return m.load(pdb) && m.read(1, s) && s.size() >= 28 && memcmp(&s[12], guid, 16) == 0;
}

// Add one PE (and its GUID-matched PDB: the RSDS path, else <dir>/<stem>.pdb) to the first store root.
inline int Add(const std::string& pe, std::string& report) {
    PeId id = ParseFile(pe);
    if (!id.ok) { report = pe + ": not a PE file"; return 1; }
    std::string root = Roots().front(), name = BaseOf(pe), how;
    std::string dst = root + "/" + name + "/" + ExeKey(id.ts, id.soi) + "/" + name;
    std::error_code ec;
    if (std::filesystem::is_regular_file(dst, ec)) report = "  " + name + "  " + ExeKey(id.ts, id.soi) + "  already stored\n";
    else if (CloneFile(pe, dst, how)) report = "  " + name + "  " + ExeKey(id.ts, id.soi) + "  stored (" + how + ")\n";
    else { report = "  " + name + ": " + how + "\n"; return 1; }
    if (!id.rsds.ok) { report += "  (no CodeView record: no PDB to store)\n"; return 0; }
    // Candidate PDBs, each verified by GUID (a stale pdb beside a fresh exe is the classic trap).
    std::vector<std::string> cands;
    std::string dir = std::filesystem::path(pe).parent_path().string(), pbase = BaseOf(id.rsds.pdbPath);
    if (!safepath::IsPlainName(pbase)) { report += "  the PDB name inside " + name + " is not a plain file name; no PDB stored\n"; return 0; }
    std::string rp = safepath::Recorded(id.rsds.pdbPath); for (auto& c : rp) if (c == '\\') c = '/';
    if (rp.size() > 2 && rp[1] == ':') rp = rp.substr(2);                    // Z:\home\... (Wine) -> /home/...
    cands.push_back(rp); cands.push_back(dir + "/" + pbase);
    { std::string st = name; size_t d = st.rfind('.'); if (d != std::string::npos) st = st.substr(0, d); cands.push_back(dir + "/" + st + ".pdb"); }
    for (auto& c : cands) {
        if (!std::filesystem::is_regular_file(c, ec)) continue;
        if (!PdbGuidIs(c, id.rsds.guid)) { report += "  " + c + ": different build (GUID mismatch), skipped\n"; continue; }
        std::string pdst = root + "/" + pbase + "/" + PdbKey(id.rsds) + "/" + pbase;
        if (std::filesystem::is_regular_file(pdst, ec)) { report += "  " + pbase + "  " + PdbKey(id.rsds) + "  already stored\n"; return 0; }
        if (CloneFile(c, pdst, how)) { report += "  " + pbase + "  " + PdbKey(id.rsds) + "  stored (" + how + ")\n"; return 0; }
        report += "  " + pbase + ": " + how + "\n"; return 1;
    }
    report += "  no matching PDB found (looked at the RSDS path " + id.rsds.pdbPath + " and beside the exe)\n";
    return 0;
}

} // namespace symstore
