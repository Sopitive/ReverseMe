#pragma once
// =============================================================================
// MiniDump.h -- portable Windows minidump (MDMP) reader + the `crash` / `analyze`
// / `dumpread` verbs, for builds without dbghelp/DbgEng (the Linux build).
//
// The Windows build parsed dumps with dbghelp's MiniDumpReadDumpStream and walked
// the stack with DbgEng. Neither exists on Linux, so this file reads the MDMP
// container directly (it is a documented, fixed little-endian layout) and unwinds
// x64 frames itself from the modules' .pdata/UNWIND_INFO -- read out of the dump's
// own memory when the dump captured the image, else from the module file on disk
// (located via the dump's recorded path, Proton/Wine drive mapping, the module
// profile, and the dump's directory; a file is only trusted when its PE
// TimeDateStamp + SizeOfImage match what the dump recorded).
//
// Streams read: SystemInfo, Exception (+ its context), ThreadList (+ contexts and
// stacks), ThreadNames, ModuleList (incl. VS_FIXEDFILEINFO), UnloadedModuleList,
// MemoryList, Memory64List, MiscInfo, CommentStreamA/W.
//
// Included by Cli.cpp inside its REVERSEME_HAVE_NATIVE block (uses TrimCopy,
// NormaliseHex, FindModulePath, JsonEsc). Not a standalone header.
// =============================================================================
#include <sys/mman.h>
#include "help/Help.h"   // UsageHint: usage errors exit 2 and point at `reverseme help <verb>`
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <filesystem>
#include <capstone/capstone.h>
#include <array>
#include <memory>
#include "pdb/PdbSym.h"  // rmpdb::Symbolizer: PDB names + inline frames + file:line for every frame
#include "SymStore.h"    // symstore::: old builds' exe + pdb, keyed like symsrv

namespace mdmp {

// ---- small helpers ------------------------------------------------------------
static std::string Utf16ToUtf8(const uint8_t* p, size_t bytes) {
    std::string o; size_t n = bytes / 2;
    for (size_t i = 0; i < n; ++i) {
        uint32_t c; uint16_t w; memcpy(&w, p + i * 2, 2); c = w;
        if (c >= 0xD800 && c < 0xDC00 && i + 1 < n) { uint16_t w2; memcpy(&w2, p + (i + 1) * 2, 2);
            if (w2 >= 0xDC00 && w2 < 0xE000) { c = 0x10000 + ((c - 0xD800) << 10) + (w2 - 0xDC00); ++i; } }
        if (c == 0) break;
        if (c < 0x80) o += (char)c;
        else if (c < 0x800) { o += (char)(0xC0 | (c >> 6)); o += (char)(0x80 | (c & 0x3F)); }
        else if (c < 0x10000) { o += (char)(0xE0 | (c >> 12)); o += (char)(0x80 | ((c >> 6) & 0x3F)); o += (char)(0x80 | (c & 0x3F)); }
        else { o += (char)(0xF0 | (c >> 18)); o += (char)(0x80 | ((c >> 12) & 0x3F)); o += (char)(0x80 | ((c >> 6) & 0x3F)); o += (char)(0x80 | (c & 0x3F)); }
    }
    return o;
}
static std::string Lc(std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s; }
static std::string BaseName(const std::string& p) { size_t s = p.find_last_of("\\/"); return s == std::string::npos ? p : p.substr(s + 1); }
static std::string H(uint64_t v) { char b[24]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return b; }

// Read-only mmap of a whole file (dumps are often 100+ MB; never copy them).
struct MappedFile {
    const uint8_t* p = nullptr; size_t n = 0;
    MappedFile() = default; MappedFile(const MappedFile&) = delete; MappedFile& operator=(const MappedFile&) = delete;
    ~MappedFile() { if (p) munmap((void*)p, n); }
    bool open(const std::string& path) {
        int fd = ::open(path.c_str(), O_RDONLY); if (fd < 0) return false;
        struct stat st{}; if (fstat(fd, &st) != 0 || st.st_size <= 0) { ::close(fd); return false; }
        void* m = mmap(nullptr, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0); ::close(fd);
        if (m == MAP_FAILED) return false; p = (const uint8_t*)m; n = (size_t)st.st_size; return true;
    }
};

// ---- the dump ---------------------------------------------------------------------
enum : uint32_t { kThreadList = 3, kModuleList = 4, kMemoryList = 5, kException = 6, kSystemInfo = 7, kMemory64List = 9,
                  kCommentA = 10, kCommentW = 11, kUnloadedModules = 14, kMiscInfo = 15, kThreadNames = 24 };

struct Context {                    // the AMD64 CONTEXT fields the report uses
    bool valid = false;
    uint64_t r[16]{};               // capstone-independent order: rax rcx rdx rbx rsp rbp rsi rdi r8..r15
    uint64_t rip = 0; uint32_t eflags = 0; uint16_t cs = 0, ss = 0, ds = 0, es = 0, fs = 0, gs = 0;
    uint64_t& rax() { return r[0]; } uint64_t& rsp() { return r[4]; }
};
enum { RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8, R9, R10, R11, R12, R13, R14, R15 };
static const char* kRegName[16] = { "RAX","RCX","RDX","RBX","RSP","RBP","RSI","RDI","R8","R9","R10","R11","R12","R13","R14","R15" };

struct Module {
    std::string name, path;         // basename / full recorded (Windows) path
    uint64_t base = 0; uint32_t size = 0, checksum = 0, timestamp = 0;
    uint32_t verMS = 0, verLS = 0; bool hasVer = false;
    // resolved on demand
    bool diskTried = false; std::string diskPath, diskNote; std::unique_ptr<MappedFile> disk;
    struct Sec { uint32_t va, vs, rp, rs, ch; };
    std::vector<Sec> diskSecs;
    bool pdataTried = false; std::string pdataFrom;
    std::vector<std::array<uint32_t, 3>> pdata;   // begin, end, unwind
    uint32_t cvSize = 0, cvRva = 0;               // MINIDUMP_MODULE CvRecord (RSDS) -- empty in Wine's dumps
    // symbols (resolved on demand): a PDB whose GUID matches this module's RSDS record
    bool symTried = false; std::shared_ptr<rmpdb::Symbolizer> sym; std::string symPath, symNote;
};
struct Unloaded { std::string name; uint64_t base; uint32_t size; };
struct Thread { uint32_t id = 0; uint64_t teb = 0, stackStart = 0; uint32_t stackSize = 0; Context ctx; std::string name; };

struct Dump {
    MappedFile f; std::string path;
    uint32_t flagsLo = 0; uint64_t flags = 0; uint32_t timestamp = 0;
    std::map<uint32_t, std::pair<uint32_t, uint32_t>> streams;   // type -> (rva, size) (first of each type)
    // system
    bool hasSys = false; uint16_t arch = 0; uint8_t nCpu = 0; uint32_t osMajor = 0, osMinor = 0, osBuild = 0; std::string csd;
    // exception
    bool hasExc = false; uint32_t excThread = 0, code = 0, excFlags = 0, nParams = 0; uint64_t excAddr = 0, params[15]{}; Context excCtx;
    // misc
    bool hasPid = false; uint32_t pid = 0, procCreate = 0;
    std::vector<Module> mods; std::vector<Unloaded> unloaded; std::vector<Thread> threads;
    struct Region { uint64_t va, foff, size; };
    std::vector<Region> regions;    // sorted by va
    std::string comment; bool memory64 = false;
    std::vector<std::string> driveRoots[26];   // drive letter -> candidate Linux roots (Proton/Wine/mounted NTFS)

    template <class T> bool at(uint64_t off, T& v) const { if (off + sizeof(T) > f.n) return false; memcpy(&v, f.p + off, sizeof(T)); return true; }
    bool stream(uint32_t t, uint32_t& rva, uint32_t& sz) const { auto it = streams.find(t); if (it == streams.end()) return false; rva = it->second.first; sz = it->second.second; return rva + (uint64_t)sz <= f.n; }
    std::string mdString(uint32_t rva) const { uint32_t len = 0; if (!at(rva, len) || rva + 4ull + len > f.n) return ""; return Utf16ToUtf8(f.p + rva + 4, len); }
    bool readCtx(uint32_t rva, uint32_t sz, Context& c) const {
        if (!rva || sz < 0x100 || rva + 0x100ull > f.n) return false;
        const uint8_t* p = f.p + rva;
        memcpy(&c.cs, p + 0x38, 2); memcpy(&c.ds, p + 0x3A, 2); memcpy(&c.es, p + 0x3C, 2); memcpy(&c.fs, p + 0x3E, 2);
        memcpy(&c.gs, p + 0x40, 2); memcpy(&c.ss, p + 0x42, 2); memcpy(&c.eflags, p + 0x44, 4);
        for (int i = 0; i < 16; ++i) memcpy(&c.r[i], p + 0x78 + i * 8, 8);
        memcpy(&c.rip, p + 0xF8, 8); c.valid = true; return true;
    }
    // memory
    bool read(uint64_t va, void* dst, size_t n) const {
        for (uint8_t* to = (uint8_t*)dst;;) {          // (a read may run over into the next region)
            // regions are sorted; find the last region starting <= va
            size_t lo = 0, hi = regions.size();
            while (lo < hi) { size_t m = (lo + hi) / 2; if (regions[m].va <= va) lo = m + 1; else hi = m; }
            if (!lo) return false;
            const Region& r = regions[lo - 1]; const uint64_t in = va - r.va;
            if (in >= r.size) return false;
            const uint64_t take = (std::min<uint64_t>)(n, r.size - in);
            if (r.foff > f.n || in > f.n - r.foff || take > f.n - r.foff - in) return false;      // (every sum of these may wrap in a damaged dump)
            memcpy(to, f.p + r.foff + in, (size_t)take);
            if (!(n -= (size_t)take)) return true;
            to += take; va += take;
        }
    }
    bool q(uint64_t va, uint64_t& v) const { return read(va, &v, 8); }
    const Module* modAt(uint64_t va) const { for (auto& m : mods) if (va >= m.base && va < m.base + m.size) return &m; return nullptr; }
    Module* modAtMut(uint64_t va) { for (auto& m : mods) if (va >= m.base && va < m.base + m.size) return &m; return nullptr; }
    std::string modOff(uint64_t va) const {
        if (!va) return "0x0";
        if (auto* m = modAt(va)) { char b[40]; snprintf(b, sizeof b, "+0x%llX", (unsigned long long)(va - m->base)); return m->name + b; }
        return H(va); }
    const Module* byName(const std::string& want) const { std::string w = Lc(want);
        for (auto& m : mods) { std::string n = Lc(m.name); if (n == w || n == w + ".dll" || n == w + ".exe") return &m; } return nullptr; }

    bool open(const std::string& p, std::string& err) {
        path = p;
        { std::error_code ec; if (std::filesystem::exists(p, ec) && std::filesystem::file_size(p, ec) == 0) { err = "dump file is empty (0 bytes; the writer died before flushing): " + p; return false; } }
        if (!f.open(p)) { err = "cannot open/map dump file: " + p; return false; }
        uint32_t sig = 0, ver = 0, nStreams = 0, dirRva = 0;
        if (!at(0, sig) || sig != 0x504D444D) { err = "Not a valid minidump file (bad signature)."; return false; }
        at(4, ver); at(8, nStreams); at(12, dirRva); at(20, timestamp); at(24, flags);
        if (nStreams > 4096) { err = "corrupt minidump (stream count)"; return false; }
        for (uint32_t i = 0; i < nStreams; ++i) { uint32_t t = 0, sz = 0, rva = 0; uint64_t o = dirRva + (uint64_t)i * 12;
            if (!at(o, t) || !at(o + 4, sz) || !at(o + 8, rva)) break; if (t && !streams.count(t)) streams[t] = { rva, sz }; }
        uint32_t rva, sz;
        if (stream(kSystemInfo, rva, sz) && sz >= 32) { hasSys = true; at(rva, arch); at(rva + 6, nCpu); at(rva + 8, osMajor); at(rva + 12, osMinor); at(rva + 16, osBuild);
            uint32_t csdRva = 0; if (at(rva + 24, csdRva) && csdRva) csd = mdString(csdRva); }
        if (stream(kModuleList, rva, sz) && sz >= 4) { uint32_t n = 0; at(rva, n);
            for (uint32_t i = 0; i < n && rva + 4 + (i + 1) * 108ull <= f.n; ++i) { uint64_t o = rva + 4 + (uint64_t)i * 108; Module m;
                at(o, m.base); at(o + 8, m.size); at(o + 12, m.checksum); at(o + 16, m.timestamp); uint32_t nr = 0; at(o + 20, nr);
                at(o + 76, m.cvSize); at(o + 80, m.cvRva);
                uint32_t sigFi = 0; at(o + 24, sigFi); if (sigFi == 0xFEEF04BD) { at(o + 32, m.verMS); at(o + 36, m.verLS); m.hasVer = true; }
                m.path = mdString(nr); m.name = BaseName(m.path); mods.push_back(std::move(m)); } }
        if (stream(kUnloadedModules, rva, sz) && sz >= 12) { uint32_t hs = 0, es = 0, n = 0; at(rva, hs); at(rva + 4, es); at(rva + 8, n);
            for (uint32_t i = 0; i < n && i < 4096 && es >= 24; ++i) { uint64_t o = rva + hs + (uint64_t)i * es; Unloaded u{}; uint32_t nr = 0;
                if (!at(o, u.base) || !at(o + 8, u.size) || !at(o + 20, nr)) break; u.name = BaseName(mdString(nr)); unloaded.push_back(u); } }
        if (stream(kMemory64List, rva, sz) && sz >= 16) { uint64_t n = 0, baseRva = 0; at(rva, n); at(rva + 8, baseRva); memory64 = true;
            for (uint64_t i = 0; i < n && rva + 16 + (i + 1) * 16 <= f.n; ++i) { uint64_t st = 0, ds = 0; at(rva + 16 + i * 16, st); at(rva + 24 + i * 16, ds);
                regions.push_back({ st, baseRva, ds }); baseRva += ds; } }
        if (stream(kMemoryList, rva, sz) && sz >= 4) { uint32_t n = 0; at(rva, n);
            for (uint32_t i = 0; i < n && rva + 4 + (i + 1) * 16ull <= f.n; ++i) { uint64_t o = rva + 4 + (uint64_t)i * 16, st = 0; uint32_t ds = 0, mr = 0;
                at(o, st); at(o + 8, ds); at(o + 12, mr); regions.push_back({ st, mr, ds }); } }
        std::sort(regions.begin(), regions.end(), [](const Region& a, const Region& b) { return a.va < b.va; });
        if (stream(kException, rva, sz) && sz >= 168) { hasExc = true; at(rva, excThread); at(rva + 8, code); at(rva + 12, excFlags); at(rva + 24, excAddr); at(rva + 32, nParams);
            for (uint32_t i = 0; i < 15; ++i) at(rva + 40 + i * 8, params[i]);
            uint32_t cs = 0, cr = 0; at(rva + 160, cs); at(rva + 164, cr); readCtx(cr, cs, excCtx); }
        if (stream(kThreadList, rva, sz) && sz >= 4) { uint32_t n = 0; at(rva, n);
            for (uint32_t i = 0; i < n && rva + 4 + (i + 1) * 48ull <= f.n; ++i) { uint64_t o = rva + 4 + (uint64_t)i * 48; Thread t;
                at(o, t.id); at(o + 16, t.teb); at(o + 24, t.stackStart); at(o + 32, t.stackSize); uint32_t cs = 0, cr = 0; at(o + 40, cs); at(o + 44, cr);
                readCtx(cr, cs, t.ctx); threads.push_back(t); } }
        if (stream(kThreadNames, rva, sz) && sz >= 4) { uint32_t n = 0; at(rva, n);
            for (uint32_t i = 0; i < n && i < 65536; ++i) { uint64_t o = rva + 4 + (uint64_t)i * 12; uint32_t tid = 0; uint64_t nr = 0;
                if (!at(o, tid) || !at(o + 4, nr)) break; std::string nm = nr < f.n ? mdString((uint32_t)nr) : "";
                for (auto& t : threads) if (t.id == tid) t.name = nm; } }
        if (stream(kMiscInfo, rva, sz) && sz >= 24) { uint32_t fl = 0; at(rva + 4, fl); if (fl & 1) { hasPid = true; at(rva + 8, pid); } if (fl & 2) at(rva + 12, procCreate); }
        if (stream(kCommentW, rva, sz) && sz >= 2) comment = Utf16ToUtf8(f.p + rva, sz);
        else if (stream(kCommentA, rva, sz) && sz >= 1) comment.assign((const char*)f.p + rva, strnlen((const char*)f.p + rva, sz));
        while (!comment.empty() && (comment.back() == '\0' || comment.back() == '\n' || comment.back() == '\r')) comment.pop_back();
        SetupDriveRoots();
        return true;
    }

    // ---- locating module files on this machine ---------------------------------------
    // Proton/Wine: Z: is "/", C: is the prefix's drive_c (derivable when the dump sits
    // inside a prefix). A dump copied off a Windows install: C:/D:/... are whatever
    // mounted NTFS volumes carry that path. REVERSEME_DRIVE_MAP="C=/path;D=/path" pins them.
    void SetupDriveRoots() {
        driveRoots['Z' - 'A'].push_back("/");
        std::string dp = std::filesystem::absolute(path).string();
        size_t pfx = dp.find("/drive_c/"); if (pfx != std::string::npos) driveRoots[2].push_back(dp.substr(0, pfx + 8));
        if (const char* m = getenv("REVERSEME_DRIVE_MAP")) { std::string s = m; size_t p = 0;
            for (;;) { size_t semi = s.find(';', p); std::string e = s.substr(p, semi == std::string::npos ? std::string::npos : semi - p);
                if (e.size() > 2 && e[1] == '=' && isalpha((unsigned char)e[0])) driveRoots[toupper((unsigned char)e[0]) - 'A'].insert(driveRoots[toupper((unsigned char)e[0]) - 'A'].begin(), e.substr(2));
                if (semi == std::string::npos) break; p = semi + 1; } }
        // Mounted volumes: any /run/media/<user>/* or /mnt/* is a candidate root for every non-Z drive.
        std::vector<std::string> vols;
        auto scan = [&](const std::string& d, int depth) { std::error_code ec;
            for (auto& e : std::filesystem::directory_iterator(d, ec)) { if (!e.is_directory(ec)) continue;
                if (depth == 0) vols.push_back(e.path().string());
                else for (auto& e2 : std::filesystem::directory_iterator(e.path(), ec)) if (e2.is_directory(ec)) vols.push_back(e2.path().string()); } };
        scan("/mnt", 0); scan("/run/media", 1); scan("/media", 1);
        for (int d = 0; d < 26; ++d) if (d != 'Z' - 'A') for (auto& v : vols) driveRoots[d].push_back(v);
    }
    std::vector<std::string> Candidates(const Module& m, const std::vector<std::string>& extraDirs) const {
        std::vector<std::string> c;
        const std::string& p = m.path;
        if (p.size() > 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') && isalpha((unsigned char)p[0])) {
            std::string rest = p.substr(3); for (auto& ch : rest) if (ch == '\\') ch = '/';
            for (auto& root : driveRoots[toupper((unsigned char)p[0]) - 'A']) c.push_back((root == "/" ? "" : root) + "/" + rest);
        } else if (!p.empty() && p[0] == '/' && !safepath::IsRemote(p)) c.push_back(p);
        if (!safepath::IsPlainName(m.name)) return c;
        for (auto& d : extraDirs) c.push_back(d + "/" + m.name);
        std::string dumpDir = std::filesystem::path(path).parent_path().string();
        c.push_back(dumpDir + "/" + m.name); c.push_back(dumpDir + "/../" + m.name);
        return c;
    }
};

// Windows paths are case-insensitive; an NTFS volume or a Wine prefix on Linux is not
// (C:\WINDOWS\SYSTEM32\VCRUNTIME140.dll vs Windows/System32/vcruntime140.dll). Resolve
// each component case-insensitively when the exact spelling does not exist.
static std::string ResolveCI(const std::string& p) {
    std::error_code ec; if (std::filesystem::exists(p, ec)) return p;
    if (p.empty() || p[0] != '/') return "";
    std::string cur = "/"; size_t i = 1;
    while (i <= p.size()) { size_t sl = p.find('/', i); std::string comp = p.substr(i, sl == std::string::npos ? std::string::npos : sl - i);
        i = sl == std::string::npos ? p.size() + 1 : sl + 1; if (comp.empty()) continue;
        std::string next = (cur == "/" ? "" : cur) + "/" + comp;
        if (!std::filesystem::exists(next, ec)) { std::string lc = Lc(comp), hit;
            for (auto& e : std::filesystem::directory_iterator(cur, ec)) if (Lc(e.path().filename().string()) == lc) { hit = e.path().string(); break; }
            if (hit.empty()) return ""; next = hit; }
        cur = next; }
    return cur;
}

// PE header facts for a mapped module file.
static bool PeFacts(const uint8_t* p, size_t n, uint32_t& ts, uint32_t& soi, std::vector<Module::Sec>* secs) {
    if (n < 0x40 || p[0] != 'M' || p[1] != 'Z') return false;
    uint32_t e; memcpy(&e, p + 0x3C, 4); if ((uint64_t)e + 0x108 > n || memcmp(p + e, "PE\0\0", 4)) return false;
    memcpy(&ts, p + e + 8, 4); uint16_t ns, os; memcpy(&ns, p + e + 6, 2); memcpy(&os, p + e + 20, 2);
    memcpy(&soi, p + e + 24 + 56, 4);
    if (secs) { size_t tab = (size_t)e + 24 + os;
        for (int i = 0; i < ns; ++i) { size_t s = tab + (size_t)i * 40; if (s + 40 > n) break; Module::Sec sc{};
            memcpy(&sc.vs, p + s + 8, 4); memcpy(&sc.va, p + s + 12, 4); memcpy(&sc.rs, p + s + 16, 4); memcpy(&sc.rp, p + s + 20, 4); memcpy(&sc.ch, p + s + 36, 4);
            secs->push_back(sc); } }
    return true;
}

struct Analyzer {
    Dump& d; std::vector<std::string> extraDirs; std::string dllOverride;
    explicit Analyzer(Dump& dd) : d(dd) {}

    // Locate + verify the on-disk file of a module (lazy, cached).
    void ResolveDisk(Module& m) {
        if (m.diskTried) return; m.diskTried = true;
        std::vector<std::string> cand;
        if (!dllOverride.empty() && Lc(BaseName(dllOverride)) == Lc(m.name)) cand.push_back(dllOverride);
        for (auto& c : d.Candidates(m, extraDirs)) cand.push_back(c);
        { std::string st = symstore::FindExe(m.name, m.timestamp, m.size); if (!st.empty()) cand.push_back(st); }   // archived build
        { std::string pp; uint64_t pb = 0; if (FindModulePath(m.name, pp, pb)) cand.push_back(pp); }   // dllpaths / module profile
        std::string mismatch;
        for (auto& c0 : cand) { std::error_code ec; std::string c = ResolveCI(c0); if (c.empty() || !std::filesystem::is_regular_file(c, ec)) continue;
            auto mf = std::make_unique<MappedFile>(); if (!mf->open(c)) continue;
            uint32_t ts = 0, soi = 0; std::vector<Module::Sec> secs;
            if (!PeFacts(mf->p, mf->n, ts, soi, &secs)) continue;
            if (ts != m.timestamp || soi != m.size) { if (mismatch.empty()) { char b[200]; snprintf(b, sizeof b, "%s has TimeDateStamp %08X/SizeOfImage %X, dump recorded %08X/%X -- a different build, not used",
                c.c_str(), ts, soi, m.timestamp, m.size); mismatch = b; } continue; }
            m.diskPath = std::filesystem::weakly_canonical(c, ec).string(); if (ec) m.diskPath = c;
            m.disk = std::move(mf); m.diskSecs = std::move(secs); return; }
        m.diskNote = mismatch.empty() ? "not found on disk" : mismatch;
    }
    // Read module bytes at an RVA: the dump's captured memory first (what actually ran), else the verified file.
    bool ReadImage(Module& m, uint32_t rva, void* dst, size_t n) {
        if (d.read(m.base + rva, dst, n)) return true;
        ResolveDisk(m); if (!m.disk) return false;
        for (auto& s : m.diskSecs) { uint32_t span = (std::max)(s.vs, s.rs);
            if (rva >= s.va && rva + n <= s.va + span) { if (rva - s.va + n > s.rs) return false;
                uint64_t o = (uint64_t)s.rp + (rva - s.va); if (o + n > m.disk->n) return false; memcpy(dst, m.disk->p + o, n); return true; } }
        if (rva + n <= 0x1000 && rva + n <= m.disk->n) { memcpy(dst, m.disk->p + rva, n); return true; }   // headers
        return false;
    }
    bool ReadVa(uint64_t va, void* dst, size_t n) {
        if (d.read(va, dst, n)) return true;
        if (Module* m = d.modAtMut(va)) return ReadImage(*m, (uint32_t)(va - m->base), dst, n);
        return false;
    }
    // .pdata of a module (exception directory), from dump memory or disk.
    void LoadPdata(Module& m) {
        if (m.pdataTried) return; m.pdataTried = true;
        uint8_t hdr[0x400]; bool fromMem = d.read(m.base, hdr, sizeof hdr);
        if (!fromMem && !ReadImage(m, 0, hdr, sizeof hdr)) { m.pdataFrom = "no PE header (not in dump; " + (m.diskNote.empty() ? std::string("file not found") : m.diskNote) + ")"; return; }
        uint32_t e; memcpy(&e, hdr + 0x3C, 4); if ((uint64_t)e + 24 + 112 + 32 > sizeof hdr || memcmp(hdr + e, "PE\0\0", 4)) { m.pdataFrom = "bad PE header"; return; }
        uint16_t magic; memcpy(&magic, hdr + e + 24, 2); if (magic != 0x20B) { m.pdataFrom = "not PE32+"; return; }
        uint32_t prva, psz; memcpy(&prva, hdr + e + 24 + 112 + 3 * 8, 4); memcpy(&psz, hdr + e + 24 + 112 + 3 * 8 + 4, 4);
        if (!prva || !psz) { m.pdataFrom = "no exception directory"; return; }
        if (psz > (1u << 28)) { m.pdataFrom = "exception directory of more than 256 MB (damaged header)"; return; }
        std::vector<uint8_t> buf(psz);
        bool memOk = d.read(m.base + prva, buf.data(), psz);
        if (!memOk && !ReadImage(m, prva, buf.data(), psz)) { m.pdataFrom = ".pdata not in dump and " + (m.diskNote.empty() ? std::string("file unavailable") : m.diskNote); return; }
        for (size_t i = 0; i + 12 <= psz; i += 12) { std::array<uint32_t, 3> rf; memcpy(rf.data(), &buf[i], 12); if (rf[1] > rf[0]) m.pdata.push_back(rf); }
        std::sort(m.pdata.begin(), m.pdata.end());
        m.pdataFrom = memOk ? "dump memory" : ("disk: " + m.diskPath);
    }
    const std::array<uint32_t, 3>* FindRf(Module& m, uint32_t rva) {
        LoadPdata(m);
        auto it = std::upper_bound(m.pdata.begin(), m.pdata.end(), rva, [](uint32_t v, const std::array<uint32_t, 3>& rf) { return v < rf[0]; });
        if (it == m.pdata.begin()) return nullptr; --it; return (rva >= (*it)[0] && rva < (*it)[1]) ? &*it : nullptr;
    }

    // ---- x64 unwinder (RtlVirtualUnwind semantics, prolog-aware, chained info) ----
    // Returns false when the frame cannot be unwound (no module / no stack memory).
    bool UnwindOne(Context& c, std::string& how) {
        Module* m = d.modAtMut(c.rip);
        if (!m) { how = "rip outside every module"; return false; }
        uint32_t rva = (uint32_t)(c.rip - m->base);
        const std::array<uint32_t, 3>* rf = FindRf(*m, rva);
        if (!rf) {   // leaf function (no unwind data): return address is at [rsp]
            if (m->pdata.empty()) { how = "no .pdata for " + m->name + " (" + m->pdataFrom + ")"; return false; }
            uint64_t ra; if (!d.q(c.r[RSP], ra)) { how = "stack not in dump"; return false; }
            c.rip = ra; c.r[RSP] += 8; how = "leaf"; return true; }
        uint32_t fnBegin = (*rf)[0], unw = (*rf)[2];
        bool machFrame = false;
        for (int chain = 0; chain < 32; ++chain) {
            uint8_t ui[4]; if (!ReadImage(*m, unw, ui, 4)) { how = "UNWIND_INFO of " + m->name + " is not in the dump and the module file is unusable (" + (m->diskNote.empty() ? std::string("not found") : m->diskNote) + ")"; return false; }
            uint8_t flags = ui[0] >> 3, prolog = ui[1], count = ui[2], fReg = ui[3] & 0xF, fOff = ui[3] >> 4;
            std::vector<uint16_t> codes(count + 2); /* +2: a damaged last code may claim more slots */ if (count && !ReadImage(*m, unw + 4, codes.data(), count * 2)) { how = "unwind codes unreadable"; return false; }
            uint32_t off = (chain == 0) ? rva - fnBegin : 0xFFFFFFFF;   // chained parents: fully executed
            for (uint32_t i = 0; i < count;) {
                uint8_t codeOff = codes[i] & 0xFF, op = (codes[i] >> 8) & 0xF, info = codes[i] >> 12;
                int slots = 1;
                switch (op) { case 1: slots = info == 0 ? 2 : 3; break; case 4: case 6: case 8: slots = 2; break; case 5: case 7: case 9: slots = 3; break; default: slots = 1; }
                bool executed = off >= prolog || codeOff <= off;   // inside the prolog only codes already run apply
                if (executed) {
                    switch (op) {
                    case 0: { uint64_t v; if (!d.q(c.r[RSP], v)) { how = "stack not in dump"; return false; } c.r[info] = v; c.r[RSP] += 8; break; }
                    case 1: { uint32_t sz = 0; if (info == 0) sz = (uint32_t)codes[i + 1] * 8; else { sz = codes[i + 1] | ((uint32_t)codes[i + 2] << 16); } c.r[RSP] += sz; break; }
                    case 2: c.r[RSP] += info * 8 + 8; break;
                    case 3: c.r[RSP] = c.r[fReg] - (uint64_t)fOff * 16; break;
                    case 4: { uint64_t v; if (!d.q(c.r[RSP] + (uint64_t)codes[i + 1] * 8, v)) { how = "stack not in dump"; return false; } c.r[info] = v; break; }
                    case 5: { uint32_t o = codes[i + 1] | ((uint32_t)codes[i + 2] << 16); uint64_t v; if (!d.q(c.r[RSP] + o, v)) { how = "stack not in dump"; return false; } c.r[info] = v; break; }
                    case 10: { uint64_t ripv, rspv; uint64_t b = c.r[RSP] + (info ? 8 : 0);
                        if (!d.q(b, ripv) || !d.q(b + 24, rspv)) { how = "machine frame not in dump"; return false; }
                        c.rip = ripv; c.r[RSP] = rspv; machFrame = true; break; }
                    default: break;   // xmm saves / epilog markers: no GPR effect
                    }
                }
                i += slots;
            }
            if (!(flags & 4)) break;   // UNW_FLAG_CHAININFO -> parent RUNTIME_FUNCTION follows the codes
            uint32_t prf[3]; if (!ReadImage(*m, unw + 4 + ((count + 1) & ~1u) * 2, prf, 12)) { how = "chained info unreadable"; return false; }
            fnBegin = prf[0]; unw = prf[2];
        }
        if (!machFrame) { uint64_t ra; if (!d.q(c.r[RSP], ra)) { how = "stack not in dump"; return false; } c.rip = ra; c.r[RSP] += 8; }
        how = "pdata"; return true;
    }
    struct Frame { uint64_t rip, rsp; std::string how; };
    std::vector<Frame> Walk(Context c, int maxFrames, std::string& stopWhy) {
        std::vector<Frame> fr; fr.push_back({ c.rip, c.r[RSP], "context" });
        for (int i = 1; i < maxFrames; ++i) {
            uint64_t prevRsp = c.r[RSP]; std::string how;
            if (!UnwindOne(c, how)) { stopWhy = how; break; }
            if (!c.rip) { stopWhy = "return address 0 (end of stack)"; break; }
            if (c.r[RSP] <= prevRsp) { stopWhy = "stack pointer did not advance"; break; }
            fr.push_back({ c.rip, c.r[RSP], how });
        }
        return fr;
    }
    // ---- symbols ------------------------------------------------------------------
    // The PDB for a module is used only when its GUID equals the module's RSDS record, taken from (1) the
    // dump's CvRecord, (2) the image header captured in dump memory, (3) the verified (TimeDateStamp +
    // SizeOfImage) module file. With none of the three, a PDB cannot be told apart from a sibling build's
    // and is NOT applied -- a wrong name is worse than module+offset.
    std::vector<std::pair<std::string, std::string>> pdbOverride;   // (module lower or "", pdb file) from --pdb
    std::map<std::string, std::shared_ptr<rmpdb::Symbolizer>> pdbCache;   // path -> loaded
    symstore::Rsds RsdsOf(Module& m) {
        symstore::Rsds r;
        if (m.cvSize && m.cvRva && (uint64_t)m.cvRva + m.cvSize <= d.f.n && symstore::ParseCvRecord(d.f.p + m.cvRva, m.cvSize, r)) return r;
        symstore::PeId id = symstore::ParseImage([&](uint32_t rva, void* dst, size_t n) { return ReadImage(m, rva, dst, n); });
        return id.rsds;
    }
    std::string WinToLinux(const std::string& p) {
        if (p.size() > 3 && p[1] == ':' && isalpha((unsigned char)p[0])) { Module tmp; tmp.path = p;
            for (auto& c : d.Candidates(tmp, {})) { std::string r = ResolveCI(c); if (!r.empty()) return r; } return ""; }
        return safepath::Recorded(p);
    }
    rmpdb::Symbolizer* LoadSyms(Module& m) {
        if (m.symTried) return m.sym.get(); m.symTried = true;
        symstore::Rsds r = RsdsOf(m);
        std::vector<std::string> cands; std::string ml = Lc(m.name);
        for (auto& [mod, file] : pdbOverride) if (mod.empty() || mod == ml || mod + ".exe" == ml || mod + ".dll" == ml) cands.push_back(file);
        if (!r.ok) {
            if (!cands.empty()) m.symNote = "--pdb given, but " + m.name + " has no CodeView record to verify it against (no matching module file, header not in the dump)";
            else m.symNote = m.diskNote.empty() ? "no CodeView record (module file not found, header not in the dump)" : "no CodeView record: " + m.diskNote;
            return nullptr; }
        std::string pbase = symstore::BaseOf(r.pdbPath), stem = m.name; { size_t dt = stem.rfind('.'); if (dt != std::string::npos) stem = stem.substr(0, dt); }
        cands.push_back(WinToLinux(r.pdbPath));
        std::vector<std::string> dirs;
        if (!m.diskPath.empty()) dirs.push_back(std::filesystem::path(m.diskPath).parent_path().string());
        for (auto& x : extraDirs) dirs.push_back(x);
        dirs.push_back(std::filesystem::path(d.path).parent_path().string());
        if (const char* e = getenv("REVERSEME_PDB_PATH"); e && *e) { std::string cur; for (const char* q = e;; ++q) { if (*q == ':' || !*q) { if (!cur.empty()) dirs.push_back(cur); cur.clear(); if (!*q) break; } else cur += *q; } }
        for (auto& x : dirs) { cands.push_back(x + "/" + pbase); cands.push_back(x + "/" + stem + ".pdb"); }
        cands.push_back(symstore::FindPdb(r));
        std::set<std::string> tried; std::string mismatch;
        for (auto& c0 : cands) {
            std::error_code ec; std::string c = c0.empty() ? c0 : ResolveCI(c0);
            if (c.empty() || !tried.insert(c).second || !std::filesystem::is_regular_file(c, ec)) continue;
            if (!symstore::PdbGuidIs(c, r.guid)) { if (mismatch.empty()) mismatch = c; continue; }
            auto& sp = pdbCache[c];
            if (!sp) { sp = std::make_shared<rmpdb::Symbolizer>(); if (!sp->load(c)) { m.symNote = c + ": " + sp->err; sp.reset(); continue; } }
            m.sym = sp; m.symPath = c; return m.sym.get();
        }
        m.symNote = "no PDB with GUID " + symstore::PdbKey(r) + " (" + pbase + ")" + (mismatch.empty() ? std::string(" found") : ("; " + mismatch + " is a different build"));
        return nullptr;
    }
    // Frames for an address, innermost first. `isReturn`: a caller frame's return address (looked up at -1, the
    // call instruction, so a call that ends a function or an inline range is attributed to the right one).
    std::vector<rmpdb::SymFrame> Sym(uint64_t va, bool isReturn) {
        Module* m = d.modAtMut(va); if (!m) return {};
        rmpdb::Symbolizer* s = LoadSyms(*m); if (!s) return {};
        uint32_t rva = (uint32_t)(va - m->base); if (isReturn && rva) rva -= 1;
        auto fr = s->lookup(rva);
        if (isReturn && !fr.empty()) fr.back().offset += 1;     // show the offset of the return address itself
        return fr;
    }
    // "name+0x12 (file.rs:40)" of the outermost frame, with the innermost inlined callee first when inlined.
    std::string SymShort(uint64_t va, bool isReturn) {
        auto fr = Sym(va, isReturn); if (fr.empty()) return "";
        char ob[24]; snprintf(ob, sizeof ob, "+0x%X", fr.back().offset);
        std::string s = fr.back().name + (fr.back().offset ? ob : "");
        if (fr.size() > 1) s = fr.front().name + "  [inlined into " + s + "]";
        return s;
    }

    // Heuristic: qwords on the stack that point just past a call instruction in a module. When the module's
    // bytes are unavailable but a GUID-verified PDB is, a qword inside a function (not at its start) counts.
    std::vector<std::pair<uint64_t, uint64_t>> ScanStack(uint64_t rsp, uint64_t limit, size_t maxN) {
        std::vector<std::pair<uint64_t, uint64_t>> out;
        for (uint64_t a = rsp; a < limit && out.size() < maxN; a += 8) {
            uint64_t v; if (!d.q(a, v)) break;
            Module* m = d.modAtMut(v); if (!m) continue;
            uint8_t b[7]; if (!ReadVa(v - 7, b, 7)) {
                if (rmpdb::Symbolizer* sy = LoadSyms(*m)) { uint32_t rva = (uint32_t)(v - m->base);
                    if (auto* p = sy->procAt(rva - 1); p && rva > p->rva) out.push_back({ a, v }); }
                continue; }
            bool isCall = b[2] == 0xE8 || (b[1] == 0xFF && (b[2] & 0x38) == 0x10 && (b[2] & 0xC7) == 0x05)   // call rel32 / call [rip+d]
                       || (b[5] == 0xFF && (b[6] & 0xF8) == 0xD0) || (b[4] == 0xFF && (b[5] & 0x38) == 0x10 && (b[5] & 0xC0) == 0x40)
                       || (b[1] == 0xFF && (b[2] & 0x38) == 0x10 && (b[2] & 0xC0) == 0x80) || (b[3] == 0xFF && (b[4] & 0x38) == 0x10 && (b[4] & 0xC0) == 0x00 && (b[4] & 7) == 4)
                       || (b[5] == 0xFF && (b[6] & 0x38) == 0x10 && (b[6] & 0xC0) == 0x00);
            if (isCall) out.push_back({ a, v });
        }
        return out;
    }
};

// ---- report helpers -------------------------------------------------------------
static const char* ExcName(uint32_t code) {
    switch (code) {
        case 0xC0000005: return "ACCESS_VIOLATION";            case 0xC00000FD: return "STACK_OVERFLOW";
        case 0xC000001D: return "ILLEGAL_INSTRUCTION";         case 0xC0000094: return "INTEGER_DIVIDE_BY_ZERO";
        case 0xC0000095: return "INTEGER_OVERFLOW";            case 0xC0000409: return "STACK_BUFFER_OVERRUN (/GS or __fastfail)";
        case 0x80000003: return "BREAKPOINT";                  case 0x80000004: return "SINGLE_STEP";
        case 0xC0000374: return "HEAP_CORRUPTION";             case 0xC0000096: return "PRIVILEGED_INSTRUCTION";
        case 0xC0000006: return "IN_PAGE_ERROR";               case 0xC0000008: return "INVALID_HANDLE";
        case 0xC0000025: return "NONCONTINUABLE_EXCEPTION";    case 0xC0000026: return "INVALID_DISPOSITION";
        case 0xC000008C: return "ARRAY_BOUNDS_EXCEEDED";       case 0xC000008E: return "FLOAT_DIVIDE_BY_ZERO";
        case 0xC0000090: return "FLOAT_INVALID_OPERATION";     case 0xC0000420: return "ASSERTION_FAILURE";
        case 0xC0000602: return "FAIL_FAST_EXCEPTION";         case 0xC0000142: return "DLL_INIT_FAILED";
        case 0xC0000135: return "DLL_NOT_FOUND";               case 0xC0000139: return "ENTRYPOINT_NOT_FOUND";
        case 0x80000002: return "DATATYPE_MISALIGNMENT";       case 0xC0000017: return "NO_MEMORY";
        case 0xE0434352: return "CLR_EXCEPTION (.NET)";        case 0xE06D7363: return "CPP_EXCEPTION (C++ throw)";
        case 0x406D1388: return "MS_VC_SET_THREAD_NAME";       case 0x40010006: return "DBG_PRINTEXCEPTION_C";
        default: return "";
    }
}
static const char* GpuVendor(const std::string& nameLc) {
    struct P { const char* frag; const char* vendor; };
    static const P pats[] = {
        {"nvwgf2um","NVIDIA"},{"nvoglv","NVIDIA"},{"nvd3dum","NVIDIA"},{"nvldumd","NVIDIA"},{"nvcuda","NVIDIA"},{"nvapi","NVIDIA"},{"nvlddmkm","NVIDIA"},{"nvgpucomp","NVIDIA"},{"nvngx","NVIDIA"},
        {"atidxx","AMD"},{"atiumd","AMD"},{"atig6","AMD"},{"aticfx","AMD"},{"amdxc64","AMD"},{"amdihk","AMD"},{"atikmdag","AMD"},{"amdvlk","AMD"},{"amdxn","AMD"},
        {"igd","Intel"},{"igc64","Intel"},{"igdgmm","Intel"},{"igxelpicd","Intel"},{"igvk64","Intel"},
        {"d3d12","Direct3D"},{"d3d11","Direct3D"},{"d3d10","Direct3D"},{"d3d9","Direct3D"},{"dxgi","DXGI"},{"d3dcompiler","Direct3D"},{"dcomp","DirectComposition"},
        {"vulkan-1","Vulkan"},{"winevulkan","Vulkan (Wine)"},{"wined3d","WineD3D"},{"dxvk","DXVK"},{"vkd3d","VKD3D-Proton"},{"opengl32","OpenGL"},{"dxcore","DXCore"},
        {"gfxsdk","GFX SDK"},{"gameoverlayrenderer","Steam overlay"},{"sharpdx","SharpDX"},
        {0,0} };
    for (int i = 0; pats[i].frag; ++i) if (nameLc.find(pats[i].frag) != std::string::npos) return pats[i].vendor;
    return nullptr;
}
static const char* HresultName(uint32_t h) {
    switch (h) {
        case 0x887A0001: return "DXGI_ERROR_INVALID_CALL";        case 0x887A0002: return "DXGI_ERROR_NOT_FOUND";
        case 0x887A0004: return "DXGI_ERROR_UNSUPPORTED";         case 0x887A0005: return "DXGI_ERROR_DEVICE_REMOVED";
        case 0x887A0006: return "DXGI_ERROR_DEVICE_HUNG";         case 0x887A0007: return "DXGI_ERROR_DEVICE_RESET";
        case 0x887A0020: return "DXGI_ERROR_DRIVER_INTERNAL_ERROR"; case 0x887A0022: return "DXGI_ERROR_NOT_CURRENTLY_AVAILABLE";
        case 0x887A0026: return "DXGI_ERROR_SDK_COMPONENT_MISSING"; case 0x887A002B: return "DXGI_ERROR_ACCESS_LOST";
        case 0x887A002D: return "DXGI_ERROR_ACCESS_DENIED";
        default: return nullptr;
    }
}
static bool IsDeviceRemovedReason(uint32_t h) { return h == 0x887A0006 || h == 0x887A0007 || h == 0x887A0020 || h == 0x887A002B || h == 0x887A0005; }

// Newest .dmp across the default crash dirs (Proton/Wine prefixes + REVERSEME_CRASH_DIRS).
static std::vector<std::string> CrashDirs() {
    std::vector<std::string> dirs;
    if (const char* cd = getenv("REVERSEME_CRASH_DIRS")) { std::string s = cd; size_t p = 0;
        for (;;) { size_t sep = s.find_first_of(";:", p); std::string d = s.substr(p, sep == std::string::npos ? std::string::npos : sep - p);
            if (!d.empty()) dirs.push_back(d); if (sep == std::string::npos) break; p = sep + 1; } }
    const char* home = getenv("HOME"); std::string hm = home ? home : "";
    // Steam library roots: the default one plus every path in libraryfolders.vdf.
    std::vector<std::string> libs;
    for (const char* rel : { "/.local/share/Steam", "/.steam/steam", "/.var/app/com.valvesoftware.Steam/.local/share/Steam" }) {
        std::string root = hm + rel; std::error_code ec;
        if (!std::filesystem::is_directory(root + "/steamapps", ec)) continue;
        libs.push_back(root);
        std::ifstream vdf(root + "/steamapps/libraryfolders.vdf"); std::string line;
        while (std::getline(vdf, line)) { size_t k = line.find("\"path\""); if (k == std::string::npos) continue;
            size_t a = line.find('"', k + 6); size_t b = a == std::string::npos ? a : line.find('"', a + 1);
            if (a != std::string::npos && b != std::string::npos) libs.push_back(line.substr(a + 1, b - a - 1)); }
    }
    std::sort(libs.begin(), libs.end()); libs.erase(std::unique(libs.begin(), libs.end()), libs.end());
    for (auto& lib : libs) { std::error_code ec;
        for (auto& e : std::filesystem::directory_iterator(lib + "/steamapps/compatdata", ec)) {
            std::string users = e.path().string() + "/pfx/drive_c/users";
            for (auto& u : std::filesystem::directory_iterator(users, ec)) dirs.push_back(u.path().string() + "/AppData/Local/CrashDumps"); } }
    { std::error_code ec; for (auto& u : std::filesystem::directory_iterator(hm + "/.wine/drive_c/users", ec)) dirs.push_back(u.path().string() + "/AppData/Local/CrashDumps"); }
    return dirs;
}
static std::vector<std::pair<std::filesystem::file_time_type, std::string>> ListDumps() {
    std::vector<std::pair<std::filesystem::file_time_type, std::string>> v;
    for (auto& d : CrashDirs()) { std::error_code ec;
        for (auto& e : std::filesystem::directory_iterator(d, ec)) { if (!e.is_regular_file(ec)) continue;
            std::string ext = Lc(e.path().extension().string()); if (ext != ".dmp" && ext != ".mdmp") continue;
            v.push_back({ e.last_write_time(ec), e.path().string() }); } }
    std::sort(v.begin(), v.end(), [](auto& a, auto& b) { return a.first > b.first; });
    return v;
}

// ---- crash / analyze ------------------------------------------------------------
static int RunCrash(int argc, char** argv) {
    long budget = 0; std::string dumpArg, dll; bool list = false, allThreads = false; int maxFrames = 64;
    std::vector<std::string> modDirs; std::vector<std::pair<std::string, std::string>> pdbArgs;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--budget" && i + 1 < argc) budget = atol(argv[++i]);
        else if (a == "--dll" && i + 1 < argc) dll = argv[++i];                         // a module file to use for unwinding
        else if ((a == "--modules" || a == "--symdir") && i + 1 < argc) modDirs.push_back(argv[++i]);
        else if (a == "--frames" && i + 1 < argc) maxFrames = (std::max)(2, atoi(argv[++i]));
        else if (a == "--list") list = true;
        else if (a == "--threads" || a == "--all-threads") allThreads = true;
        else if (a == "--pdb" && i + 1 < argc) { std::string v = argv[++i]; size_t eq = v.find('=');   // FILE or MODULE=FILE
            if (eq != std::string::npos && eq > 0 && v.find('/') > eq) pdbArgs.push_back({ Lc(v.substr(0, eq)), v.substr(eq + 1) }); else pdbArgs.push_back({ "", v }); }
        else if (a.size() > 2 && a[0] == '-' && a[1] == '-' && i + 1 < argc) ++i;
        else dumpArg = a; }
    if (list) {
        auto v = ListDumps(); printf("// %zu dump(s) in the default crash dirs (newest first):\n", v.size());
        for (auto& d : CrashDirs()) { std::error_code ec; if (std::filesystem::is_directory(d, ec)) printf("//   dir %s\n", d.c_str()); }
        for (auto& p : v) printf("  %s\n", p.second.c_str());
        return 0; }
    if (dumpArg.empty()) { auto v = ListDumps(); if (!v.empty()) dumpArg = v.front().second; }
    if (dumpArg.empty()) {
        std::cerr << "usage: reverseme crash <dump.dmp> [--threads] [--frames N] [--modules <dir>] [--dll <module file>] [--pdb [MODULE=]FILE] [--budget N]\n"
                     "       ReverseMe crash --list\n"
                     "   (no arg = newest .dmp in the Proton/Wine prefixes' AppData/Local/CrashDumps + REVERSEME_CRASH_DIRS; none found)\n";
        return rmhelp::UsageHint("crash"); }
    Dump d; std::string err;
    if (!d.open(dumpArg, err)) { std::cerr << "[ERROR] " << err << "\n"; return 3; }
    Analyzer an(d); an.extraDirs = modDirs; an.dllOverride = dll; an.pdbOverride = pdbArgs;
    auto modOff = [&](uint64_t va) { return d.modOff(va); };

    std::ostringstream o; auto line = [&](const std::string& s) { o << s << "\n"; };
    line("================  CRASH ANALYSIS  ================");
    line("Dump:    " + BaseName(dumpArg) + (d.memory64 ? "   (full memory)" : ""));
    const Context* ctx = d.excCtx.valid ? &d.excCtx : nullptr;
    const Thread* crashThread = nullptr; for (auto& t : d.threads) if (t.id == d.excThread) crashThread = &t;
    if (!ctx && crashThread && crashThread->ctx.valid) ctx = &crashThread->ctx;
    if (!d.hasExc) line("Fault:   (no exception stream -- a manual/hang dump; showing the first thread)");
    else { char code[16]; snprintf(code, sizeof code, "%08X", d.code); std::string exn = ExcName(d.code);
        std::string f = "Fault:   " + std::string(code) + (exn.empty() ? "" : ("  " + exn));
        if ((d.code == 0xC0000005 || d.code == 0xC0000006) && d.nParams >= 2) {
            const char* op = d.params[0] == 0 ? "reading" : d.params[0] == 1 ? "writing" : d.params[0] == 8 ? "executing" : "accessing";
            f += "  --  " + std::string(op) + " " + modOff(d.params[1]); }
        if (d.code == 0xC0000409 && d.nParams >= 1) { char b[64]; snprintf(b, sizeof b, "  --  __fastfail code %llu", (unsigned long long)d.params[0]); f += b; }
        line(f); }
    if (!d.hasExc && !d.threads.empty() && d.threads[0].ctx.valid) ctx = &d.threads[0].ctx;
    uint64_t faultVa = d.hasExc ? d.excAddr : (ctx ? ctx->rip : 0);
    { std::string sy = an.SymShort(faultVa, false); line("In:      " + modOff(faultVa) + (sy.empty() ? "" : "   " + sy)); }
    if (d.code == 0xC0000409) line("  /GS STACK-COOKIE / FAST-FAIL -- the faulting frame is the check (__report_gsfailure / __fastfail);\n    the REAL corruption is in a caller below.");
    for (auto& m : d.mods) if (Lc(m.name) == "clr.dll" || Lc(m.name) == "coreclr.dll") { line("  Managed (.NET) process -- native frames shown; managed frames need a CLR analyzer."); break; }
    if (auto* m = d.modAt(faultVa)) { char b[200]; snprintf(b, sizeof b, "Module:  %s  loaded @ 0x%llX  (size 0x%X)%s", m->name.c_str(), (unsigned long long)m->base, m->size,
            m->hasVer ? "" : ""); line(b);
        if (m->hasVer) { char v[96]; snprintf(v, sizeof v, "         file version %u.%u.%u.%u", m->verMS >> 16, m->verMS & 0xFFFF, m->verLS >> 16, m->verLS & 0xFFFF); line(v); }
        line("         path " + m->path); }
    auto inLoaded = [&](uint64_t va) { return d.modAt(va) != nullptr; };
    const Unloaded* faultUnl = nullptr;
    if (!inLoaded(faultVa)) for (auto& u : d.unloaded) if (u.size && faultVa >= u.base && faultVa < u.base + u.size) { faultUnl = &u; break; }
    if (faultUnl) { char b[220]; snprintf(b, sizeof b, "  ** USE-AFTER-UNLOAD: fault is in UNLOADED module %s (was @0x%llX) -- the code/data was freed when its DLL unloaded. **", faultUnl->name.c_str(), (unsigned long long)faultUnl->base); line(b); }
    if (!d.comment.empty()) line("Comment: " + d.comment);

    // ---- deep memory scan: DXGI HRESULTs + GPU marker strings ------------------------
    std::map<uint32_t, int> dxgiHits; std::set<std::string> strHits; uint64_t scanned = 0; bool truncated = false;
    { static const char* kStr[] = { "DXGI_ERROR_DEVICE_REMOVED","DXGI_ERROR_DEVICE_HUNG","DXGI_ERROR_DEVICE_RESET","DXGI_ERROR_DRIVER_INTERNAL_ERROR",
          "DXGI_ERROR_ACCESS_LOST","DeviceRemovedReason","GpuCrashDump","Aftermath","D3D12 ERROR","VK_ERROR_DEVICE_LOST","DRED ", nullptr };
      const uint64_t kCap = 768ull << 20;
      for (auto& r : d.regions) { if (scanned >= kCap) { truncated = true; break; }
          if (r.foff + r.size > d.f.n) continue; size_t lim = (size_t)(std::min)(r.size, kCap - scanned); scanned += lim; const uint8_t* m = d.f.p + r.foff;
          for (size_t i = 0; i + 4 <= lim; ++i) { uint32_t v; memcpy(&v, m + i, 4); if ((v & 0xFFFF0000u) == 0x887A0000u && HresultName(v)) dxgiHits[v]++; }
          for (const char** kp = kStr; *kp; ++kp) { size_t kl = strlen(*kp); if (strHits.count(*kp) || kl > lim) continue;
              if (std::search(m, m + lim, *kp, *kp + kl) != m + lim) strHits.insert(*kp); } } }

    // ---- stack (needed by the GPU check too) ----
    std::string stopWhy; std::vector<Analyzer::Frame> frames;
    if (ctx) frames = an.Walk(*ctx, maxFrames, stopWhy);

    { auto inGpu = [&](uint64_t va) -> const Module* { auto* m = d.modAt(va); return (m && GpuVendor(Lc(m->name))) ? m : nullptr; };
      const Module* faultGpu = inGpu(faultVa);
      std::set<std::string> stackGpu; for (auto& f : frames) if (auto* g = inGpu(f.rip)) stackGpu.insert(g->name);
      std::set<uint32_t> exHres; if (HresultName(d.code)) exHres.insert(d.code);
      for (uint32_t i = 0; i < d.nParams && i < 15; ++i) if (HresultName((uint32_t)d.params[i])) exHres.insert((uint32_t)d.params[i]);
      const char* faultUnlGpu = faultUnl ? GpuVendor(Lc(faultUnl->name)) : nullptr;
      std::set<uint32_t> allHres = exHres; for (auto& kv : dxgiHits) allHres.insert(kv.first);
      bool devRemoved = false; for (uint32_t hh : allHres) if (IsDeviceRemovedReason(hh)) devRemoved = true;
      bool strong = faultGpu || faultUnlGpu || !exHres.empty() || devRemoved;
      bool any = strong || !stackGpu.empty() || !dxgiHits.empty() || !strHits.empty();
      if (any) {
          line(""); line(strong ? "---- GRAPHICS / GPU DIAGNOSIS ----" : "---- Graphics drivers (informational) ----");
          if (faultGpu) line("  ** FAULT IS INSIDE A GRAPHICS DRIVER: " + faultGpu->name + "  (" + GpuVendor(Lc(faultGpu->name)) + ") **");
          else if (faultUnlGpu) line("  ** FAULT IS IN AN UNLOADED GRAPHICS DRIVER: " + faultUnl->name + "  (" + faultUnlGpu + ") **");
          else if (!stackGpu.empty()) { std::string s; for (auto& g : stackGpu) { if (!s.empty()) s += ", "; s += g; } line("  Graphics driver on the call stack: " + s); }
          for (uint32_t hh : allHres) { const char* nm = HresultName(hh); if (!nm) continue;
              char hx[16]; snprintf(hx, sizeof hx, "0x%08X", hh); std::string s = std::string("  ") + hx + "  " + nm;
              if (exHres.count(hh)) s += "   (in the exception)"; if (dxgiHits.count(hh)) s += "   (x" + std::to_string(dxgiHits[hh]) + " in memory)"; line(s); }
          if (devRemoved) line("  => DEVICE REMOVED / TDR -- the GPU reset or the driver timed out/crashed. Usually a driver bug,\n     overclock, or VRAM exhaustion, not app code.");
          std::set<std::string> shownV;
          for (auto& m : d.mods) { if (!GpuVendor(Lc(m.name)) || !m.hasVer || !shownV.insert(m.name).second) continue;
              char v[160]; snprintf(v, sizeof v, "  driver: %s  v%u.%u.%u.%u", m.name.c_str(), m.verMS >> 16, m.verMS & 0xFFFF, m.verLS >> 16, m.verLS & 0xFFFF); line(v); }
          if (!strHits.empty()) { std::string s; for (auto& h : strHits) { if (!s.empty()) s += ", "; s += h; } line("  memory markers: " + s); }
          { char b[80]; snprintf(b, sizeof b, "  (scanned %lluMB of dump memory%s)", (unsigned long long)(scanned >> 20), truncated ? ", capped" : ""); line(b); }
          if (!strong) line("  (no GPU-fault signature; drivers listed for reference -- the crash is most likely elsewhere.)");
      } }

    // ---- faulting instruction ----
    uint64_t rip = ctx ? ctx->rip : faultVa;
    if (rip) {
        uint8_t buf[16]; bool have = an.ReadVa(rip, buf, sizeof buf); std::string src = d.read(rip, buf, 1) ? "dump memory" : "on-disk module";
        if (!have) { size_t n = 15; while (n > 0 && !an.ReadVa(rip, buf, n)) --n; have = n > 0; }
        line(""); line("Faulting instruction @ " + modOff(rip) + (have ? "   (bytes from " + src + ")" : "") + ":");
        csh h = 0;
        if (!have) line("   (code bytes are neither in the dump nor in a matching module file on disk; pass --modules <dir> or --dll <file>)");
        else if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) == CS_ERR_OK) {
            cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
            cs_insn* ins = nullptr; size_t n = cs_disasm(h, buf, sizeof buf, rip, 1, &ins);
            line(n ? ("   " + std::string(ins[0].mnemonic) + " " + ins[0].op_str) : "   (could not decode)");
            if (n && ins[0].detail && ctx && d.code == 0xC0000005 && d.nParams >= 2) {
                uint64_t fa = d.params[1];
                if (d.params[0] == 8) line("   => DEP / execute fault: tried to run non-code memory (corrupted return address, stale function pointer, or smashed vtable).");
                else {
                    auto regVal = [&](unsigned r, bool& ok) -> uint64_t { ok = true; switch (r) {
                        case X86_REG_RAX: case X86_REG_EAX: return ctx->r[RAX]; case X86_REG_RBX: case X86_REG_EBX: return ctx->r[RBX];
                        case X86_REG_RCX: case X86_REG_ECX: return ctx->r[RCX]; case X86_REG_RDX: case X86_REG_EDX: return ctx->r[RDX];
                        case X86_REG_RSI: case X86_REG_ESI: return ctx->r[RSI]; case X86_REG_RDI: case X86_REG_EDI: return ctx->r[RDI];
                        case X86_REG_RBP: case X86_REG_EBP: return ctx->r[RBP]; case X86_REG_RSP: case X86_REG_ESP: return ctx->r[RSP];
                        case X86_REG_R8: return ctx->r[R8]; case X86_REG_R9: return ctx->r[R9]; case X86_REG_R10: return ctx->r[R10]; case X86_REG_R11: return ctx->r[R11];
                        case X86_REG_R12: return ctx->r[R12]; case X86_REG_R13: return ctx->r[R13]; case X86_REG_R14: return ctx->r[R14]; case X86_REG_R15: return ctx->r[R15];
                        case X86_REG_RIP: return ctx->rip + ins[0].size; default: ok = false; return 0; } };
                    auto sentinel = [](uint64_t v) -> const char* {
                        if (v == 0) return "NULL";
                        if (v == 0xFFFFFFFFFFFFFFFFULL || v == 0xFFFFFFFFULL) return "-1 (an invalid-handle / 'none' index sentinel)";
                        if (v == 0xCCCCCCCCCCCCCCCCULL) return "0xCC.. (uninitialized STACK memory -- /RTC fill)";
                        if (v == 0xCDCDCDCDCDCDCDCDULL) return "0xCD.. (uninitialized HEAP -- debug CRT)";
                        if (v == 0xDDDDDDDDDDDDDDDDULL) return "0xDD.. (FREED heap -- debug CRT)";
                        if (v == 0xFEEEFEEEFEEEFEEEULL) return "0xFEEE.. (FREED heap)";
                        if (v == 0xBAADF00DBAADF00DULL || v == 0xBAADF00DULL) return "0xBAADF00D (uninitialized HeapAlloc)";
                        return nullptr; };
                    const x86_op_mem* mem = nullptr;
                    for (int i = 0; i < ins[0].detail->x86.op_count; ++i) if (ins[0].detail->x86.operands[i].type == X86_OP_MEM) { mem = &ins[0].detail->x86.operands[i].mem; break; }
                    bool explained = false;
                    if (mem && mem->base != X86_REG_INVALID) {
                        bool okB = false; uint64_t bv = regVal(mem->base, okB); const char* rn = cs_reg_name(h, mem->base);
                        uint64_t ix = 0; bool okI = true; if (mem->index != X86_REG_INVALID) ix = regVal(mem->index, okI);
                        uint64_t ea = bv + (mem->index != X86_REG_INVALID ? ix * (uint64_t)(mem->scale > 0 ? mem->scale : 1) : 0) + (uint64_t)mem->disp;
                        if (okB && okI && ea == fa) { char b[260]; const char* sen = sentinel(bv);
                            const char* ds_ = mem->disp < 0 ? "-0x" : "+0x"; unsigned long long da_ = (unsigned long long)(mem->disp < 0 ? -mem->disp : mem->disp);
                            if (sen) { snprintf(b, sizeof b, "   => PROBABLE CAUSE: base register %s = %s; the dereference of [%s%s%llX] reads/writes a bad pointer.", rn ? rn : "reg", sen, rn ? rn : "reg", ds_, da_); line(b); explained = true; }
                            else if (fa < 0x10000) { snprintf(b, sizeof b, "   => PROBABLE CAUSE: NEAR-NULL dereference -- %s = 0x%llX, field offset %s%llX lands at 0x%llX (low/null struct pointer).", rn ? rn : "reg", (unsigned long long)bv, ds_, da_, (unsigned long long)fa); line(b); explained = true; }
                            else if (fa >= 0x0000800000000000ULL) { snprintf(b, sizeof b, "   => WILD POINTER: fault address 0x%llX is non-canonical / kernel-space (%s = 0x%llX) -- the base pointer is corrupted.", (unsigned long long)fa, rn ? rn : "reg", (unsigned long long)bv); line(b); explained = true; }
                            else { snprintf(b, sizeof b, "   => %s = 0x%llX points at unmapped/protected memory (%s); the access [%s%s%llX] faulted there.", rn ? rn : "reg", (unsigned long long)bv, modOff(bv).c_str(), rn ? rn : "reg", ds_, da_); line(b); explained = true; } }
                    }
                    if (!explained && fa < 0x10000) { char b[160]; snprintf(b, sizeof b, "   => NEAR-NULL dereference (fault address 0x%llX is in the first 64 KB -- almost always a null pointer + struct offset).", (unsigned long long)fa); line(b); }
                    else if (!explained && fa >= 0x0000800000000000ULL) { char b[160]; snprintf(b, sizeof b, "   => WILD POINTER (fault address 0x%llX is non-canonical / kernel-space -- the pointer is corrupted).", (unsigned long long)fa); line(b); }
                }
            }
            if (ins) cs_free(ins, n); cs_close(&h);
        }
    }
    if (ctx) {
        line(""); line("Registers:   (-> where the value points, as module+offset)");
        auto reg = [&](const char* nm, uint64_t v) { std::string ann; if (auto* m = d.modAt(v)) { char b[96]; snprintf(b, sizeof b, "    -> %s+0x%llX", m->name.c_str(), (unsigned long long)(v - m->base)); ann = b; }
            char buf[48]; snprintf(buf, sizeof buf, "   %-3s %016llX", nm, (unsigned long long)v); line(std::string(buf) + ann); };
        reg("RIP", ctx->rip);
        static const int order[] = { RAX, RBX, RCX, RDX, RSI, RDI, RBP, RSP, R8, R9, R10, R11, R12, R13, R14, R15 };
        for (int r : order) reg(kRegName[r], ctx->r[r]);
        char ef[48]; snprintf(ef, sizeof ef, "   EFL %08X", ctx->eflags); line(ef);
    }

    // ---- call stack ----
    // Append a frame's symbols to its line: the outermost function on the line itself, each inlined callee on a
    // line of its own above it would reverse the reading order, so the line reads "innermost [inl] <- ... <- func".
    // Layout (innermost first, like llvm-symbolizer --inlines):
    //   00  victory.exe+0xC79FF7  inner_fn  file.rs:12   (inlined)
    //                             outer_fn+0x37  file.rs:40
    auto symLines = [&](std::string& s, const std::vector<rmpdb::SymFrame>& fr) {
        if (fr.empty()) return;
        std::string pad(s.size() + 2, ' ');
        for (size_t i = 0; i < fr.size(); ++i) {
            const auto& f = fr[i]; std::string loc = rmpdb::ShortLoc(f);
            std::string t = f.name;
            if (!f.inlined && f.offset) { char ob[24]; snprintf(ob, sizeof ob, "+0x%X", f.offset); t += ob; }
            if (!loc.empty()) t += "  " + loc;
            if (f.inlined) t += "   (inlined)";
            if (f.isPublic) t += "   (public symbol, no debug info)";
            s += (i == 0 ? "  " : "\n" + pad) + t;
        }
    };
    auto printFrames = [&](const std::vector<Analyzer::Frame>& fr, const std::string& why, uint64_t stackEnd) {
        int idx = 0;
        for (auto& f : fr) { char num[48]; snprintf(num, sizeof num, "  %02d  ", idx++);
            std::string s = std::string(num) + modOff(f.rip);
            // frame 0 is the faulting pc; every later one is a return address (a machine frame's rip is exact too,
            // but those are kernel/exception boundaries and never inside a PDB'd function's inline range).
            symLines(s, an.Sym(f.rip, idx > 1 && f.how != "context"));
            if (idx > 1 && f.how == "leaf") s += "   (leaf: no unwind data)";
            line(s); }
        if (!why.empty() && fr.size() < 64) line("  -- unwind stopped: " + why);
        if (fr.size() < 4 && !fr.empty()) {
            auto sc = an.ScanStack(fr.back().rsp, stackEnd ? stackEnd : fr.back().rsp + 0x4000, 32);
            if (!sc.empty()) { line("  -- scanned return addresses (heuristic: stack qwords that follow a call instruction) --");
                for (auto& p : sc) { char num[64]; snprintf(num, sizeof num, "  %02d~ ", idx++); std::string s = std::string(num) + modOff(p.second);
                    symLines(s, an.Sym(p.second, true)); line(s + "   [rsp slot 0x" + H(p.first).substr(2) + "]"); } }
        }
    };
    uint64_t crashStackEnd = 0; if (crashThread) crashStackEnd = crashThread->stackStart + crashThread->stackSize;
    line(""); line("Call stack (" + std::to_string(frames.size()) + " frame(s), x64 unwind from .pdata):");
    if (frames.empty()) line("  (no thread context in the dump)");
    else printFrames(frames, stopWhy, crashStackEnd);
    { std::set<std::string> used; for (auto& f : frames) if (auto* m = d.modAt(f.rip)) used.insert(m->name);
      std::string src; for (auto& m : d.mods) if (used.count(m.name) && m.pdataTried) { if (!src.empty()) src += "; "; src += m.name + ": " + (m.pdata.empty() ? m.pdataFrom : ".pdata from " + m.pdataFrom); }
      if (!src.empty()) line("  unwind data: " + src);
      // symbols: which PDB named each module on the stack, or why none did (a mismatch must never be silent)
      const Module* faultMod = d.modAt(faultVa);
      std::string sy; for (auto& m : d.mods) {
          if (!used.count(m.name) || !m.symTried) continue;
          bool interesting = m.sym || &m == faultMod || m.symNote.find("GUID") != std::string::npos || m.symNote.find("--pdb") != std::string::npos;
          if (!interesting) continue;
          if (!sy.empty()) sy += "; ";
          sy += m.name + ": " + (m.sym ? m.symPath + " (GUID matched)" : m.symNote); }
      if (!sy.empty()) line("  symbols: " + sy);
      // The module's build is gone: say so, and how to keep the next one.
      for (auto& m : d.mods) if (used.count(m.name) && !m.disk && m.diskNote.find("different build") != std::string::npos) {
          line("  ** " + m.name + ": the build this dump ran (" + symstore::ExeKey(m.timestamp, m.size) + ") is not on disk any more -- the file at its");
          line("     recorded path was rebuilt. No unwind data or symbols can be trusted for it. Keep every build:");
          line("       reverseme symstore add <exe>     (after each build; crash/profile find it by TimeDateStamp+SizeOfImage)");
          break; } }

    if (allThreads) {
        line(""); line("Other threads:");
        for (auto& t : d.threads) { if (crashThread && t.id == crashThread->id) continue; if (!t.ctx.valid) continue;
            std::string w; auto fr = an.Walk(t.ctx, (std::min)(maxFrames, 16), w);
            char hb[128]; snprintf(hb, sizeof hb, "  thread 0x%X%s%s", t.id, t.name.empty() ? "" : "  ", t.name.c_str()); line(hb);
            int i = 0; for (auto& f : fr) { char nb[16]; snprintf(nb, sizeof nb, "    %02d  ", i++); std::string s = nb + modOff(f.rip);
                symLines(s, an.Sym(f.rip, i > 1 && f.how != "context")); line(s); } }
    }

    { line(""); char tb[200]; snprintf(tb, sizeof tb, "Crash thread 0x%X%s%s  -  %zu threads  -  %zu modules  -  %u CPUs", d.excThread,
            crashThread && !crashThread->name.empty() ? " " : "", crashThread ? crashThread->name.c_str() : "", d.threads.size(), d.mods.size(), d.nCpu); line(tb);
      if (d.hasSys) { char ob[160]; snprintf(ob, sizeof ob, "OS %u.%u build %u%s%s", d.osMajor, d.osMinor, d.osBuild, d.csd.empty() ? "" : "  ", d.csd.c_str()); line(ob); }
      if (d.hasPid) { char pb[64]; snprintf(pb, sizeof pb, "PID %u", d.pid); line(pb); }
      bool wine = false; for (auto& m : d.mods) if (Lc(m.path).rfind("z:\\", 0) == 0 || Lc(m.name) == "winevulkan.dll" || Lc(m.name) == "wined3d.dll") wine = true;
      if (wine) line("Runtime: Wine/Proton (Z:\\ module paths / Wine-only modules present)"); }
    if (!d.unloaded.empty()) {
        std::vector<std::pair<Unloaded, int>> uniq;
        for (auto& u : d.unloaded) { bool found = false; for (auto& p : uniq) if (p.first.name == u.name && p.first.base == u.base) { p.second++; found = true; break; } if (!found) uniq.push_back({ u, 1 }); }
        line(""); line("Recently UNLOADED modules (" + std::to_string(uniq.size()) + " unique -- a fault/frame here = use-after-unload):");
        for (auto& p : uniq) { bool isFault = faultUnl && faultUnl->name == p.first.name && faultUnl->base == p.first.base;
            char ub[260]; snprintf(ub, sizeof ub, "   %s  @ 0x%llX  (size 0x%X)%s%s", p.first.name.c_str(), (unsigned long long)p.first.base, p.first.size,
                p.second > 1 ? ("  (x" + std::to_string(p.second) + " load/unload cycles)").c_str() : "", isFault ? "   <-- FAULT HERE" : ""); line(ub); } }
    if (!d.mods.empty()) { line(""); line("Loaded modules (" + std::to_string(d.mods.size()) + "):");
        size_t cap = 40, shown = 0;
        for (auto& m : d.mods) { if (shown++ >= cap) { line("   ... +" + std::to_string(d.mods.size() - cap) + " more"); break; }
            char b[200]; snprintf(b, sizeof b, "   %-30s @ 0x%llX  (0x%X)", m.name.c_str(), (unsigned long long)m.base, m.size);
            std::string s = b; if (m.hasVer) { char v[48]; snprintf(v, sizeof v, "  v%u.%u.%u.%u", m.verMS >> 16, m.verMS & 0xFFFF, m.verLS >> 16, m.verLS & 0xFFFF); s += v; }
            if (!m.diskPath.empty()) s += "  [disk: " + m.diskPath + "]";
            line(s); } }

    line(""); line("NEXT STEPS");
    std::string fm = modOff(faultVa);
    line("  explain crash fn:  reverseme explain " + fm);
    line("  decompile:         reverseme func " + fm);
    line("  read dump memory:  reverseme dumpread " + dumpArg + " <VA | module+0xRVA> [size] [--chain off,...]");
    std::string out = o.str();
    if (budget > 0 && (long)out.size() > budget) out = out.substr(0, (size_t)budget) + "\n... [truncated to --budget]\n";
    std::cout << out;
    return 0;
}

// ---- dumpread -------------------------------------------------------------------
static int RunDumpRead(int argc, char** argv) {
    std::string chainArg; long size = 64; std::vector<std::string> pos;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i]; if (a == "--chain" && i + 1 < argc) chainArg = argv[++i]; else pos.push_back(a); }
    if (pos.size() < 2) { std::cerr << "usage: reverseme dumpread <dump.dmp> <VA | module+0xRVA> [size] [--chain off1,off2,...]\n"; return rmhelp::UsageHint("dumpread"); }
    if (pos.size() >= 3) size = strtol(pos[2].c_str(), nullptr, 0);
    if (size <= 0 || size > (16 << 20)) { std::cerr << "[ERROR] size must be 1..16 MiB\n"; return rmhelp::UsageHint("dumpread"); }
    Dump d; std::string err;
    if (!d.open(pos[0], err)) { std::cerr << "[ERROR] " << err << "\n"; return 2; }
    // Bytes the dump did not capture but that belong to a module image are read from the
    // module file on disk -- only when its TimeDateStamp/SizeOfImage match the dump.
    Analyzer an(d);
    auto rdq = [&](uint64_t va, uint64_t& v) { return an.ReadVa(va, &v, 8); };
    uint64_t va = 0;
    { std::string a = TrimCopy(pos[1]); size_t plus = a.find('+');
      if (plus != std::string::npos) { std::string mod = TrimCopy(a.substr(0, plus)); uint64_t off = strtoull(NormaliseHex(TrimCopy(a.substr(plus + 1))).c_str(), nullptr, 0);
          const Module* m = d.byName(mod);
          if (!m) { std::cerr << "[ERROR] module '" << mod << "' not found in dump's module list. List modules with 'crash', or pass a full VA.\n"; return 2; }
          va = m->base + off; }
      else va = strtoull(a.c_str(), nullptr, 0); }
    if (!chainArg.empty()) {
        std::vector<long> offs; { size_t p = 0; for (;;) { size_t c = chainArg.find(',', p); std::string t = chainArg.substr(p, c == std::string::npos ? std::string::npos : c - p);
            if (!t.empty()) offs.push_back(strtol(t.c_str(), nullptr, 0)); if (c == std::string::npos) break; p = c + 1; } }
        uint64_t cur = va; printf("chain start %s (0x%llX)\n", d.modOff(cur).c_str(), (unsigned long long)cur);
        for (long off : offs) { uint64_t qv; if (!rdq(cur + off, qv)) { printf("  [+0x%lX] NOT IN DUMP (nor in a matching module file)\n", off); return 3; }
            printf("  [%s +0x%lX] = 0x%llX  -> %s\n", d.modOff(cur).c_str(), off, (unsigned long long)qv, d.modOff(qv).c_str()); cur = qv; }
        va = cur;
    }
    std::vector<uint8_t> buf(size);
    bool inDump = d.read(va, buf.data(), size);
    if (!inDump && !an.ReadVa(va, buf.data(), size)) { std::cerr << "[ERROR] VA 0x" << std::hex << va << std::dec << " (" << size << " bytes) not present in dump memory"
        << (d.modAt(va) ? " and the module file is unusable (" + (d.modAt(va)->diskNote.empty() ? std::string("not found") : d.modAt(va)->diskNote) + ")" : std::string()) << "\n"; return 3; }
    printf("// dump read %ld bytes @ va 0x%llX  (%s)%s\n", size, (unsigned long long)va, d.modOff(va).c_str(),
           inDump ? "" : ("  [not captured in the dump; bytes from on-disk " + d.modAt(va)->diskPath + "]").c_str());
    for (long i = 0; i < size; i += 16) { printf("0x%llX  ", (unsigned long long)(va + i));
        for (int j = 0; j < 16; ++j) { if (i + j < size) printf("%02X ", buf[i + j]); else printf("   "); }
        printf(" |"); for (int j = 0; j < 16 && i + j < size; ++j) { uint8_t c = buf[i + j]; putchar(c >= 32 && c < 127 ? c : '.'); } printf("|\n"); }
    printf("qwords (resolved):\n");
    for (long i = 0; i + 8 <= size; i += 8) { uint64_t qv; memcpy(&qv, &buf[i], 8); printf("  +0x%02lX  0x%llX  -> %s\n", i, (unsigned long long)qv, d.modOff(qv).c_str()); }
    return 0;
}

} // namespace mdmp
