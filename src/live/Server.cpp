// live/Server.cpp -- `reverseme live-server`: the engine behind reverseme-live (docs/plans/LIVE_APP.md). One JSON object
// per line on stdin, one answer per line on stdout ({"id":N,"ok":true,...} / {"id":N,"ok":false,"error":"..."}).
// Reads and writes another process without stopping it (Linux: process_vm_readv / process_vm_writev, /proc/<pid>/mem as
// the fallback for code pages; Windows: live/OsWin.h), scans values (live/Scan.h) on worker threads, and keeps frozen entries written.
//
// `reverseme live-server --self-test` scans its own memory (no target, no Wine) and prints PASS / FAIL lines.
#include "live/Scan.h"
#include "live/Debug.h"
#include "live/Expr.h"
#include "live/Asm.h"
#include "live/AutoAsm.h"
#include "live/DataCmds.h"
#include "live/Inject.h"
#include "live/OsWin.h"
#include "live/StoreHook.h"
#include "live/Unwind.h"
#include "live/PerfSampler.h"   // in-process profiler (profile_*)
#include "live/Profile.h"       // the engine-agnostic profiler core
#include "live/ProfSymbols.h"   // shared symbolizer: content auto-match + auto-find PDBs
#include <atomic>
#include <mutex>
#include <thread>
#include <capstone/capstone.h>
#include "rm_json.h"
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <set>
#include <sstream>
#ifndef _WIN32
#include <dirent.h>
#include <fcntl.h>
#include <cerrno>
#include <csignal>
#include <cstdlib>     // mkdtemp, getenv (profile_* subprocess)
#include <sys/stat.h>  // mkdir
#include <sys/wait.h>
#include <sys/uio.h>
#include <unistd.h>
#else
#include <fcntl.h>
#include <io.h>
#endif

namespace liveserver {
using DecompFn = std::function<bool(const std::string& module, const std::string& path, uint32_t rva, std::string& json, std::string& err)>;
static DecompFn g_decomp;
static FILE* g_proto = nullptr;   // the protocol's output (see Server::reply)
void SetDecompiler(DecompFn f) { g_decomp = std::move(f); }
static StoreLoadFn g_storeLoad; static StoreSetFn g_storeSet;
void SetStore(StoreLoadFn load, StoreSetFn set) { g_storeLoad = std::move(load); g_storeSet = std::move(set); }
static SessionLoadFn g_sessLoad; static SessionSaveFn g_sessSave;
void SetSessions(SessionLoadFn load, SessionSaveFn save) { g_sessLoad = std::move(load); g_sessSave = std::move(save); }
static TypeStoreFn g_typeStore;
void SetTypeStore(TypeStoreFn f) { g_typeStore = std::move(f); }
namespace {

std::string Esc(const std::string& s) {
    std::string o; o.reserve(s.size() + 2);
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { o += '\\'; o += (char)c; }
        else if (c == '\n') o += "\\n"; else if (c == '\r') o += "\\r"; else if (c == '\t') o += "\\t";
        else if (c < 0x20) { char b[8]; snprintf(b, sizeof b, "\\u%04x", c); o += b; }
        else o += (char)c;
    }
    return o;
}
std::string Hex(uint64_t v) { char b[24]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return b; }
std::string HexBytes(const uint8_t* p, size_t n) { static const char* k = "0123456789ABCDEF"; std::string s; s.reserve(n * 2); for (size_t i = 0; i < n; ++i) { s += k[p[i] >> 4]; s += k[p[i] & 15]; } return s; }
bool UnHex(const std::string& h, std::vector<uint8_t>& out) {
    out.clear(); std::string s; for (char c : h) if (!isspace((unsigned char)c)) s += c;
    if (s.size() % 2) return false;
    for (size_t i = 0; i < s.size(); i += 2) { char* e = nullptr; std::string t = s.substr(i, 2); unsigned long v = strtoul(t.c_str(), &e, 16); if (!e || *e) return false; out.push_back((uint8_t)v); }
    return true;
}
uint64_t Num(const rmjson::Value& v) {
    if (v.isNum()) return (uint64_t)v.num();
    std::string s = v.str(); return strtoull(s.c_str(), nullptr, 0);
}

// ---- the target -------------------------------------------------------------------------------------------------
struct Map { uint64_t lo, hi; std::string perm, path; };
struct Module { std::string name, path; uint64_t base, end; uint64_t pref = 0; };   // pref: ImageBase in the file (static VAs)

// The preferred image base written in a PE file (what IDA / ReverseMe show addresses against), cached per path.
uint64_t PreferredBase(const std::string& path) {
    static std::mutex mu; static std::map<std::string, uint64_t> cache;
    std::lock_guard<std::mutex> g(mu);
    auto it = cache.find(path); if (it != cache.end()) return it->second;
    uint64_t ib = 0;
    std::ifstream f(path, std::ios::binary); uint8_t h[0x400] = {};
    f.read((char*)h, sizeof h);
    if (f.gcount() > 0x100 && h[0] == 'M' && h[1] == 'Z') {
        uint32_t lfa = 0; memcpy(&lfa, h + 0x3C, 4);
        uint16_t magic = 0; if (lfa + 24 + 32 < sizeof h) memcpy(&magic, h + lfa + 24, 2);
        if (magic == 0x20B) memcpy(&ib, h + lfa + 24 + 24, 8);
        else if (magic == 0x10B) { uint32_t ib32 = 0; memcpy(&ib32, h + lfa + 24 + 28, 4); ib = ib32; }
    }
    cache[path] = ib;
    return ib;
}

// Is this mapping's path a file on disk (not "", "[heap]", ...)? Its last component is the module's name.
bool IsFilePath(const std::string& p) { return p.size() > 2 && (p[0] == '/' || p[1] == ':' || (p[0] == '\\' && p[1] == '\\')); }
std::string BaseName(const std::string& p) { size_t s = p.find_last_of("/\\"); return s == std::string::npos ? p : p.substr(s + 1); }

class Target {
public:
    int pid = 0;
#ifndef _WIN32
    size_t read(uint64_t a, void* dst, size_t n) const {
        if (!pid || !n) return 0;
        iovec l{ dst, n }, r{ (void*)a, n };
        ssize_t got = process_vm_readv(pid, &l, 1, &r, 1, 0);
        if (got > 0) return (size_t)got;
        // a page that process_vm_readv refuses (rare): /proc/<pid>/mem
        int fd = open(("/proc/" + std::to_string(pid) + "/mem").c_str(), O_RDONLY);
        if (fd < 0) return 0;
        ssize_t g2 = pread(fd, dst, n, (off_t)a); close(fd);
        return g2 > 0 ? (size_t)g2 : 0;
    }
    bool write(uint64_t a, const void* src, size_t n) const {
        if (!pid || !n) return false;
        iovec l{ const_cast<void*>(src), n }, r{ (void*)a, n };
        if (process_vm_writev(pid, &l, 1, &r, 1, 0) == (ssize_t)n) return true;
        int fd = open(("/proc/" + std::to_string(pid) + "/mem").c_str(), O_RDWR);   // read-only pages (code): the kernel lets /proc/pid/mem write them
        if (fd < 0) return false;
        ssize_t w = pwrite(fd, src, n, (off_t)a); close(fd);
        return w == (ssize_t)n;
    }
    std::vector<Map> maps() const {
        std::vector<Map> out; std::ifstream f("/proc/" + std::to_string(pid) + "/maps"); std::string line;
        while (std::getline(f, line)) {
            Map m{}; char perm[8] = {}; unsigned long long lo = 0, hi = 0; int off = 0;
            if (sscanf(line.c_str(), "%llx-%llx %7s %*s %*s %*s %n", &lo, &hi, perm, &off) < 3) continue;
            m.lo = lo; m.hi = hi; m.perm = perm;
            if (off > 0 && (size_t)off <= line.size()) m.path = line.substr((size_t)off);
            out.push_back(m);
        }
        return out;
    }
#else
    size_t read(uint64_t a, void* dst, size_t n) const { return liveos::Read(pid, a, dst, n); }
    bool write(uint64_t a, const void* src, size_t n) const { return liveos::Write(pid, a, src, n); }
    std::vector<Map> maps() const { std::vector<Map> v; for (auto& x : liveos::Regions(pid)) v.push_back({ x.lo, x.hi, x.perm, x.path }); return v; }
#endif
    // PE images: the lowest .. highest mapping of each file, named by its basename.
    std::vector<Module> modules() const {
        std::map<std::string, Module> by;
        for (auto& m : maps()) {
            if (!IsFilePath(m.path)) continue;
#ifdef _WIN32
            if (m.perm.size() > 3 && m.perm[3] == 's') continue;   // the file open as data, not loaded as an image
#endif
            std::string lower = m.path; for (char& c : lower) c = (char)tolower((unsigned char)c);
            bool pe = lower.size() > 4 && (lower.compare(lower.size() - 4, 4, ".exe") == 0 || lower.compare(lower.size() - 4, 4, ".dll") == 0);
            if (!pe) continue;
            auto& mod = by[m.path];
            if (mod.path.empty()) { mod.path = m.path; mod.name = BaseName(m.path); mod.base = m.lo; mod.end = m.hi; }
            mod.base = std::min(mod.base, m.lo); mod.end = std::max(mod.end, m.hi);
        }
        std::vector<Module> v;
        for (auto& kv : by) {
            Module m = kv.second;
            // Wine copies sections it cannot map from the file (FileAlignment 0x200, the usual case for MSVC / mingw
            // programs) into anonymous memory: only some pages show the file's path. The image is SizeOfImage
            // bytes from its header, whatever the mappings say.
            uint8_t h[0x200];
            if (read(m.base, h, sizeof h) == sizeof h && h[0] == 'M' && h[1] == 'Z') {
                uint32_t lfa = 0; memcpy(&lfa, h + 0x3C, 4);
                uint32_t size = 0;
                if (lfa > 0 && lfa + 24 + 60 <= sizeof h && memcmp(h + lfa, "PE\0\0", 4) == 0) memcpy(&size, h + lfa + 24 + 56, 4);
                if (size > 0x1000 && size < (1u << 31)) m.end = std::max(m.end, m.base + size);
            }
            m.pref = PreferredBase(m.path);
            v.push_back(m);
        }
        std::sort(v.begin(), v.end(), [](const Module& a, const Module& b) { return a.base < b.base; });
        return v;
    }
    // Per-image-base module list for the profiler/unwinder: every mapping that STARTS with a PE header
    // is its own module, sized by SizeOfImage. Unlike modules() (which groups a file's mappings into
    // [min,max] by path, so it misses a DLL Wine mapped at TWO addresses -- e.g. kernel32 at 0x45f.. and
    // 0x6fff.. -- and gives a base where .pdata lookup fails), this gives each image instance a tight,
    // correct range so the unwinder resolves function starts (and thus names).
    std::vector<Module> profModules() const {
        auto pesz = [this](uint64_t base, uint64_t& size) -> bool {
            uint16_t mz = 0; if (read(base, &mz, 2) != 2 || mz != 0x5A4D) return false;
            uint32_t lfa = 0; if (read(base + 0x3C, &lfa, 4) != 4 || lfa < 0x40 || lfa > 0x1000) return false;
            uint32_t sig = 0; if (read(base + lfa, &sig, 4) != 4 || sig != 0x00004550) return false;
            uint16_t magic = 0; if (read(base + lfa + 24, &magic, 2) != 2 || magic != 0x20B) return false;
            uint32_t si = 0; if (read(base + lfa + 80, &si, 4) != 4 || si < 0x1000 || si >= (1u << 31)) return false;
            size = si; return true;
        };
        auto ms = maps();
        std::sort(ms.begin(), ms.end(), [](const Map& a, const Map& b) { return a.lo < b.lo; });
        std::vector<Module> v;
        for (auto& m : ms) {
            bool cov = false; for (auto& x : v) if (m.lo >= x.base && m.lo < x.end) { cov = true; break; }
            if (cov) continue;
            uint64_t sz = 0; if (!pesz(m.lo, sz)) continue;
            Module mod; mod.path = m.path; mod.base = m.lo; mod.end = m.lo + sz;
            if (IsFilePath(m.path)) mod.name = BaseName(m.path);
            else { char b[40]; snprintf(b, sizeof b, "image_%llx", (unsigned long long)m.lo); mod.name = b; }
            mod.pref = PreferredBase(m.path);
            v.push_back(mod);
        }
        return v;
    }
};

// Symbols registered by auto-assembler scripts (registersymbol): every expression in the process knows them, by
// name without case (Cheat Engine's user-defined symbols).
std::mutex g_symMu;
std::map<std::string, std::pair<std::string, uint64_t>> g_syms;   // lower-case -> (as written, address)
std::string LowerS(std::string s) { for (char& c : s) c = (char)tolower((unsigned char)c); return s; }
bool Registered(const std::string& n, uint64_t& v) {
    std::lock_guard<std::mutex> g(g_symMu);
    auto it = g_syms.find(LowerS(n)); if (it == g_syms.end()) return false;
    v = it->second.second; return true;
}

// Cheat Engine address expressions: 0x1234 / 1234 / $1234 (hex), module.dll+0x10, "module.dll"+10, a registered
// symbol, a+b-c, [expr] (read a pointer), nested.
bool Eval(const Target& t, const std::string& s, size_t& i, uint64_t& out, std::string& err, const std::vector<Module>& mods);
bool Term(const Target& t, const std::string& s, size_t& i, uint64_t& out, std::string& err, const std::vector<Module>& mods) {
    while (i < s.size() && s[i] == ' ') ++i;
    if (i < s.size() && s[i] == '[') {
        ++i; uint64_t a = 0; if (!Eval(t, s, i, a, err, mods)) return false;
        while (i < s.size() && s[i] == ' ') ++i;
        if (i >= s.size() || s[i] != ']') { err = "missing ]"; return false; }
        ++i; uint64_t v = 0;
        if (t.read(a, &v, 8) != 8) { err = "cannot read the pointer at " + Hex(a); return false; }
        out = v; return true;
    }
    size_t j = i; while (j < s.size() && s[j] != '+' && s[j] != '-' && s[j] != ']' && s[j] != ' ') ++j;
    if (i < s.size() && s[i] == '"') {   // "game.exe" (a quoted name may hold + - and spaces)
        size_t q = s.find('"', i + 1); if (q == std::string::npos) { err = "missing closing quote"; return false; }
        j = q + 1;
    }
    std::string tok = s.substr(i, j - i); i = j;
    if (tok.empty()) { err = "expected an address"; return false; }
    if (tok.size() >= 2 && tok[0] == '"' && tok.back() == '"') tok = tok.substr(1, tok.size() - 2);
    std::string low = tok; for (char& c : low) c = (char)tolower((unsigned char)c);
    if (Registered(tok, out)) return true;
    for (auto& m : mods) { std::string n = m.name; for (char& c : n) c = (char)tolower((unsigned char)c); if (n == low) { out = m.base; return true; } }
    std::string h = low.compare(0, 2, "0x") == 0 ? low.substr(2) : !low.empty() && low[0] == '$' ? low.substr(1) : low;
    char* e = nullptr; out = strtoull(h.c_str(), &e, 16);
    if (!e || *e)   // "haloreach" for haloreach.dll
        for (auto& m : mods) { std::string n = LowerS(m.name); size_t d = n.rfind('.'); if (d != std::string::npos && n.substr(0, d) == low) { out = m.base; return true; } }
#ifndef _WIN32
    if (!e || *e) {   // a Linux image: the program itself or a .so
        std::vector<livedata::Map> mp; for (auto& x : t.maps()) mp.push_back({ x.lo, x.hi, x.perm, x.path });
        for (auto& m : livedata::ElfImages(mp, [&](uint64_t a, void* d, size_t n) { return t.read(a, d, n); })) if (LowerS(m.name) == low) { out = m.base; return true; }
    }
#endif
    if (!e || *e) { err = liveexpr::UnknownName(tok); return false; }
    return true;
}
bool Eval(const Target& t, const std::string& s, size_t& i, uint64_t& out, std::string& err, const std::vector<Module>& mods) {
    if (!Term(t, s, i, out, err, mods)) return false;
    for (;;) {
        while (i < s.size() && s[i] == ' ') ++i;
        if (i >= s.size() || (s[i] != '+' && s[i] != '-')) return true;
        char op = s[i++]; uint64_t r = 0;
        if (!Term(t, s, i, r, err, mods)) return false;
        out = op == '+' ? out + r : out - r;
    }
}
bool Resolve(const Target& t, const std::string& s, uint64_t& out, std::string& err) {
    auto mods = t.modules(); size_t i = 0;
    if (!Eval(t, s, i, out, err, mods)) return false;
    while (i < s.size() && s[i] == ' ') ++i;
    if (i != s.size()) { err = "unexpected '" + s.substr(i) + "'"; return false; }
    // A static VA (what IDA / ReverseMe show: the file's image base + rva) of a module the program loaded somewhere
    // else: not mapped here, but inside that module's preferred range -> its live address.
    uint8_t probe;
    if (t.read(out, &probe, 1) != 1)
        for (auto& m : mods) if (m.pref && m.pref != m.base && out >= m.pref && out < m.pref + (m.end - m.base)) { out = m.base + (out - m.pref); break; }
    return true;
}

// Can this process's memory be read? "" = yes, else why not and what fixes it (Linux: Yama ptrace_scope).
std::string ReadProblem(const Target& t) {
#ifndef _WIN32
    for (auto& m : t.maps()) {
        if (m.perm.size() < 2 || m.perm[0] != 'r' || m.path == "[vvar]" || m.path == "[vsyscall]") continue;
        uint8_t b[16]; iovec l{ b, sizeof b }, r{ (void*)m.lo, sizeof b };
        if (process_vm_readv(t.pid, &l, 1, &r, 1, 0) > 0) return "";
        if (errno == EPERM) {
            int scope = -1; std::ifstream f("/proc/sys/kernel/yama/ptrace_scope"); f >> scope;
            return "Linux does not let this program read process " + std::to_string(t.pid) + "'s memory" +
                   (scope >= 1 ? " (kernel.yama.ptrace_scope = " + std::to_string(scope) + ": only a program's own children)" : "") +
                   ". Either start the target from here (Launch), or allow it once: sudo setcap cap_sys_ptrace=eip <path to reverseme>"
                   " (or for this boot: sudo sysctl kernel.yama.ptrace_scope=0)";
        }
    }
    return "no readable memory in process " + std::to_string(t.pid);
#else
    return liveos::OpenProblem(t.pid);
#endif
}

// ---- processes ----------------------------------------------------------------------------------------------------
struct Proc { int pid; std::string name, cmd; };
std::vector<Proc> Procs() {
    std::vector<Proc> v;
#ifndef _WIN32
    DIR* d = opendir("/proc"); if (!d) return v;
    while (dirent* e = readdir(d)) {
        if (!isdigit((unsigned char)e->d_name[0])) continue;
        int pid = atoi(e->d_name);
        std::string base = std::string("/proc/") + e->d_name;
        if (access((base + "/maps").c_str(), R_OK) != 0) continue;
        std::ifstream c(base + "/cmdline", std::ios::binary); std::string cmd((std::istreambuf_iterator<char>(c)), std::istreambuf_iterator<char>());
        if (cmd.empty()) continue;
        std::string argv0 = cmd.substr(0, cmd.find('\0'));
        for (char& ch : cmd) if (ch == '\0') ch = ' ';
        // Wine shows the Windows path in argv[0] (C:\...\game.exe): the name is its last component
        size_t s = argv0.find_last_of("/\\");
        std::string name = s == std::string::npos ? argv0 : argv0.substr(s + 1);
        v.push_back({ pid, name, cmd.substr(0, 300) });
    }
    closedir(d);
#else
    for (auto& p : liveos::Procs()) v.push_back({ p.pid, p.name, p.cmd });
#endif
    std::sort(v.begin(), v.end(), [](const Proc& a, const Proc& b) { return a.pid > b.pid; });
    return v;
}

// ---- the server -------------------------------------------------------------------------------------------------
class Server {
public:
    Target t;
    livescan::Scanner sc;
    std::thread scanThread;
    std::atomic<bool> scanning{false};
    std::string scanErr;
    std::mutex freezeMu;
    struct Freeze { uint64_t addr; std::vector<uint8_t> bytes; };
    std::map<std::string, Freeze> freezes;
    std::atomic<bool> quit{false};
    std::thread freezer;
    std::mutex outMu;
    std::set<int> launched;

    std::unique_ptr<livedbg::Debugger> dbg;

    // ---- patches (x64dbg's patches window): every write made with `patch`, undoable, exportable into the file ----
    struct Patch { int id = 0; uint64_t addr = 0; std::vector<uint8_t> orig, now; std::string text; };
    std::vector<Patch> patches; int nextPatch = 1;

    liveasm::SymFn syms() { return [this](const std::string& n, uint64_t& v) { std::string e; return Resolve(t, n, v, e); }; }

    // The length of whole instructions starting at addr that covers at least n bytes (what a patch overwrites).
    size_t coverInsns(uint64_t addr, size_t n) {
        csh h; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) return n;
        std::vector<uint8_t> b(n + 16); size_t got = t.read(addr, b.data(), b.size()); if (dbg) dbg->overlay(addr, b.data(), got);
        const uint8_t* code = b.data(); size_t left = got; uint64_t a = addr; size_t cov = 0;
        cs_insn* in = cs_malloc(h);
        while (cov < n && left && cs_disasm_iter(h, &code, &left, &a, in)) cov += in->size;
        cs_free(in, 1); cs_close(&h);
        return std::max(cov, n);
    }

    std::string patchJson(const Patch& p2) {
        return "{\"id\":" + std::to_string(p2.id) + ",\"addr\":\"" + Hex(p2.addr) + "\",\"size\":" + std::to_string(p2.now.size()) + ",\"orig\":\"" + HexBytes(p2.orig.data(), p2.orig.size())
             + "\",\"now\":\"" + HexBytes(p2.now.data(), p2.now.size()) + "\",\"text\":\"" + Esc(p2.text) + "\"}";
    }

    std::string assembleCmd(const rmjson::Value& r, bool write) {
        auto fail = [&](const std::string& e) { return std::string("\"ok\":false,\"error\":\"") + Esc(e) + "\""; };
        uint64_t a = 0; std::string err;
        if (!Resolve(t, r["addr"].str(), a, err)) return fail("address: " + err);
        std::vector<uint8_t> bytes; std::string text = r["text"].str();
        std::ostringstream lines;
        if (r.has("hex")) { if (!UnHex(r["hex"].str(), bytes) || bytes.empty()) return fail("hex: an even number of hex digits"); text = "db " + r["hex"].str(); }
        else {
            liveasm::Result res;
            if (!liveasm::Assemble(text, a, syms(), res)) return fail((res.errLine > 0 ? "line " + std::to_string(res.errLine) + ": " : std::string()) + res.error);
            bytes = res.bytes;
            for (size_t i = 0; i < res.lines.size(); ++i) lines << (i ? "," : "") << "{\"addr\":\"" << Hex(res.lines[i].addr) << "\",\"bytes\":\"" << HexBytes(res.lines[i].bytes.data(), res.lines[i].bytes.size()) << "\",\"text\":\"" << Esc(res.lines[i].text) << "\"}";
        }
        if (!write) return "\"ok\":true,\"addr\":\"" + Hex(a) + "\",\"bytes\":\"" + HexBytes(bytes.data(), bytes.size()) + "\",\"lines\":[" + lines.str() + "]";
        // fill the rest of the last instruction it overwrites with nops (x64dbg "Fill with NOPs"): no half instruction left
        size_t total = r.has("nop_fill") && !r["nop_fill"].boolean(true) ? bytes.size() : coverInsns(a, bytes.size());
        size_t padded = total - bytes.size();
        bytes.resize(total, 0x90);
        if (dbg && dbg->swBpIn(a, bytes.size())) return fail("a breakpoint is set inside the bytes to patch: remove it first");
        Patch p2; p2.id = nextPatch++; p2.addr = a; p2.text = text; p2.orig.resize(bytes.size());
        if (t.read(a, p2.orig.data(), bytes.size()) != bytes.size()) return fail("cannot read " + Hex(a));
        if (!t.write(a, bytes.data(), bytes.size())) return fail("cannot write " + std::to_string(bytes.size()) + " byte(s) at " + Hex(a));
        p2.now = bytes;
        patches.push_back(p2);
        return "\"ok\":true,\"patch\":" + patchJson(p2) + ",\"nops\":" + std::to_string(padded);
    }

    std::string undoPatch(int id, bool force) {
        auto it = std::find_if(patches.begin(), patches.end(), [&](const Patch& p2) { return p2.id == id; });
        if (it == patches.end()) return "\"ok\":false,\"error\":\"no patch #" + std::to_string(id) + "\"";
        std::vector<uint8_t> cur(it->now.size()); t.read(it->addr, cur.data(), cur.size());
        if (cur != it->now && !force) return "\"ok\":false,\"error\":\"the bytes at " + Hex(it->addr) + " changed since the patch (another patch or the program): undo with force to write the originals anyway\"";
        if (!t.write(it->addr, it->orig.data(), it->orig.size())) return "\"ok\":false,\"error\":\"cannot write " + Hex(it->addr) + "\"";
        patches.erase(it);
        return "\"ok\":true";
    }

    // A copy of a module's file with the patches inside it applied (by RVA -> file offset through the PE sections).
    std::string savePatched(const std::string& modName, const std::string& out) {
        auto fail = [&](const std::string& e) { return std::string("\"ok\":false,\"error\":\"") + Esc(e) + "\""; };
        Module m{}; bool found = false;
        for (auto& x : t.modules()) { std::string a = x.name, b = modName; for (char& c : a) c = (char)tolower((unsigned char)c); for (char& c : b) c = (char)tolower((unsigned char)c); if (a == b) { m = x; found = true; } }
        if (!found) return fail("no module " + modName);
        std::ifstream f(m.path, std::ios::binary);
        std::vector<uint8_t> file((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        if (file.size() < 0x200 || file[0] != 'M' || file[1] != 'Z') return fail("cannot read " + m.path + " as a PE file");
        uint32_t lfa; memcpy(&lfa, &file[0x3C], 4);
        uint16_t nsec, optSz; memcpy(&nsec, &file[lfa + 6], 2); memcpy(&optSz, &file[lfa + 20], 2);
        size_t sh = lfa + 24 + optSz;
        size_t applied = 0, skipped = 0;
        for (auto& p2 : patches) {
            if (p2.addr < m.base || p2.addr >= m.end) continue;
            uint64_t rva = p2.addr - m.base; bool done = false;
            for (uint16_t i = 0; i < nsec && sh + 40 * (i + 1) <= file.size(); ++i) {
                uint32_t va, rawSz, rawPtr; memcpy(&va, &file[sh + 40 * i + 12], 4); memcpy(&rawSz, &file[sh + 40 * i + 16], 4); memcpy(&rawPtr, &file[sh + 40 * i + 20], 4);
                if (rva >= va && rva + p2.now.size() <= (uint64_t)va + rawSz && rawPtr + (rva - va) + p2.now.size() <= file.size()) {
                    memcpy(&file[rawPtr + (rva - va)], p2.now.data(), p2.now.size()); done = true; break;
                }
            }
            (done ? applied : skipped)++;
        }
        std::ofstream o(out, std::ios::binary);
        o.write((const char*)file.data(), (std::streamsize)file.size());
        if (!o) return fail("cannot write " + out);
        return "\"ok\":true,\"applied\":" + std::to_string(applied) + ",\"skipped\":" + std::to_string(skipped) + ",\"path\":\"" + Esc(out) + "\"";
    }

    // ---- auto-assembler scripts (Cheat Engine): enabled scripts and what they hold ------------------------------
    struct Script { int id = 0; std::string text; liveaa::State st; };
    std::map<int, Script> scripts; int nextScript = 1;
    std::mutex injMu;                       // one remote system call at a time (seize / the debugger thread)
    uint64_t sysInsn = 0; int sysPid = 0;   // a 0f 05 in the target (seize route)
    std::vector<std::thread> reapers;       // delayed frees (dealloc)

#ifndef _WIN32
    // A system call in the target: through the debugger thread when it is attached, else a short seize.
    bool remote(long nr, const std::vector<uint64_t>& args, uint64_t& ret, std::string& err) {
        std::lock_guard<std::mutex> g(injMu);
        if (dbg && dbg->attached()) return dbg->remoteSyscall(nr, args, ret, err);
        if (sysPid != t.pid || !sysInsn) { sysInsn = liveinj::FindSyscallInsn(t.pid); sysPid = t.pid; }
        uint64_t sys = sysInsn;
        return liveinj::WithSeized(t.pid, [&](int tid, int& other, std::string& e) { return liveinj::Syscall(tid, sys, nr, args, ret, other, e); }, err);
    }
    static bool SysFailed(uint64_t r) { return r > (uint64_t)-4096; }
    // Memory inside the target: `at` 0 = anywhere; an address that is taken fails (0, err empty).
    uint64_t mapMem(uint64_t at, uint64_t size, std::string& err) {
        const uint64_t prot = 7, flags = 0x22 /* private | anonymous */, noReplace = 0x100000;
        uint64_t r = 0; if (!remote(9 /* mmap */, { at, size, prot, flags | (at ? noReplace : 0), (uint64_t)-1, 0 }, r, err)) return 0;
        if (SysFailed(r)) { if (!at) err = "mmap failed (errno " + std::to_string(-(int64_t)r) + ")"; return 0; }
        if (at && r != at) { uint64_t r2; remote(11 /* munmap */, { r, size }, r2, err); return 0; }   // an old kernel ignored the flag
        return r;
    }
    bool unmapMem(uint64_t at, uint64_t size, std::string& err) { uint64_t r = 0; return remote(11 /* munmap */, { at, size }, r, err) && !SysFailed(r); }
    bool protectMem(uint64_t at, uint64_t size, uint64_t prot, std::string& err) {
        uint64_t r = 0; if (!remote(10 /* mprotect */, { at, size, prot }, r, err)) return false;
        if (SysFailed(r)) { err = "mprotect failed (errno " + std::to_string(-(int64_t)r) + ")"; return false; }
        return true;
    }
#else
    uint64_t mapMem(uint64_t at, uint64_t size, std::string& err) { std::string e; uint64_t r = liveos::Alloc(t.pid, at, size, e); if (!r && !at) err = e; return r; }
    bool unmapMem(uint64_t at, uint64_t, std::string& err) { return liveos::Free(t.pid, at, err); }
    bool protectMem(uint64_t at, uint64_t size, uint64_t prot, std::string& err) { return liveos::Protect(t.pid, at, size, prot & 1, prot & 2, prot & 4, err); }
#endif

    bool allocIn(uint64_t size, bool hasNear, uint64_t near, bool dry, uint64_t& at, std::string& err) {
        size = (size + 0xFFF) & ~0xFFFull;
        // near: a free gap within 2 GB first. Under Wine there is none (it reserves the address space around the
        // images for itself): then anywhere, and the assembler reaches it with the absolute jump forms.
        std::vector<uint64_t> cand;
        if (hasNear) cand = liveinj::NearCandidates(t.pid, near, size);
        if (dry) { at = !cand.empty() ? cand[0] : hasNear ? 0x7F0000000000ull : 0x10000000ull; return true; }
        for (size_t i = 0; i < cand.size() && i < 12; ++i) {
            if ((at = mapMem(cand[i], size, err))) return true;
            if (!err.empty()) return false;
        }
        at = mapMem(0, size, err); return at != 0;
    }
    // dealloc: the bytes that jumped into it are already back; a thread may still be running inside it, so the
    // unmap waits two seconds.
    void freeLater(uint64_t addr, uint64_t size) {
        int pid = t.pid;
        reapers.emplace_back([this, addr, size, pid] {
            for (int i = 0; i < 20 && !quit; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(100));
            if (quit || t.pid != pid) return;
            std::string e; unmapMem(addr, (size + 0xFFF) & ~0xFFFull, e);
        });
    }

    bool aobIn(const std::string& mod, uint64_t lo, uint64_t hi, const std::vector<uint8_t>& p, const std::vector<uint8_t>& m, std::vector<uint64_t>& hits, std::string& err) {
        if (!mod.empty()) {
            bool found = false;
            for (auto& x : t.modules()) if (LowerS(x.name) == LowerS(mod)) { lo = std::max(lo, x.base); hi = std::min(hi, x.end); found = true; }
            if (!found) { err = "no module " + mod; return false; }
        }
        for (auto& r : t.maps()) {
            if (r.perm.empty() || r.perm[0] != 'r' || r.path == "[vvar]" || r.path == "[vsyscall]") continue;
            uint64_t a0 = std::max(r.lo, lo), a1 = std::min(r.hi, hi);
            if (a0 >= a1 || a1 - a0 < p.size()) continue;
            if (mod.empty() && r.perm.size() > 3 && r.perm[3] == 's') continue;   // shared mappings (other programs' too)
            const size_t chunk = 1 << 20;
            std::vector<uint8_t> b(chunk + p.size());
            for (uint64_t a = a0; a + p.size() <= a1; a += chunk) {
                size_t n = (size_t)std::min<uint64_t>(b.size(), a1 - a);
                size_t got = t.read(a, b.data(), n); if (dbg) dbg->overlay(a, b.data(), got);
                for (size_t i = 0; i + p.size() <= got; ++i) {
                    if (i >= chunk) break;
                    size_t k = 0; while (k < p.size() && (!m[k] || b[i + k] == p[k])) ++k;
                    if (k == p.size()) { hits.push_back(a + i); if (hits.size() >= 100) return true; }
                }
            }
        }
        return true;
    }

    liveaa::Host aaHost() {
        liveaa::Host h;
        h.read = [this](uint64_t a, void* b, size_t n) { size_t got = t.read(a, b, n); if (dbg) dbg->overlay(a, (uint8_t*)b, got); return got; };
        h.write = [this](uint64_t a, const void* b, size_t n, std::string& e) {
            if (dbg && dbg->swBpIn(a, n)) { e = "a breakpoint is set inside these bytes: remove it first"; return false; }
            return t.write(a, b, n);
        };
        h.alloc = [this](uint64_t size, bool hasNear, uint64_t near, bool dry, uint64_t& at, std::string& e) { return allocIn(size, hasNear, near, dry, at, e); };
        h.free = [this](uint64_t a, uint64_t n) { freeLater(a, n); };
        h.resolve = [this](const std::string& n, uint64_t& v) { std::string e; return Resolve(t, n, v, e); };
        h.aob = [this](const std::string& mod, uint64_t lo, uint64_t hi, const std::vector<uint8_t>& p, const std::vector<uint8_t>& m, std::vector<uint64_t>& hits, std::string& e) { return aobIn(mod, lo, hi, p, m, hits, e); };
        h.reg = [](const std::string& n, uint64_t v) { std::lock_guard<std::mutex> g(g_symMu); g_syms[LowerS(n)] = { n, v }; };
        h.unreg = [](const std::string& n) { std::lock_guard<std::mutex> g(g_symMu); g_syms.erase(LowerS(n)); };
        return h;
    }

    std::string aaOut(const liveaa::Out& o) {
        std::ostringstream x;
        x << "\"errors\":[";
        for (size_t i = 0; i < o.errors.size(); ++i) x << (i ? "," : "") << "{\"line\":" << o.errors[i].line << ",\"msg\":\"" << Esc(o.errors[i].msg) << "\"}";
        x << "],\"log\":[";
        for (size_t i = 0; i < o.log.size(); ++i) x << (i ? "," : "") << "\"" << Esc(o.log[i]) << "\"";
        x << "],\"blocks\":[";
        for (size_t i = 0; i < o.blocks.size(); ++i) x << (i ? "," : "") << "{\"addr\":\"" << Hex(o.blocks[i].addr) << "\",\"bytes\":\"" << HexBytes(o.blocks[i].bytes.data(), std::min<size_t>(o.blocks[i].bytes.size(), 4096)) << "\",\"size\":" << o.blocks[i].bytes.size() << ",\"line\":" << o.blocks[i].line << "}";
        x << "],\"allocs\":[";
        for (size_t i = 0; i < o.allocs.size(); ++i) x << (i ? "," : "") << "{\"name\":\"" << Esc(o.allocs[i].name) << "\",\"addr\":\"" << Hex(o.allocs[i].addr) << "\",\"size\":" << o.allocs[i].size << "}";
        x << "]";
        return x.str();
    }
    std::string aaError(const liveaa::Out& o) {
        if (o.errors.empty()) return "the script failed";
        auto& e = o.errors.front();
        return (e.line > 0 ? "line " + std::to_string(e.line) + ": " : std::string()) + e.msg;
    }

    std::string scriptCmd(const std::string& cmd, const rmjson::Value& r) {
        auto fail = [&](const std::string& e) { return std::string("\"ok\":false,\"error\":\"") + Esc(e) + "\""; };
        if (cmd == "aa_check") {
            liveaa::Out o; bool ok = liveaa::Check(r["script"].str(), aaHost(), o);
            return std::string("\"ok\":true,\"valid\":") + (ok ? "true" : "false") + (ok ? std::string() : ",\"error\":\"" + Esc(aaError(o)) + "\"") + "," + aaOut(o);
        }
        if (cmd == "aa_enable") {
            Script sc2; sc2.id = nextScript++; sc2.text = r["script"].str();
            liveaa::Out o;
            if (!liveaa::Run(sc2.text, true, false, aaHost(), sc2.st, o)) return fail(aaError(o)) + "," + aaOut(o);
            int id = sc2.id; scripts[id] = std::move(sc2);
            return "\"ok\":true,\"script\":" + std::to_string(id) + "," + aaOut(o);
        }
        if (cmd == "aa_disable") {
            auto it = scripts.find((int)Num(r["script"]));
            if (it == scripts.end()) return fail("no enabled script #" + std::to_string(Num(r["script"])));
            liveaa::Out o;
            if (!liveaa::Run(it->second.text, false, false, aaHost(), it->second.st, o)) return fail(aaError(o)) + "," + aaOut(o);
            scripts.erase(it);
            return "\"ok\":true," + aaOut(o);
        }
        if (cmd == "aa_list") {
            std::ostringstream o; o << "\"ok\":true,\"scripts\":[";
            bool first = true;
            for (auto& [id, sc2] : scripts) { o << (first ? "" : ",") << "{\"script\":" << id << ",\"allocs\":" << sc2.st.allocs.size() << ",\"writes\":" << sc2.st.writes.size() << "}"; first = false; }
            o << "],\"symbols\":[";
            { std::lock_guard<std::mutex> g(g_symMu); first = true; for (auto& [k, v] : g_syms) { o << (first ? "" : ",") << "{\"name\":\"" << Esc(v.first) << "\",\"addr\":\"" << Hex(v.second) << "\"}"; first = false; } }
            o << "]"; return o.str();
        }
        if (cmd == "aa_template") return aaTemplate(r);
        return fail("unknown command '" + cmd + "'");
    }

    // Cheat Engine's "Code injection" / "AOB injection" templates for an address: a jump to new memory that runs
    // the instructions it replaced (RIP-relative operands rewritten as absolute addresses, which the assembler
    // turns back into [rip+d] from the new place) and jumps back.
    std::string aaTemplate(const rmjson::Value& r) {
        auto fail = [&](const std::string& e) { return std::string("\"ok\":false,\"error\":\"") + Esc(e) + "\""; };
        uint64_t a = 0; std::string err;
        if (!Resolve(t, r["addr"].str(), a, err)) return fail("address: " + err);
        std::string kind = r["kind"].str().empty() ? "aob" : r["kind"].str();
        Module mod{}; bool inMod = false;
        for (auto& m : t.modules()) if (a >= m.base && a < m.end) { mod = m; inMod = true; }
        std::string where = inMod ? "\"" + mod.name + "\"+" + Hex(a - mod.base).substr(2) : Hex(a).substr(2);
        csh h; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) return fail("capstone");
        cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
        std::vector<uint8_t> b(160); size_t got = t.read(a, b.data(), b.size()); if (dbg) dbg->overlay(a, b.data(), got);
        struct In { uint64_t addr; size_t size; std::string text; };
        std::vector<In> ins;
        { const uint8_t* code = b.data(); size_t left = got; uint64_t at = a; cs_insn* in = cs_malloc(h);
          while (ins.size() < 24 && left && cs_disasm_iter(h, &code, &left, &at, in)) {
              std::string ops = in->op_str;
              for (uint8_t k = 0; k < in->detail->x86.op_count; ++k) {
                  auto& op = in->detail->x86.operands[k];
                  if (op.type != X86_OP_MEM || op.mem.base != X86_REG_RIP) continue;
                  uint64_t abs = in->address + in->size + (uint64_t)op.mem.disp;
                  size_t p = ops.find("[rip"); size_t q = p == std::string::npos ? p : ops.find(']', p);
                  if (q != std::string::npos) ops = ops.substr(0, p) + "[" + Hex(abs) + "]" + ops.substr(q + 1);
              }
              ins.push_back({ in->address, in->size, std::string(in->mnemonic) + (ops.empty() ? "" : " " + ops) });
          }
          cs_free(in, 1); }
        cs_close(&h);
        // the jump in: 5 bytes when new memory can be near (rel32), else the 14-byte absolute form
        size_t need = liveinj::NearCandidates(t.pid, a, 0x1000).empty() ? 14 : 5;
        size_t n = 0, cover = 0;
        while (n < ins.size() && cover < need) cover += ins[n++].size;
        if (cover < need) return fail("cannot decode " + std::to_string(need) + " bytes of instructions at " + Hex(a));
        for (size_t i = 0; i < n; ++i) {
            const std::string& x = ins[i].text;
            if ((x.compare(0, 3, "ret") == 0 || x.compare(0, 4, "jmp ") == 0 || x.compare(0, 4, "int3") == 0) && i + 1 < n)
                return fail("the function ends inside the " + std::to_string(need) + " bytes the jump needs: pick another address");
        }
        std::ostringstream orig, db, cmt;
        for (size_t i = 0; i < n; ++i) orig << "  " << ins[i].text << "\n";
        db << "  db"; for (size_t i = 0; i < cover; ++i) { char x[4]; snprintf(x, sizeof x, " %02X", b[i]); db << x; } db << "\n";
        for (size_t i = 0; i < n; ++i) cmt << "  // " << ins[i].text << "\n";
        std::string nops = cover > need ? "  nop " + std::to_string(cover - need) + "\n" : "";
        std::string back = Hex(cover).substr(2);
        std::ostringstream s;
        std::string note;
        // AOB: the replaced bytes, then whole instructions after them, until the pattern is unique in the module
        std::string pat; std::string sym = "INJECT_" + (inMod ? Hex(a - mod.base).substr(2) : Hex(a).substr(2));
        if (kind == "aob") {
            if (!inMod) { kind = "code"; note = "not inside a module: a code injection instead"; }
            else {
                size_t len = cover, k = n; bool unique = false;
                for (;;) {
                    std::vector<uint8_t> p(b.begin(), b.begin() + (long)len), m(len, 1); std::vector<uint64_t> hits; std::string e;
                    aobIn(mod.name, 0, ~0ull, p, m, hits, e);
                    if (hits.size() == 1) { unique = true; break; }
                    if (k >= ins.size() || len + ins[k].size > 64) break;
                    len += ins[k++].size;
                }
                if (!unique) { kind = "code"; note = "no unique byte pattern within 64 bytes: a code injection instead"; }
                else { std::ostringstream ps; for (size_t i = 0; i < len; ++i) { char x[4]; snprintf(x, sizeof x, "%s%02X", i ? " " : "", b[i]); ps << x; } pat = ps.str(); }
            }
        }
        if (kind == "aob") {
            s << "// AOB injection at " << where << " (reverseme-live)\n"
              << "[ENABLE]\n"
              << "aobscanmodule(" << sym << "," << mod.name << "," << pat << ")\n"
              << "alloc(newmem,$1000," << sym << ")\n"
              << "label(code)\n\n"
              << "newmem:\n  // your code here\n\n"
              << "code:\n" << orig.str() << "  jmp " << sym << "+" << back << "\n\n"
              << sym << ":\n  jmp newmem\n" << nops
              << "registersymbol(" << sym << ")\n\n"
              << "[DISABLE]\n"
              << sym << ":\n" << db.str() << cmt.str()
              << "unregistersymbol(" << sym << ")\n"
              << "dealloc(newmem)\n";
        } else {
            s << "// Code injection at " << where << " (reverseme-live)\n"
              << "[ENABLE]\n"
              << "alloc(newmem,$1000," << where << ")\n"
              << "label(originalcode)\nlabel(exit)\n\n"
              << "newmem:\n  // your code here\n\n"
              << "originalcode:\n" << orig.str() << "\n"
              << "exit:\n  jmp " << where << "+" << back << "\n\n"
              << where << ":\n  jmp newmem\n" << nops << "\n"
              << "[DISABLE]\n"
              << where << ":\n" << db.str() << cmt.str()
              << "dealloc(newmem)\n";
        }
        return "\"ok\":true,\"kind\":\"" + kind + "\",\"script\":\"" + Esc(s.str()) + "\",\"note\":\"" + Esc(note) + "\"";
    }

    // ---- process views: memory map, modules, threads --------------------------------------------------------------
    struct Sec { std::string name; uint64_t va = 0, size = 0; uint32_t chars = 0; };
    // The section table and entry point of a mapped PE image, read from the process (the headers Wine mapped).
    bool peHeaders(uint64_t base, std::vector<Sec>& secs, uint64_t& entry, uint64_t& imageSize) {
        uint8_t h[0x1000]; if (t.read(base, h, sizeof h) != sizeof h || h[0] != 'M' || h[1] != 'Z') return false;
        uint32_t lfa; memcpy(&lfa, h + 0x3C, 4); if (lfa > sizeof h - 0x108 || memcmp(h + lfa, "PE\0\0", 4) != 0) return false;
        uint16_t nsec, optSz; memcpy(&nsec, h + lfa + 6, 2); memcpy(&optSz, h + lfa + 20, 2);
        uint32_t ep, isz; memcpy(&ep, h + lfa + 24 + 16, 4); memcpy(&isz, h + lfa + 24 + 56, 4);
        entry = ep ? base + ep : 0; imageSize = isz;
        size_t sh = lfa + 24 + optSz;
        for (uint16_t i = 0; i < nsec && sh + 40 * (i + 1) <= sizeof h; ++i) {
            Sec x; char nm[9] = {}; memcpy(nm, h + sh + 40 * i, 8); x.name = nm;
            uint32_t vs, va; memcpy(&vs, h + sh + 40 * i + 8, 4); memcpy(&va, h + sh + 40 * i + 12, 4);
            memcpy(&x.chars, h + sh + 40 * i + 36, 4);
            x.va = base + va; x.size = vs; secs.push_back(x);
        }
        return true;
    }
    // Each thread's stack pointer and pc, without the debugger: /proc/<pid>/task/<tid>/syscall ("nr args.. sp pc",
    // or "-1 sp pc" when not in a system call; "running" when it is on a CPU). Windows: each thread's context.
    struct ThreadInfo { int tid = 0; std::string name, state; uint64_t sp = 0, pc = 0; };
    std::vector<ThreadInfo> procThreads() {
        std::vector<ThreadInfo> v;
#ifndef _WIN32
        std::string base = "/proc/" + std::to_string(t.pid) + "/task";
        if (DIR* d = opendir(base.c_str())) {
            while (dirent* e = readdir(d)) {
                if (!isdigit((unsigned char)e->d_name[0])) continue;
                ThreadInfo ti; ti.tid = atoi(e->d_name);
                std::string tb = base + "/" + e->d_name;
                { std::ifstream f(tb + "/comm"); std::getline(f, ti.name); }
                { std::ifstream f(tb + "/stat"); std::string st; std::getline(f, st); size_t rp = st.rfind(')'); if (rp != std::string::npos && rp + 2 < st.size()) ti.state = st.substr(rp + 2, 1); }
                { std::ifstream f(tb + "/syscall"); std::string line; std::getline(f, line);
                  std::istringstream is(line); std::vector<std::string> w; std::string x; while (is >> x) w.push_back(x);
                  if (w.size() >= 3) { ti.sp = strtoull(w[w.size() - 2].c_str(), nullptr, 16); ti.pc = strtoull(w.back().c_str(), nullptr, 16); } }
                v.push_back(ti);
            }
            closedir(d);
        }
        std::sort(v.begin(), v.end(), [](const ThreadInfo& a, const ThreadInfo& b) { return a.tid < b.tid; });
#else
        for (auto& x : liveos::Threads(t.pid)) v.push_back({ x.tid, x.name, x.state, x.sp, x.pc });
#endif
        return v;
    }

    // ---- references (x64dbg's Search for: string references, intermodular calls, a constant / address) -----------
    struct RefRow { uint64_t addr = 0, target = 0; std::string text, value; };
    std::mutex refMu; std::vector<RefRow> refRows; std::thread refThread;
    std::atomic<bool> refRunning{false}, refCancel{false}; std::atomic<uint64_t> refDone{0}, refTotal{0};
    std::string refErr, refKind;
    // ---- profile (in-process perf sampler, shared liveperf::Run; docs/PROFILE.md §5) --------------
    std::thread profThread;
    std::atomic<bool> profRunning{false};
    volatile sig_atomic_t profCancel = 0;        // liveperf::Run polls this
    std::atomic<uint64_t> profDropped{0};
    std::mutex profMu;                           // guards profRaw + profPcInfo + profErr
    std::string profEvent;
    std::string profErr;                         // why the perf run stopped early (e.g. perf_event_open denied); "" = fine
    struct ProfRaw { int tid; std::vector<uint64_t> pcs; };
    std::vector<ProfRaw> profRaw;
    std::map<uint64_t, std::pair<uint64_t, std::string>> profPcInfo;   // pc -> (func start, module)
    std::map<uint64_t, std::map<uint32_t, std::string>> exportCache;   // module base -> rva -> export name

    // A module's export names, read from the process (Wine's builtin DLLs export the same names as Windows').
    std::recursive_mutex exportMu;   // the references thread and the debugger thread (load callback) use it too
    const std::map<uint32_t, std::string>& exportsOf(uint64_t base) {
        std::lock_guard<std::recursive_mutex> g(exportMu);
        auto it = exportCache.find(base); if (it != exportCache.end()) return it->second;
        auto& out = exportCache[base];
        uint32_t lfa = 0, rva = 0, size = 0;
        if (t.read(base + 0x3C, &lfa, 4) != 4 || t.read(base + lfa + 24 + 112, &rva, 4) != 4 || t.read(base + lfa + 24 + 116, &size, 4) != 4 || !rva) return out;
        uint32_t d[10]; if (t.read(base + rva, d, sizeof d) != sizeof d) return out;
        uint32_t nFuncs = d[5], nNames = d[6], aFuncs = d[7], aNames = d[8], aOrds = d[9];
        if (nNames > 200000 || nFuncs > 200000) return out;
        std::vector<uint32_t> funcs(nFuncs), names(nNames); std::vector<uint16_t> ords(nNames);
        t.read(base + aFuncs, funcs.data(), nFuncs * 4); t.read(base + aNames, names.data(), nNames * 4); t.read(base + aOrds, ords.data(), nNames * 2);
        for (uint32_t i = 0; i < nNames; ++i) {
            if (ords[i] >= nFuncs) continue;
            uint32_t f = funcs[ords[i]]; if (f >= rva && f < rva + size) continue;   // a forwarder string, not code
            char nm[128] = {}; t.read(base + names[i], nm, sizeof nm - 1);
            if (nm[0] && !out.count(f)) out[f] = nm;
        }
        return out;
    }
    // A string at an address: ASCII (4+ printable) or UTF-16LE (4+ printable), as display text; "" = none.
    std::string stringAt(uint64_t a) {
        uint8_t b[256]; size_t got = t.read(a, b, sizeof b); if (got < 5) return "";
        size_t n = 0; while (n < got && (isprint(b[n]) || b[n] == '\n' || b[n] == '\r' || b[n] == '\t')) ++n;
        if (n >= 4 && (n == got || b[n] == 0)) { std::string s((char*)b, std::min<size_t>(n, 200)); return "\"" + s + (n > 200 ? "...\"" : "\""); }
        size_t w = 0; while (2 * w + 1 < got && b[2 * w + 1] == 0 && (isprint(b[2 * w]) || b[2 * w] == '\n')) ++w;
        if (w >= 4 && (2 * w + 1 >= got || (b[2 * w] == 0 && b[2 * w + 1] == 0))) { std::string s; for (size_t i = 0; i < std::min<size_t>(w, 200); ++i) s += (char)b[2 * i]; return "L\"" + s + "\""; }
        return "";
    }
    std::string symbolAt(const std::vector<Module>& mods, uint64_t a) {
        const Module* m = ModOf(mods, a); if (!m) return "";
        auto& ex = exportsOf(m->base);
        auto it = ex.find((uint32_t)(a - m->base));
        if (it != ex.end()) return m->name + "!" + it->second;
        return m->name + "+" + Hex(a - m->base).substr(2);   // (the search thread does not touch the store cache)
    }

    void refsRun(Module mod, std::string kind, uint64_t value) {
        auto mods = t.modules();
        std::vector<Sec> secs; uint64_t ep, isz;
        std::vector<std::pair<uint64_t, uint64_t>> code;
        if (peHeaders(mod.base, secs, ep, isz)) for (auto& x : secs) if (x.chars & 0x20000000) code.push_back({ x.va, x.va + x.size });
        if (code.empty()) for (auto& m : t.maps()) if (m.lo >= mod.base && m.lo < mod.end && m.perm.size() > 2 && m.perm[2] == 'x') code.push_back({ m.lo, m.hi });
        uint64_t total = 0; for (auto& c : code) total += c.second - c.first;
        refTotal = total; refDone = 0;
        csh h; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) { refErr = "capstone"; refRunning = false; return; }
        cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
        cs_insn* in = cs_malloc(h);
        std::vector<RefRow> found;
        const size_t chunk = 1 << 20;
        std::vector<uint8_t> buf(chunk + 16);
        for (auto& [lo, hi] : code) {
            for (uint64_t a = lo; a < hi && !refCancel; ) {
                size_t n = (size_t)std::min<uint64_t>(buf.size(), hi - a);
                size_t got = t.read(a, buf.data(), n); if (dbg) dbg->overlay(a, buf.data(), got);
                if (!got) { a += 0x1000; refDone += 0x1000; continue; }
                const uint8_t* p = buf.data(); size_t left = got; uint64_t at = a;
                size_t stop = got > 16 && a + got < hi ? got - 16 : got;   // keep 16 bytes for the next chunk (an instruction across)
                while ((size_t)(p - buf.data()) < stop) {
                    if (!cs_disasm_iter(h, &p, &left, &at, in)) { ++p; --left; ++at; continue; }
                    auto& x = in->detail->x86;
                    bool call = cs_insn_group(h, in, CS_GRP_CALL), jump = cs_insn_group(h, in, CS_GRP_JUMP);
                    uint64_t ripT = 0, imm = 0, br = 0; bool hasImm = false; int64_t disp = 0; bool hasDisp = false;
                    for (uint8_t k = 0; k < x.op_count; ++k) {
                        auto& op = x.operands[k];
                        if (op.type == X86_OP_MEM && op.mem.base == X86_REG_RIP) ripT = in->address + in->size + (uint64_t)op.mem.disp;
                        else if (op.type == X86_OP_MEM) { disp = op.mem.disp; hasDisp = true; }
                        if (op.type == X86_OP_IMM) { if (call || jump) br = (uint64_t)op.imm; else { imm = (uint64_t)op.imm; hasImm = true; } }
                    }
                    RefRow row; row.addr = in->address; row.text = std::string(in->mnemonic) + (in->op_str[0] ? " " : "") + in->op_str;
                    if (kind == "strings") {
                        uint64_t tgt = ripT ? ripT : (hasImm && imm > 0x10000 ? imm : 0);
                        if (tgt && !call && !jump) { std::string sv = stringAt(tgt); if (!sv.empty()) { row.target = tgt; row.value = sv; found.push_back(row); } }
                    } else if (kind == "calls") {
                        uint64_t tgt = 0;
                        if (br && (call || in->id == X86_INS_JMP)) tgt = br;
                        else if (ripT && (call || in->id == X86_INS_JMP)) { uint64_t v = 0; if (t.read(ripT, &v, 8) == 8) tgt = v; }   // through the import table
                        if (tgt && !(tgt >= mod.base && tgt < mod.end) && ModOf(mods, tgt)) { row.target = tgt; row.value = symbolAt(mods, tgt); found.push_back(row); }
                    } else {   // a constant or an address: an immediate, a displacement, a RIP-relative target, a branch target
                        if ((hasImm && imm == value) || (hasDisp && (uint64_t)disp == value) || ripT == value || br == value) { row.target = value; row.value = ripT == value || br == value ? symbolAt(mods, value) : ""; found.push_back(row); }
                    }
                    if (found.size() >= 200000) break;
                }
                uint64_t adv = (uint64_t)(p - buf.data());
                if (!adv) adv = 1;
                a += adv; refDone += adv;
                { std::lock_guard<std::mutex> g(refMu); refRows.insert(refRows.end(), found.begin(), found.end()); }
                found.clear();
            }
        }
        cs_free(in, 1); cs_close(&h);
        refRunning = false;
    }

    // ---- debugging sessions: breakpoints saved per module file, restored when the module is there again ----------
    std::mutex sessMu;
    std::set<std::string> sessRestored;   // module paths whose saved breakpoints were restored in this process
    std::set<std::string> sessKnown;      // module paths that have (had) a saved session: written even when emptied
    bool excHooked = false, loadHooked = false;
    std::string breakOnLoadFilter;
    void resetSessions() { std::lock_guard<std::mutex> g(sessMu); sessRestored.clear(); excHooked = loadHooked = false; }

    uint64_t exportAddr(const std::string& mod, const std::string& fn) {
        for (auto& m : t.modules()) if (LowerS(m.name) == mod) for (auto& [rva, n] : exportsOf(m.base)) if (n == fn) return m.base + rva;
        return 0;
    }

    // Saved breakpoints of every module present that were not restored yet. Runs on the server thread (attach) or on
    // the debugger thread with the program stopped (entry point, a module load): dbg->addBp runs inline there.
    int restoreSessions() {
        if (!g_sessLoad || !dbg) return 0;
        int n = 0;
        for (auto& m : t.modules()) {
            { std::lock_guard<std::mutex> g(sessMu); if (sessRestored.count(m.path)) continue; sessRestored.insert(m.path); }
            std::string js = g_sessLoad(m.name, m.path);
            if (js.empty()) continue;
            rmjson::Value v; std::string err;
            if (!rmjson::Parse(js, v, err) || !v["breakpoints"].isArr()) { dbg->note("session file for " + m.name + " unreadable: " + err); continue; }
            { std::lock_guard<std::mutex> g(sessMu); sessKnown.insert(m.path); }
            for (size_t i = 0; i < v["breakpoints"].size(); ++i) {
                const rmjson::Value& x = v["breakpoints"][i];
                livedbg::Bp b;
                std::string k = x["kind"].str();
                b.kind = k == "hw" ? livedbg::Kind::HwExec : k == "write" ? livedbg::Kind::HwWrite : k == "access" ? livedbg::Kind::HwAccess : livedbg::Kind::Sw;
                b.addr = m.base + strtoull(x["rva"].str().c_str(), nullptr, 16);
                b.addrExpr = m.name + "+" + x["rva"].str().substr(x["rva"].str().compare(0, 2, "0x") == 0 ? 2 : 0);
                b.size = x.has("size") ? (int)x["size"].num() : 1;
                b.cond = x["cond"].str(); b.log = x["log"].str();
                std::string a = x["action"].str();
                b.action = a == "log" ? livedbg::Action::Log : a == "count" ? livedbg::Action::Count : livedbg::Action::Break;
                b.enabled = x["enabled"].boolean(true); b.oneshot = x["oneshot"].boolean(false);
                std::string res = dbg->addBp(b);
                if (res.find("\"ok\":true") != std::string::npos) ++n; else dbg->note("could not restore the breakpoint at " + b.addrExpr + ": " + res);
            }
        }
        if (n) dbg->note("restored " + std::to_string(n) + " breakpoint(s) saved for this program's modules");
        return n;
    }

    // After a breakpoint changed: each module's breakpoints to its session file.
    void saveSessions() {
        if (!g_sessSave || !dbg) return;
        rmjson::Value v; std::string err;
        std::string js = "{" + dbg->listBps() + "}";
        if (!rmjson::Parse(js, v, err)) return;
        auto mods = t.modules();
        std::map<std::string, std::vector<std::string>> per;   // module path -> entries
        std::map<std::string, const Module*> byPath;
        for (size_t i = 0; i < v["bps"].size(); ++i) {
            const rmjson::Value& b = v["bps"][i];
            uint64_t a = strtoull(b["addr"].str().c_str(), nullptr, 16);
            const Module* m = ModOf(mods, a); if (!m) continue;   // only what is inside a module file survives a restart
            byPath[m->path] = m;
            std::ostringstream e;
            e << "{\"rva\":\"" << Hex(a - m->base) << "\",\"kind\":\"" << b["kind"].str() << "\",\"size\":" << (int)b["size"].num() << ",\"cond\":\"" << Esc(b["cond"].str())
              << "\",\"log\":\"" << Esc(b["log"].str()) << "\",\"action\":\"" << b["action"].str() << "\",\"enabled\":" << (b["enabled"].boolean(true) ? "true" : "false")
              << ",\"oneshot\":" << (b["oneshot"].boolean(false) ? "true" : "false") << "}";
            per[m->path].push_back(e.str());
        }
        std::set<std::string> paths;
        { std::lock_guard<std::mutex> g(sessMu); paths = sessKnown; }
        for (auto& [p2, _] : per) paths.insert(p2);
        for (auto& p2 : paths) {
            const Module* m = nullptr; for (auto& x : mods) if (x.path == p2) m = &x;
            if (!m) continue;
            std::ostringstream o; o << "{\"format\":\"reverseme-live-breakpoints-1\",\"module\":\"" << Esc(m->name) << "\",\"breakpoints\":[";
            auto it = per.find(p2);
            if (it != per.end()) for (size_t i = 0; i < it->second.size(); ++i) o << (i ? "," : "") << it->second[i];
            o << "]}";
            if (g_sessSave(m->name, m->path, o.str())) { std::lock_guard<std::mutex> g(sessMu); sessKnown.insert(p2); }
        }
    }

    // The debugger's load callback: hooks once ntdll is there, then the saved breakpoints of what is mapped now.
    void onModuleEvent(const std::string&) {
        if (!excHooked) excHooked = installExceptionHooks().find("not loaded") == std::string::npos;
        if (!loadHooked) { uint64_t ldr = exportAddr("ntdll.dll", "LdrLoadDll"); if (ldr) loadHooked = dbg->setLoadHook(ldr).find("\"ok\":true") != std::string::npos; }
        restoreSessions();
    }

    // ntdll!KiUserExceptionDispatcher (every exception the program sees) and UnhandledExceptionFilter (one nobody
    // handled), from the export tables in memory. "" = installed; else what is missing.
    std::string installExceptionHooks() {
        uint64_t ki = exportAddr("ntdll.dll", "KiUserExceptionDispatcher");
        uint64_t uef = exportAddr("kernelbase.dll", "UnhandledExceptionFilter"); if (!uef) uef = exportAddr("kernel32.dll", "UnhandledExceptionFilter");
        uint64_t raise = exportAddr("ntdll.dll", "RtlRaiseException");
        if (!ki && !uef) return "ntdll.dll is not loaded yet: exceptions are not caught";
        std::string res = dbg->setExceptionHooks(ki, uef, raise);
        if (res.find("\"ok\":false") != std::string::npos) return res;
        return !ki ? "no KiUserExceptionDispatcher: faults are caught only when unhandled" : !raise ? "no RtlRaiseException: software exceptions are caught only when unhandled" : !uef ? "no UnhandledExceptionFilter: unhandled exceptions show as first chance only" : "";
    }

    std::string refsCmd(const std::string& cmd, const rmjson::Value& r) {
        auto fail = [&](const std::string& e) { return std::string("\"ok\":false,\"error\":\"") + Esc(e) + "\""; };
        if (cmd == "refs_start") {
            if (refRunning) return fail("a search is running");
            if (refThread.joinable()) refThread.join();
            std::string kind = r["kind"].str();
            if (kind != "strings" && kind != "calls" && kind != "constant") return fail("kind: strings | calls | constant");
            uint64_t value = 0; std::string err;
            if (kind == "constant" && !Resolve(t, r["value"].str(), value, err)) return fail("value: " + err);
            Module mod{}; bool ok = false; std::string want = LowerS(r["module"].str());
            for (auto& m : t.modules()) if (LowerS(m.name) == want) { mod = m; ok = true; }
            if (!ok) return fail("no module " + r["module"].str());
            { std::lock_guard<std::mutex> g(refMu); refRows.clear(); }
            refErr.clear(); refKind = kind; refCancel = false; refRunning = true;
            refThread = std::thread([this, mod, kind, value] { refsRun(mod, kind, value); });
            return "\"ok\":true";
        }
        if (cmd == "refs_status") {
            std::lock_guard<std::mutex> g(refMu);
            return std::string("\"ok\":true,\"running\":") + (refRunning ? "true" : "false") + ",\"done\":" + std::to_string(refDone.load()) + ",\"total\":" + std::to_string(refTotal.load())
                 + ",\"count\":" + std::to_string(refRows.size()) + ",\"error\":\"" + Esc(refErr) + "\"";
        }
        if (cmd == "refs_results") {
            std::lock_guard<std::mutex> g(refMu);
            size_t from = (size_t)Num(r["from"]), n = (size_t)std::min<uint64_t>(r.has("count") ? Num(r["count"]) : 500, 5000);
            std::string f = LowerS(r["filter"].str());
            std::ostringstream o; o << "\"ok\":true,\"rows\":["; size_t k = 0, matched = 0;
            for (auto& x : refRows) {
                if (!f.empty() && LowerS(x.text).find(f) == std::string::npos && LowerS(x.value).find(f) == std::string::npos) continue;
                if (matched++ < from) continue;
                if (k >= n) continue;
                o << (k ? "," : "") << "{\"addr\":\"" << Hex(x.addr) << "\",\"text\":\"" << Esc(x.text) << "\",\"target\":\"" << (x.target ? Hex(x.target) : std::string()) << "\",\"value\":\"" << Esc(x.value) << "\"}";
                ++k;
            }
            o << "],\"matched\":" << matched; return o.str();
        }
        if (cmd == "refs_cancel") { refCancel = true; return "\"ok\":true"; }
        return fail("unknown command '" + cmd + "'");
    }

    std::string viewCmd(const std::string& cmd, const rmjson::Value& r) {
        auto fail = [&](const std::string& e) { return std::string("\"ok\":false,\"error\":\"") + Esc(e) + "\""; };
        if (cmd == "memmap") {
            auto mods = t.modules();
            std::map<uint64_t, std::vector<Sec>> secs;
            for (auto& m : mods) { std::vector<Sec> v; uint64_t ep, isz; if (peHeaders(m.base, v, ep, isz)) secs[m.base] = v; }
            // stacks: each thread's sp (the debugger's registers when stopped, else /proc)
            std::vector<std::pair<uint64_t, int>> sps;
            for (auto& ti : procThreads()) if (ti.sp) sps.push_back({ ti.sp, ti.tid });
            std::ostringstream o; o << "\"ok\":true,\"regions\":["; bool first = true;
            for (auto& m : t.maps()) {
                std::string mod, sec, info;
                for (auto& md : mods) if (m.lo >= md.base && m.lo < md.end) {
                    mod = md.name;
                    if (m.lo == md.base) sec = "PE header";
                    for (auto& x : secs[md.base]) if (m.lo < x.va + std::max<uint64_t>(x.size, 1) && x.va < m.hi) { sec += (sec.empty() ? "" : ",") + x.name; }
                }
                for (auto& [sp, tid] : sps) if (sp >= m.lo && sp < m.hi) info = "stack of thread " + std::to_string(tid);
                if (m.path == "[heap]") info = "heap (the C runtime's)";
                o << (first ? "" : ",") << "{\"base\":\"" << Hex(m.lo) << "\",\"size\":" << (m.hi - m.lo) << ",\"perm\":\"" << m.perm << "\",\"path\":\"" << Esc(m.path)
                  << "\",\"module\":\"" << Esc(mod) << "\",\"section\":\"" << Esc(sec) << "\",\"info\":\"" << Esc(info) << "\"}";
                first = false;
            }
            o << "]"; return o.str();
        }
        if (cmd == "protect") {   // x64dbg "Set page rights": inside the process
            uint64_t a = 0; std::string err;
            if (!Resolve(t, r["addr"].str(), a, err)) return fail("address: " + err);
            uint64_t size = r.has("size") ? Num(r["size"]) : 0x1000;
            std::string pm = r["perm"].str(); uint64_t prot = 0;
            for (char c : pm) { if (c == 'r') prot |= 1; else if (c == 'w') prot |= 2; else if (c == 'x') prot |= 4; else if (c != '-') return fail("perm: letters r w x (e.g. rwx, r-x, ---)"); }
            uint64_t lo = a & ~0xFFFull, hi = (a + std::max<uint64_t>(size, 1) + 0xFFF) & ~0xFFFull;
            if (!protectMem(lo, hi - lo, prot, err)) return fail(err);
            return "\"ok\":true,\"base\":\"" + Hex(lo) + "\",\"size\":" + std::to_string(hi - lo);
        }
        if (cmd == "modlist") {
            std::ostringstream o; o << "\"ok\":true,\"modules\":["; bool first = true;
            for (auto& m : t.modules()) {
                std::vector<Sec> v; uint64_t ep = 0, isz = 0; peHeaders(m.base, v, ep, isz);
                o << (first ? "" : ",") << "{\"name\":\"" << Esc(m.name) << "\",\"base\":\"" << Hex(m.base) << "\",\"size\":" << (isz ? isz : m.end - m.base)
                  << ",\"entry\":\"" << (ep ? Hex(ep) : std::string()) << "\",\"path\":\"" << Esc(m.path) << "\",\"sections\":" << v.size() << "}";
                first = false;
            }
            o << "]"; return o.str();
        }
        if (cmd == "callstack") {
            if (!dbg || !dbg->attached()) return fail("the call stack needs the debugger: attach it and pause the program");
            uint64_t regs[16], rip = 0, gs = 0; int tid = 0; std::string err;
            if (!dbg->rawRegs((int)Num(r["tid"]), regs, rip, gs, tid, err)) return fail(err);
            auto mods = t.modules();
            std::vector<liveunwind::ModuleRange> mr; for (auto& m : mods) mr.push_back({ m.name, m.base, m.end });
            auto rd = [this](uint64_t a, void* b, size_t n) { size_t got = t.read(a, b, n); if (dbg) dbg->overlay(a, (uint8_t*)b, got); return got; };
            int maxF = (int)std::min<uint64_t>(r.has("max") ? Num(r["max"]) : 64, 256);
            uint64_t eregs[16], erip = 0;
            bool fromExc = dbg->excContext(tid, eregs, erip);
            if (fromExc) { memcpy(regs, eregs, sizeof regs); rip = erip; }   // stopped on an exception at the dispatcher: the stack where it happened
            auto frames = liveunwind::Walk(regs, rip, mr, rd, maxF);
            if (fromExc && !frames.empty()) frames[0].how = "exception";
            // Stopped in Wine's Unix side (a system call): its stack is not the program's. Wine keeps the program's
            // registers in the thread's syscall frame, as a machine frame (rip, cs 0x33, eflags, rsp, ss 0x2b); the
            // TEB (gs base) gives the program's stack bounds to check rsp against. Unwind the program from there.
            if (!ModOf(mods, rip) && gs) {
                uint64_t stackBase = 0, stackLimit = 0; t.read(gs + 8, &stackBase, 8); t.read(gs + 16, &stackLimit, 8);
                uint64_t wrip = 0, wrsp = 0;
                for (uint64_t off = 0x2F0; off < 0x400 && !wrip && stackBase > stackLimit; off += 8) {
                    uint64_t pf = 0; if (t.read(gs + off, &pf, 8) != 8 || pf < 0x10000) continue;
                    uint64_t fr[64]; size_t got = t.read(pf, fr, sizeof fr) / 8;
                    for (size_t i = 0; i + 4 < got; ++i)
                        if (fr[i + 1] == 0x33 && fr[i + 4] == 0x2B && (fr[i + 2] & 2) && fr[i + 3] >= stackLimit && fr[i + 3] < stackBase && ModOf(mods, fr[i])) { wrip = fr[i]; wrsp = fr[i + 3]; break; }
                }
                if (wrip) {
                    uint64_t r2[16]; memcpy(r2, regs, sizeof r2); r2[4] = wrsp;
                    auto pe = liveunwind::Walk(r2, wrip, mr, rd, maxF);
                    if (!pe.empty()) pe[0].how = "Wine syscall frame";
                    frames.resize(1); frames[0].how = "rip (Wine's Unix side)";
                    frames.insert(frames.end(), pe.begin(), pe.end());
                }
            }
            auto maps = t.maps();
            std::ostringstream o; o << "\"ok\":true,\"tid\":" << tid << ",\"frames\":[";
            for (size_t i = 0; i < frames.size(); ++i) {
                auto& f = frames[i];
                const Module* m = ModOf(mods, f.pc);
                std::string fname;
                if (f.func) { fname = nameAt(mods, f.func); if (fname.empty()) { char b[32]; snprintf(b, sizeof b, "sub_%llX", (unsigned long long)f.func); fname = b; } }
                std::string where = m ? (fname.empty() ? m->name + "+" + Hex(f.pc - m->base).substr(2) : m->name + "!" + fname + (f.pc > f.func ? "+" + Hex(f.pc - f.func).substr(2) : "")) : Hex(f.pc);
                if (!m) for (auto& mp : maps) if (f.pc >= mp.lo && f.pc < mp.hi && IsFilePath(mp.path)) {   // a Unix library (ntdll.so): its file
                    uint64_t lo = mp.lo; for (auto& q : maps) if (q.path == mp.path) lo = std::min(lo, q.lo);
                    where = BaseName(mp.path) + "+" + Hex(f.pc - lo).substr(2);
                }
                o << (i ? "," : "") << "{\"pc\":\"" << Hex(f.pc) << "\",\"sp\":\"" << Hex(f.sp) << "\",\"func\":\"" << (f.func ? Hex(f.func) : std::string()) << "\",\"module\":\"" << Esc(f.module)
                  << "\",\"where\":\"" << Esc(where) << "\",\"how\":\"" << Esc(f.how) << "\"}";
            }
            o << "]"; return o.str();
        }
        if (cmd == "symbols") {   // x64dbg's Symbols: a module's exports, its imports (and where each goes now), the store's names
            const Module* m = nullptr; auto mods = t.modules(); std::string want = LowerS(r["module"].str());
            for (auto& x : mods) if (LowerS(x.name) == want) m = &x;
            if (!m) return fail("no module " + r["module"].str());
            std::ostringstream o; o << "\"ok\":true,\"module\":\"" << Esc(m->name) << "\",\"symbols\":["; bool first = true;
            auto row = [&](uint64_t a, const std::string& kind, const std::string& name, const std::string& from, uint64_t target) {
                o << (first ? "" : ",") << "{\"addr\":\"" << Hex(a) << "\",\"kind\":\"" << kind << "\",\"name\":\"" << Esc(name) << "\",\"from\":\"" << Esc(from)
                  << "\",\"target\":\"" << (target ? Hex(target) : std::string()) << "\"}";
                first = false;
            };
            std::set<uint32_t> exported;
            { std::map<uint32_t, std::string> ex; { std::lock_guard<std::recursive_mutex> g(exportMu); ex = exportsOf(m->base); }
              for (auto& [rva, n] : ex) { row(m->base + rva, "export", n, "", 0); exported.insert(rva); } }
            // imports: the import directory in memory (the loader filled the address table)
            uint32_t lfa = 0, irva = 0, isz = 0;
            if (t.read(m->base + 0x3C, &lfa, 4) == 4 && t.read(m->base + lfa + 24 + 112 + 8, &irva, 4) == 4 && t.read(m->base + lfa + 24 + 112 + 12, &isz, 4) == 4 && irva) {
                for (uint32_t d = 0; d < 4096; ++d) {
                    uint32_t desc[5]; if (t.read(m->base + irva + 20 * d, desc, sizeof desc) != sizeof desc || (!desc[0] && !desc[3] && !desc[4])) break;
                    char dll[128] = {}; t.read(m->base + desc[3], dll, sizeof dll - 1);
                    uint32_t names = desc[0] ? desc[0] : desc[4], iat = desc[4];
                    for (uint32_t i = 0; i < 65536; ++i) {
                        uint64_t th = 0; if (t.read(m->base + names + 8 * i, &th, 8) != 8 || !th) break;
                        std::string fn;
                        if (th >> 63) fn = "#" + std::to_string(th & 0xFFFF);
                        else { char nm[256] = {}; t.read(m->base + (uint32_t)th + 2, nm, sizeof nm - 1); fn = nm; }
                        uint64_t slot = m->base + iat + 8 * i, target = 0; t.read(slot, &target, 8);
                        row(slot, "import", fn, dll, target);
                    }
                }
            }
            if (StoreMod* sm = storeFor(*m, true))
                for (auto& [rva, n] : sm->d.names) if (!exported.count(rva) && rva < m->end - m->base) row(m->base + rva, "name", n, "", 0);
            o << "]"; return o.str();
        }
        if (cmd == "threads") {
            std::ostringstream o; o << "\"ok\":true,\"debugger\":" << (dbg && dbg->attached() ? "true" : "false") << ",\"threads\":["; bool first = true;
            for (auto& ti : procThreads()) {
                o << (first ? "" : ",") << "{\"tid\":" << ti.tid << ",\"name\":\"" << Esc(ti.name) << "\",\"state\":\"" << ti.state << "\",\"sp\":\"" << (ti.sp ? Hex(ti.sp) : std::string())
                  << "\",\"pc\":\"" << (ti.pc ? Hex(ti.pc) : std::string()) << "\"}";
                first = false;
            }
            o << "]"; return o.str();
        }
        return fail("unknown command '" + cmd + "'");
    }

    // ---- background decompiles (one worker; a newer request replaces one that has not started) -------------------
    struct DecWant { std::string module, path; uint32_t rva = 0; uint64_t seq = 0; };
    std::mutex decMu; std::condition_variable decCv; std::thread decThread;
    std::optional<DecWant> decWant;
    uint64_t decSeq = 0, decAddr = 0, decLiveBase = 0;
    std::string decState = "idle", decResult, decErr, decModule;
    std::chrono::steady_clock::time_point decSince = std::chrono::steady_clock::now();
    void decWorker() {
        for (;;) {
            DecWant w;
            {
                std::unique_lock<std::mutex> g(decMu);
                decCv.wait(g, [this] { return decWant.has_value() || quit; });
                if (quit) return;
                w = *decWant; decWant.reset();
            }
            std::string js, err;
            bool ok = g_decomp(w.module, w.path, w.rva, js, err);
            std::lock_guard<std::mutex> g(decMu);
            if (w.seq != decSeq) continue;   // a newer request came in meanwhile: its result is the one wanted
            if (ok) { decState = "done"; decResult = js; } else { decState = "error"; decErr = err; }
        }
    }

    // ---- the store (labels, comments, bookmarks), per module file, loaded on first use -------------------------
    struct StoreMod { bool tried = false, ok = false, full = false; std::string err; StoreData d; };
    std::map<std::string, StoreMod> storeMods;   // by module path
    StoreMod* storeFor(const Module& m, bool full) {
        auto& s = storeMods[m.path];
        if (s.tried && (s.full || !full)) return s.ok ? &s : nullptr;
        s.tried = true; s.full = full; s.d = StoreData{};
        s.ok = g_storeLoad && g_storeLoad(m.name, m.path, !full, s.d, s.err);
        return s.ok ? &s : nullptr;
    }
    static const Module* ModOf(const std::vector<Module>& mods, uint64_t a) {
        for (auto& m : mods) if (a >= m.base && a < m.end) return &m;
        return nullptr;
    }
    // The store's facts at a live address: "label", "comment", "bookmark" JSON members (empty when none).
    std::string storeJson(const std::vector<Module>& mods, uint64_t a) {
        const Module* m = ModOf(mods, a); if (!m) return "";
        StoreMod* s = storeFor(*m, true); if (!s) return "";
        uint32_t rva = (uint32_t)(a - m->base); std::string o;
        if (auto it = s->d.names.find(rva); it != s->d.names.end()) o += ",\"label\":\"" + Esc(it->second) + "\"";
        if (auto it = s->d.comments.find(rva); it != s->d.comments.end()) o += ",\"comment\":\"" + Esc(it->second) + "\"";
        if (s->d.marks.count(rva)) o += ",\"bookmark\":true";
        return o;
    }
    std::string nameAt(const std::vector<Module>& mods, uint64_t a) {
        const Module* m = ModOf(mods, a); if (!m) return "";
        StoreMod* s = storeFor(*m, true); if (!s) return "";
        auto it = s->d.names.find((uint32_t)(a - m->base));
        return it == s->d.names.end() ? "" : it->second;
    }

    std::string storeCmd(const std::string& cmd, const rmjson::Value& r) {
        auto fail = [&](const std::string& e) { return std::string("\"ok\":false,\"error\":\"") + Esc(e) + "\""; };
        if (cmd == "store_set") {
            uint64_t a = 0; std::string err;
            if (!Resolve(t, r["addr"].str(), a, err)) return fail("address: " + err);
            auto mods = t.modules(); const Module* m = ModOf(mods, a);
            if (!m) return fail("labels, comments and bookmarks are kept per module file: " + Hex(a) + " is not inside one");
            if (!g_storeSet) return fail("this build has no store hook");
            std::string kind = r["kind"].str();
            if (!g_storeSet(m->name, m->path, (uint32_t)(a - m->base), kind, r["text"].str(), err)) return fail(err);
            storeMods.erase(m->path);
            return "\"ok\":true,\"module\":\"" + Esc(m->name) + "\",\"rva\":\"" + Hex(a - m->base) + "\"";
        }
        if (cmd == "store_list") {   // every module's bookmarks / comments / user labels (the store's own records)
            std::string kind = r["kind"].str().empty() ? "bookmark" : r["kind"].str();
            std::ostringstream o; o << "\"ok\":true,\"items\":["; bool first = true;
            for (auto& m : t.modules()) {
                StoreMod* s = storeFor(m, false); if (!s) continue;
                std::set<uint32_t> rvas;
                if (kind == "bookmark") rvas = s->d.marks;
                else if (kind == "comment") for (auto& [k, v] : s->d.comments) rvas.insert(k);
                else for (auto& [k, v] : s->d.names) rvas.insert(k);
                for (uint32_t rva : rvas) {
                    auto nm = s->d.names.find(rva); auto cm = s->d.comments.find(rva);
                    o << (first ? "" : ",") << "{\"addr\":\"" << Hex(m.base + rva) << "\",\"module\":\"" << Esc(m.name) << "\",\"rva\":\"" << Hex(rva)
                      << "\",\"label\":\"" << Esc(nm == s->d.names.end() ? "" : nm->second) << "\",\"comment\":\"" << Esc(cm == s->d.comments.end() ? "" : cm->second)
                      << "\",\"bookmark\":" << (s->d.marks.count(rva) ? "true" : "false") << "}";
                    first = false;
                }
            }
            o << "]"; return o.str();
        }
        return fail("unknown command '" + cmd + "'");
    }

    // Disassemble count instructions from addr (memory as the program sees it: breakpoint bytes are the originals).
    // before > 0: start that many instructions earlier (found by decoding forward from a little before and keeping
    // the chain that lands exactly on addr).
    std::string disasm(uint64_t addr, int count, int before) {
        csh h; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) return "\"ok\":false,\"error\":\"capstone\"";
        cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
        uint64_t start = addr;
        if (before > 0) {
            uint64_t back = (uint64_t)before * 15 + 16;
            std::vector<uint8_t> b((size_t)back); size_t got = t.read(addr - back, b.data(), b.size());
            while (got != b.size() && back > (addr & 0xFFF) && back > 16) {   // readable memory starts closer: from the first page that reads
                back = back - 1 - ((back - 1 - (addr & 0xFFF)) & 0xFFF);
                if (!back) break;
                b.assign((size_t)back, 0); got = t.read(addr - back, b.data(), b.size());
            }
            std::vector<uint64_t> best; if (dbg) dbg->overlay(addr - back, b.data(), got);
            for (uint64_t off = 0; off < 16 && got == b.size(); ++off) {
                std::vector<uint64_t> starts; const uint8_t* code = b.data() + off; size_t left = b.size() - off; uint64_t a = addr - back + off;
                cs_insn* in = cs_malloc(h); bool landed = false;
                while (left && a < addr && cs_disasm_iter(h, &code, &left, &a, in)) { starts.push_back(in->address); if (a == addr) { landed = true; break; } }
                cs_free(in, 1);
                if (landed && starts.size() >= (size_t)before) { start = starts[starts.size() - (size_t)before]; best.clear(); break; }
                if (landed && starts.size() > best.size()) best = starts;
            }
            if (!best.empty()) start = best.front();   // fewer than asked for: the memory starts there
        }
        size_t n = (size_t)std::max(1, count) * 15 + 16;
        std::vector<uint8_t> b(n); size_t got = t.read(start, b.data(), n); if (dbg) dbg->overlay(start, b.data(), got);
        std::ostringstream o; o << "\"ok\":true,\"insns\":[";
        const uint8_t* code = b.data(); size_t left = got; uint64_t a = start; int k = 0;
        cs_insn* in = cs_malloc(h);
        auto mods = t.modules();
        while (k < count) {
            if (!left || !cs_disasm_iter(h, &code, &left, &a, in)) {   // undecodable byte: show it as db and go on
                if (!left) break;
                o << (k ? "," : "") << "{\"addr\":\"" << Hex(a) << "\",\"bytes\":\"" << HexBytes(code, 1) << "\",\"mnem\":\"db\",\"ops\":\"" << Hex(*code) << "\",\"size\":1}";
                ++code; --left; ++a; ++k; continue;
            }
            uint64_t target = 0; bool call = cs_insn_group(h, in, CS_GRP_CALL), jump = cs_insn_group(h, in, CS_GRP_JUMP), ret = cs_insn_group(h, in, CS_GRP_RET);
            for (uint8_t i = 0; i < in->detail->x86.op_count; ++i) {
                auto& op = in->detail->x86.operands[i];
                if ((call || jump) && op.type == X86_OP_IMM) target = (uint64_t)op.imm;
                if (op.type == X86_OP_MEM && op.mem.base == X86_REG_RIP) target = in->address + in->size + (uint64_t)op.mem.disp;
            }
            std::string tname = target ? nameAt(mods, target) : std::string();
            o << (k ? "," : "") << "{\"addr\":\"" << Hex(in->address) << "\",\"bytes\":\"" << HexBytes(in->bytes, in->size) << "\",\"mnem\":\"" << in->mnemonic
              << "\",\"ops\":\"" << Esc(in->op_str) << "\",\"size\":" << in->size << ",\"target\":\"" << (target ? Hex(target) : std::string()) << "\",\"kind\":\""
              << (call ? "call" : ret ? "ret" : jump ? (strcmp(in->mnemonic, "jmp") == 0 ? "jmp" : "jcc") : "") << "\""
              << (tname.empty() ? std::string() : ",\"tname\":\"" + Esc(tname) + "\"") << storeJson(mods, in->address) << "}";
            ++k;
        }
        cs_free(in, 1); cs_close(&h);
        o << "]"; return o.str();
    }

    std::unique_ptr<livedata::Data> data;   // ptr_* and struct_*
    void makeData() {
        livedata::Host h;
        h.pid = [this] { return t.pid; };
        h.read = [this](uint64_t a, void* d, size_t n) { return t.read(a, d, n); };
        h.shown = [this](uint64_t a, void* d, size_t n) { size_t got = t.read(a, d, n); if (dbg) dbg->overlay(a, (uint8_t*)d, got); return got; };
        h.maps = [this] { std::vector<livedata::Map> v; for (auto& m : t.maps()) v.push_back({ m.lo, m.hi, m.perm, m.path }); return v; };
        h.modules = [this] { std::vector<livedata::Mod> v; for (auto& m : t.modules()) v.push_back({ m.name, m.path, m.base, m.end }); return v; };
        h.resolve = [this](const std::string& x, uint64_t& a, std::string& e) { return Resolve(t, x, a, e); };
        h.label = [this](const livedata::Mod& m, uint32_t rva) -> std::string {   // the store's own names only: the full list can take seconds to load
            Module x{}; x.name = m.name; x.path = m.path; StoreMod* s = storeFor(x, false); if (!s) return "";
            auto it = s->d.names.find(rva); return it == s->d.names.end() ? "" : it->second;
        };
        if (g_typeStore) h.types = g_typeStore;
        data = std::make_unique<livedata::Data>(h);
    }

    Server() {
        makeData();
        dbg = std::make_unique<livedbg::Debugger>(
            [this](uint64_t a, void* d, size_t n) { return t.read(a, d, n); },
            [this](uint64_t a, const void* s2, size_t n) { return t.write(a, s2, n); },
            [this](const std::string& name, uint64_t& v) { std::string e; return Resolve(t, name, v, e); });
        dbg->setLoadCallback([this](const std::string& n) { onModuleEvent(n); });
        freezer = std::thread([this] {
            while (!quit) {
                { std::lock_guard<std::mutex> g(freezeMu); for (auto& [id, f] : freezes) t.write(f.addr, f.bytes.data(), f.bytes.size()); }
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
        });
    }
    ~Server() { quit = true; data->stop(); profCancel = 1; if (profThread.joinable()) profThread.join(); { std::lock_guard<std::mutex> g(decMu); decCv.notify_all(); } if (decThread.joinable()) decThread.join(); refCancel = true; if (refThread.joinable()) refThread.join(); for (auto& x : reapers) if (x.joinable()) x.join(); dbg.reset(); sc.cancel = true; if (scanThread.joinable()) scanThread.join(); if (freezer.joinable()) freezer.join(); }

    // Replies go to a private duplicate of the real stdout (Run). The CLI code the decompile worker runs points fd 1 at
    // stderr while it builds an index; a reply written to fd 1 meanwhile went to stderr and the app waited forever.
    void reply(const std::string& s) { std::lock_guard<std::mutex> g(outMu); FILE* o = g_proto ? g_proto : stdout; fputs(s.c_str(), o); fputc('\n', o); fflush(o); }

    std::vector<livescan::Region> regions(const rmjson::Value& r) {
        // CE defaults: writable memory, executable or not; skip the kernel's pseudo-mappings and huge reserved holes
        bool writable = !r.has("writable") || r["writable"].boolean(true);
        bool imageOnly = r["image_only"].boolean(false);
        uint64_t lo = r.has("from") ? Num(r["from"]) : 0, hi = r.has("to") ? Num(r["to"]) : ~0ull;
        std::vector<livescan::Region> v;
        for (auto& m : t.maps()) {
            if (m.perm.size() < 3 || m.perm[0] != 'r') continue;
            if (writable && m.perm[1] != 'w') continue;
            if (m.path == "[vvar]" || m.path == "[vsyscall]" || m.path == "[vdso]") continue;
            if (imageOnly && !IsFilePath(m.path)) continue;
            uint64_t a = std::max(m.lo, lo), b = std::min(m.hi, hi);
            if (a < b) v.push_back({ a, b - a });
        }
        return v;
    }

    livescan::Reader reader() { return [this](uint64_t a, void* d, size_t n) { return t.read(a, d, n); }; }

    bool query(const rmjson::Value& r, livescan::Query& q, std::string& err) {
        if (r.has("type") && !livescan::ParseType(r["type"].str(), q.type)) { err = "unknown type " + r["type"].str(); return false; }
        if (!livescan::ParseMode(r["mode"].str().empty() ? "exact" : r["mode"].str(), q.mode)) { err = "unknown mode " + r["mode"].str(); return false; }
        q.value = r["value"].str(); q.value2 = r["value2"].str(); q.hexInput = r["hex"].boolean(false);
        q.align = r.has("align") ? (uint32_t)Num(r["align"]) : 0; q.signedInt = !r["unsigned"].boolean(false);
        return true;
    }

    std::string handle(const rmjson::Value& r) {
        std::string cmd = r["cmd"].str();
        std::ostringstream o;
        auto fail = [&](const std::string& e) { return std::string("\"ok\":false,\"error\":\"") + Esc(e) + "\""; };
        if (cmd == "hello") return "\"ok\":true,\"server\":\"reverseme live-server\",\"protocol\":1";
        if (cmd == "procs") {
            o << "\"ok\":true,\"procs\":[";
            auto v = Procs();
            for (size_t i = 0; i < v.size(); ++i) o << (i ? "," : "") << "{\"pid\":" << v[i].pid << ",\"name\":\"" << Esc(v[i].name) << "\",\"cmd\":\"" << Esc(v[i].cmd) << "\"}";
            o << "]"; return o.str();
        }
        if (cmd == "launch") {   // start a target as our child (readable under ptrace_scope 1); attach to it with procs / attach
#ifndef _WIN32
            const rmjson::Value& av = r["argv"];
            if (av.size() == 0) return fail("launch needs argv");
            std::vector<std::string> args; for (size_t i = 0; i < av.size(); ++i) args.push_back(av[i].str());
            std::vector<std::pair<std::string, std::string>> env;
            const rmjson::Value& ev = r["env"];
            if (ev.isObj()) for (auto& kv : ev.o) env.push_back({ kv.first, kv.second.str() });
            std::string cwd = r["cwd"].str(), out = r["log"].str();
            // debug: from the first instruction -- the child stops itself before exec, the debugger seizes it (exec
            // events on) and a hardware breakpoint waits on the program's entry point (its PE file's
            // AddressOfEntryPoint, from wherever Wine maps the program)
            bool debug = r["debug"].boolean(false), atEntry = r["break_at_entry"].boolean(false);
            uint32_t entry = 0; std::string exePath = r["exe"].str();
            if (debug) {
                std::ifstream f(exePath, std::ios::binary); std::vector<uint8_t> h(0x400);
                f.read((char*)h.data(), (std::streamsize)h.size());
                uint32_t lfa = 0; if (h[0] == 'M' && h[1] == 'Z') memcpy(&lfa, &h[0x3C], 4);
                uint16_t magic = 0; if (lfa && lfa + 0x40 < h.size()) memcpy(&magic, &h[lfa + 24], 2);
                if (magic != 0x20B) return fail("debug from the start needs the path of a 64-bit PE program (exe): " + exePath);
                memcpy(&entry, &h[lfa + 24 + 16], 4);
            }
            signal(SIGCHLD, SIG_IGN);   // no zombies; the target's exit is seen in procs
            pid_t c = fork();
            if (c < 0) return fail("fork failed");
            if (c == 0) {
                setsid();
                if (debug) raise(SIGSTOP);   // wait here until the debugger has us
                for (auto& [k, v] : env) setenv(k.c_str(), v.c_str(), 1);
                if (!cwd.empty() && chdir(cwd.c_str()) != 0) _exit(127);
                int fd = open(out.empty() ? "/dev/null" : out.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
                if (fd >= 0) { dup2(fd, 1); dup2(fd, 2); close(fd); }
                int nul = open("/dev/null", O_RDONLY); if (nul >= 0) { dup2(nul, 0); close(nul); }
                std::vector<char*> a; for (auto& x : args) a.push_back(const_cast<char*>(x.c_str())); a.push_back(nullptr);
                execvp(a[0], a.data()); _exit(127);
            }
            launched.insert((int)c);
            if (!debug) return "\"ok\":true,\"pid\":" + std::to_string(c);
            for (int i = 0; i < 400; ++i) {   // stopped itself?
                std::ifstream st("/proc/" + std::to_string(c) + "/stat"); std::string line; std::getline(st, line);
                size_t rp = line.rfind(')'); if (rp != std::string::npos && rp + 2 < line.size() && line[rp + 2] == 'T') break;
                usleep(5000);
            }
            { std::lock_guard<std::mutex> g(freezeMu); freezes.clear(); }
            sc.cancel = true; if (scanThread.joinable()) scanThread.join(); sc.reset();
            if (dbg->attached()) dbg->detach();
            patches.clear(); scripts.clear(); { std::lock_guard<std::recursive_mutex> g(exportMu); exportCache.clear(); } storeMods.clear(); resetSessions();
            data->stop(); t = Target{}; t.pid = (int)c;
            std::string a = dbg->attach((int)c);
            if (a.find("\"ok\":true") == std::string::npos) { kill(c, SIGKILL); return a; }
            std::string sres = dbg->setStartup(exePath, entry, atEntry);
            if (sres.find("\"ok\":true") == std::string::npos) { dbg->detach(); kill(c, SIGKILL); return sres; }
            kill(c, SIGCONT);   // (ptrace resumes it anyway; this ends the job-control stop too)
            return "\"ok\":true,\"pid\":" + std::to_string(c) + ",\"debug\":true";
#else
            const rmjson::Value& av = r["argv"];
            if (av.size() == 0) return fail("launch needs argv");
            liveos::SpawnArgs sa; for (size_t i = 0; i < av.size(); ++i) sa.argv.push_back(av[i].str());
            if (r["env"].isObj()) for (auto& kv : r["env"].o) sa.env.push_back({ kv.first, kv.second.str() });
            sa.cwd = r["cwd"].str(); sa.log = r["log"].str();
            int pid = 0; std::string err;
            if (!r["debug"].boolean(false)) {
                if (!liveos::Spawn(sa, 0, pid, err)) return fail(err);
                launched.insert(pid); return "\"ok\":true,\"pid\":" + std::to_string(pid);
            }
            // from the first instruction: the debugger's thread creates the process and waits at its entry point
            { std::lock_guard<std::mutex> g(freezeMu); freezes.clear(); }
            sc.cancel = true; if (scanThread.joinable()) scanThread.join(); sc.reset();
            if (dbg->attached()) dbg->detach();
            patches.clear(); scripts.clear(); { std::lock_guard<std::recursive_mutex> g(exportMu); exportCache.clear(); } storeMods.clear(); resetSessions();
            std::string a = dbg->launch(sa, pid);
            if (a.find("\"ok\":true") == std::string::npos) return a;
            launched.insert(pid); data->stop(); t = Target{}; t.pid = pid;
            std::string sres = dbg->setStartup("", 0, r["break_at_entry"].boolean(false));
            if (sres.find("\"ok\":true") == std::string::npos) { dbg->detach(); rmwin_kill(pid, SIGKILL); return sres; }
            return "\"ok\":true,\"pid\":" + std::to_string(pid) + ",\"debug\":true";
#endif
        }
        if (cmd == "attach") {
            int pid = (int)Num(r["pid"]);
            Target nt; nt.pid = pid;
            if (nt.maps().empty()) return fail("cannot read the memory map of process " + std::to_string(pid) + " (gone, or not yours)");
            { std::lock_guard<std::mutex> g(freezeMu); freezes.clear(); }
            sc.cancel = true; if (scanThread.joinable()) scanThread.join(); sc.reset();
            std::string why = ReadProblem(nt);
            if (!why.empty()) return fail(why);
            if (dbg && dbg->attached()) dbg->detach();
            patches.clear(); data->stop();
            t = nt;
            auto mods = t.modules();
            o << "\"ok\":true,\"pid\":" << pid << ",\"modules\":" << mods.size(); return o.str();
        }
        // ---- profile: sample the target IN-PROCESS with perf (shared liveperf::Run). perf needs no
        // ptrace, so it does not fight the debugger, and reading via t.read() uses THIS process's access
        // -- so a target the server launched (its child) is profilable even under ptrace_scope=1.
        // Placed before the attach gate because perf needs only read access. docs/PROFILE.md §5.
        if (cmd == "profile_start") {
            int tpid = t.pid ? t.pid : (r.has("pid") ? (int)Num(r["pid"]) : 0);
            if (!tpid) return fail("attach to a process first, or pass \"pid\"");
            if (profRunning) return fail("a profile is already running (profile_cancel first)");
            if (profThread.joinable()) profThread.join();
            liveperf::Options po;
            po.hz = r.has("hz") ? (int)Num(r["hz"]) : 1000;
            po.stackBytes = r.has("stack_bytes") ? (int)Num(r["stack_bytes"]) : 16384;
            po.maxFrames = r.has("max_frames") ? (int)Num(r["max_frames"]) : 64;
            po.event = r["event"].str().empty() ? std::string("cpu-clock") : r["event"].str();
            if (!liveperf::EventKnown(po.event)) return fail("unknown event " + po.event);
            double dur = r.has("dur") ? (double)Num(r["dur"]) : 0.0;   // 0 = until profile_cancel
            { std::lock_guard<std::mutex> g(profMu); profRaw.clear(); profPcInfo.clear(); profErr.clear(); }
            profDropped = 0; profCancel = 0; profEvent = po.event; profRunning = true;
            int ppid = tpid;
            profThread = std::thread([this, ppid, po, dur] {
                auto mods = t.profModules();   // per-image-base, so .pdata resolves (names + fast unwind)
                std::vector<liveunwind::ModuleRange> mr; for (auto& m : mods) mr.push_back({ m.name, m.base, m.end });
                auto rd = [this](uint64_t a, void* b, size_t n) { size_t got = t.read(a, b, n); if (dbg) dbg->overlay(a, (uint8_t*)b, got); return got; };
                uint64_t nst = 0, drp = 0; std::string err;
                liveperf::Run(ppid, po, mr, rd, &profCancel, dur,
                    [this](int tid, uint64_t, const std::vector<liveunwind::Frame>& frames) {
                        std::lock_guard<std::mutex> g(profMu);
                        if (profRaw.size() >= 3000000) return;
                        ProfRaw rec; rec.tid = tid; rec.pcs.reserve(frames.size());
                        for (auto& f : frames) { if (!profPcInfo.count(f.pc)) profPcInfo[f.pc] = { f.func, f.module }; rec.pcs.push_back(f.pc); }
                        profRaw.push_back(std::move(rec));
                    }, nst, drp, err);
                { std::lock_guard<std::mutex> g(profMu); profErr = err; }
                profDropped = drp; profRunning = false;
            });
            return std::string("\"ok\":true,\"event\":\"") + Esc(po.event) + "\"";
        }
        if (cmd == "profile_status") {
            std::lock_guard<std::mutex> g(profMu);
            return std::string("\"ok\":true,\"running\":") + (profRunning ? "true" : "false")
                 + ",\"samples\":" + std::to_string(profRaw.size()) + ",\"dropped\":" + std::to_string(profDropped.load())
                 + ",\"event\":\"" + Esc(profEvent) + "\",\"prof_error\":\"" + Esc(profErr) + "\"";
        }
        if (cmd == "profile_result" || cmd == "profile_poll") {
            // Fold the samples collected so far (poll works mid-run too) into the call tree and emit.
            std::lock_guard<std::mutex> g(profMu);
            auto mods = t.profModules();   // same per-image-base list the sampler used, for consistent naming
            // Symbolize with the SAME shared resolver the CLI uses: content auto-match (a game the loader
            // renamed to victory-image-<hash>.dll resolves under its real store) + auto-find PDBs (own
            // Rust/MSVC names, GUID-validated) + rmnames (project + SHA-keyed store + exports).
            profsym::Resolver resolver;
            resolver.mods.reserve(mods.size());
            for (auto& m : mods) resolver.mods.push_back({ m.name, m.path, m.base, m.end });
            resolver.build({}, {});   // no --map/--pdb over the wire; both auto-features still apply
            std::map<uint64_t, liveprof::FrameSym> symTab;
            for (auto& [pc, fi] : profPcInfo) symTab[pc] = resolver.label(pc, fi.first, fi.second);
            liveprof::SymFn sym = [&symTab](uint64_t pc) { auto it = symTab.find(pc); return it != symTab.end() ? it->second : liveprof::FrameSym{}; };
            liveprof::Profile prof(sym);
            for (auto& rec : profRaw) { liveprof::Sample s; s.tid = rec.tid; s.state = liveprof::State::OnCpu; s.pcs = rec.pcs; prof.add(s); }
            liveprof::Options o; o.minPercent = r.has("min_percent") ? (double)Num(r["min_percent"]) : 0.5;
            o.title = std::string("live profile [") + profEvent + "]";
            return std::string("\"ok\":true,\"running\":") + (profRunning ? "true" : "false")
                 + ",\"samples\":" + std::to_string(profRaw.size()) + ",\"dropped\":" + std::to_string(profDropped.load())
                 + ",\"top\":\"" + Esc(prof.topText(o)) + "\",\"collapsed\":\"" + Esc(prof.collapsed(true))
                 + "\",\"flame_svg\":\"" + Esc(prof.flameSvg(o)) + "\",\"prof_error\":\"" + Esc(profErr) + "\"";
        }
        if (cmd == "profile_cancel") {
            profCancel = 1;
            if (profThread.joinable()) profThread.join();
            profCancel = 0;
            return "\"ok\":true";
        }
        if (cmd == "ptr_load" || cmd == "ptr_status" || cmd == "ptr_save" || cmd == "ptr_clear") return data->handle(cmd, r);   // the list outlives the process
        if (!t.pid && cmd != "quit") return fail("attach to a process first");
        if (cmd == "modules") {
            auto v = t.modules(); o << "\"ok\":true,\"modules\":[";
            for (size_t i = 0; i < v.size(); ++i) o << (i ? "," : "") << "{\"name\":\"" << Esc(v[i].name) << "\",\"base\":\"" << Hex(v[i].base) << "\",\"end\":\"" << Hex(v[i].end) << "\",\"pref\":\"" << Hex(v[i].pref) << "\",\"path\":\"" << Esc(v[i].path) << "\"}";
            o << "]"; return o.str();
        }
        if (cmd == "regions") {
            auto v = t.maps(); o << "\"ok\":true,\"regions\":[";
            for (size_t i = 0; i < v.size(); ++i) o << (i ? "," : "") << "{\"base\":\"" << Hex(v[i].lo) << "\",\"size\":" << (v[i].hi - v[i].lo) << ",\"perm\":\"" << v[i].perm << "\",\"path\":\"" << Esc(v[i].path) << "\"}";
            o << "]"; return o.str();
        }
        if (cmd == "resolve") {
            uint64_t a = 0; std::string err;
            if (!Resolve(t, r["expr"].str(), a, err)) return fail(err);
            return "\"ok\":true,\"addr\":\"" + Hex(a) + "\"";
        }
        // looking at a recorded moment: the program itself is not there, so nothing in it can be changed from there
        static const std::set<std::string> changes = { "write", "set_value", "patch", "patch_undo", "patch_undo_all", "protect", "aa_enable", "aa_disable" };
        const bool edits = changes.count(cmd) != 0;
        if (edits && dbg && dbg->inPast()) return fail("a recorded moment is shown: go back to now first");
        struct Edited { livedbg::Debugger* d; ~Edited() { if (d) d->memoryEdited(); } } edited{ edits && dbg && dbg->attached() ? dbg.get() : nullptr };
        if (cmd == "read") {
            uint64_t a = 0; std::string err;
            if (r["addr"].isStr() && !Resolve(t, r["addr"].str(), a, err)) return fail(err);
            if (r["addr"].isNum()) a = (uint64_t)r["addr"].num();
            size_t n = (size_t)std::min<uint64_t>(Num(r["size"]), 1u << 20);
            std::vector<uint8_t> b(n); size_t got = t.read(a, b.data(), n);
            const size_t unsure = dbg ? dbg->overlay(a, b.data(), got) : 0;   // a recorded moment: bytes that may have been different
            return (unsure ? "\"unsure\":" + std::to_string(unsure) + "," : std::string()) + "\"ok\":true,\"addr\":\"" + Hex(a) + "\",\"got\":" + std::to_string(got) + ",\"hex\":\"" + HexBytes(b.data(), got) + "\"";
        }
        if (cmd == "write") {
            uint64_t a = 0; std::string err; std::vector<uint8_t> b;
            if (!Resolve(t, r["addr"].str(), a, err)) return fail(err);
            if (!UnHex(r["hex"].str(), b) || b.empty()) return fail("hex: an even number of hex digits");
            if (!t.write(a, b.data(), b.size())) return fail("cannot write " + std::to_string(b.size()) + " byte(s) at " + Hex(a));
            return "\"ok\":true";
        }
        if (cmd == "values") {   // batch read for the address list: [{addr, type, len}]
            const rmjson::Value& it = r["items"];
            o << "\"ok\":true,\"values\":[";
            for (size_t i = 0; i < it.size(); ++i) {
                livescan::VType ty; std::string err; uint64_t a = 0;
                bool okT = livescan::ParseType(it[i]["type"].str(), ty);
                bool okA = Resolve(t, it[i]["addr"].str(), a, err);
                size_t n = okT && livescan::IsNumeric(ty) ? (size_t)livescan::Width(ty) : (size_t)std::max<uint64_t>(1, std::min<uint64_t>(Num(it[i]["len"]), 256));
                uint8_t b[256] = {}; size_t got = okT && okA ? t.read(a, b, n) : 0;
                o << (i ? "," : "") << "{\"addr\":\"" << Hex(a) << "\",\"ok\":" << (got == n ? "true" : "false") << ",\"value\":\"" << (got == n ? Esc(livescan::Format(ty, b, n)) : std::string("??")) << "\"}";
            }
            o << "]"; return o.str();
        }
        if (cmd == "set_value") {
            livescan::VType ty; uint64_t a = 0; std::string err; std::vector<uint8_t> b;
            if (!livescan::ParseType(r["type"].str(), ty)) return fail("unknown type");
            if (!Resolve(t, r["addr"].str(), a, err)) return fail(err);
            if (!livescan::Encode(ty, r["value"].str(), b)) return fail("'" + r["value"].str() + "' is not a " + std::string(livescan::TypeName(ty)));
            if (!t.write(a, b.data(), b.size())) return fail("cannot write at " + Hex(a));
            return "\"ok\":true";
        }
        if (cmd == "freeze") {
            livescan::VType ty; uint64_t a = 0; std::string err; std::vector<uint8_t> b;
            if (!livescan::ParseType(r["type"].str(), ty)) return fail("unknown type");
            if (!Resolve(t, r["addr"].str(), a, err)) return fail(err);
            if (r.has("value")) { if (!livescan::Encode(ty, r["value"].str(), b)) return fail("bad value"); }
            else { b.resize(livescan::IsNumeric(ty) ? (size_t)livescan::Width(ty) : (size_t)std::max<uint64_t>(1, Num(r["len"]))); if (t.read(a, b.data(), b.size()) != b.size()) return fail("cannot read " + Hex(a)); }
            std::lock_guard<std::mutex> g(freezeMu); freezes[r["key"].str()] = { a, b };
            return "\"ok\":true";
        }
        if (cmd == "unfreeze") { std::lock_guard<std::mutex> g(freezeMu); freezes.erase(r["key"].str()); return "\"ok\":true"; }
        if (cmd == "scan_first" || cmd == "scan_next") {
            if (scanning) return fail("a scan is running");
            livescan::Query q; std::string err;
            if (!query(r, q, err)) return fail(err);
            if (cmd == "scan_next" && sc.count() == 0 && !sc.isSnapshot()) return fail("no results to scan again (first scan first)");
            auto regs = cmd == "scan_first" ? regions(r) : std::vector<livescan::Region>{};
            int threads = (int)std::max<uint64_t>(1, std::min<uint64_t>(r.has("threads") ? Num(r["threads"]) : 4, 16));
            if (scanThread.joinable()) scanThread.join();
            scanning = true; scanErr.clear();
            bool first = cmd == "scan_first";
            scanThread = std::thread([this, q, regs, threads, first] {
                std::string e;
                bool ok = first ? sc.first(q, regs, reader(), threads, e) : sc.next(q, reader(), threads, e);
                if (!ok) scanErr = e;
                scanning = false;
            });
            return "\"ok\":true,\"started\":true";
        }
        if (cmd == "scan_status") {
            o << "\"ok\":true,\"running\":" << (scanning ? "true" : "false") << ",\"done\":" << sc.done.load() << ",\"total\":" << sc.total.load()
              << ",\"count\":" << sc.count() << ",\"snapshot\":" << (sc.isSnapshot() ? "true" : "false") << ",\"can_undo\":" << (sc.canUndo() ? "true" : "false")
              << ",\"type\":\"" << livescan::TypeName(sc.type()) << "\",\"error\":\"" << Esc(scanErr) << "\"";
            return o.str();
        }
        if (cmd == "scan_cancel") { sc.cancel = true; return "\"ok\":true"; }
        if (cmd == "scan_undo") { if (scanning) return fail("a scan is running"); sc.undo(); return "\"ok\":true,\"count\":" + std::to_string(sc.count()); }
        if (cmd == "scan_reset") { if (scanning) return fail("a scan is running"); sc.reset(); return "\"ok\":true"; }
        if (cmd == "results") {
            if (scanning) return fail("a scan is running");
            size_t off = (size_t)Num(r["offset"]), lim = (size_t)std::min<uint64_t>(r.has("limit") ? Num(r["limit"]) : 100, 5000);
            auto page = sc.page(off, lim); auto ty = sc.type();
            int w = livescan::IsNumeric(ty) ? livescan::Width(ty) : 16;
            o << "\"ok\":true,\"count\":" << sc.count() << ",\"items\":[";
            for (size_t i = 0; i < page.size(); ++i) {
                uint8_t cur[16] = {}; size_t got = t.read(page[i].addr, cur, (size_t)w);
                uint8_t prev[8]; memcpy(prev, &page[i].prev, 8);
                o << (i ? "," : "") << "{\"addr\":\"" << Hex(page[i].addr) << "\",\"value\":\"" << (got == (size_t)w ? Esc(livescan::Format(ty, cur, (size_t)w)) : std::string("??"))
                  << "\",\"prev\":\"" << (livescan::IsNumeric(ty) ? Esc(livescan::Format(ty, prev, (size_t)w)) : std::string()) << "\"}";
            }
            o << "]"; return o.str();
        }
        if (cmd == "kill") {   // Restart: end the target (detaching everything first, as "detach" does)
            int pid = t.pid; if (pid <= 0) return fail("no process");
            data->stop(); refCancel = true; if (refThread.joinable()) refThread.join(); { std::lock_guard<std::recursive_mutex> g(exportMu); exportCache.clear(); } resetSessions(); storeMods.clear(); scripts.clear(); { std::lock_guard<std::mutex> g(g_symMu); g_syms.clear(); } if (dbg) dbg->detach(); { std::lock_guard<std::mutex> g(freezeMu); freezes.clear(); } sc.cancel = true; if (scanThread.joinable()) scanThread.join(); sc.reset(); t = Target{};
#ifndef _WIN32
            ::kill(pid, SIGKILL);
#else
            rmwin_kill(pid, SIGKILL);
#endif
            return "\"ok\":true";
        }
        if (cmd == "detach") { data->stop(); refCancel = true; if (refThread.joinable()) refThread.join(); { std::lock_guard<std::recursive_mutex> g(exportMu); exportCache.clear(); } resetSessions(); storeMods.clear(); scripts.clear(); { std::lock_guard<std::mutex> g(g_symMu); g_syms.clear(); } if (dbg) dbg->detach(); { std::lock_guard<std::mutex> g(freezeMu); freezes.clear(); } sc.cancel = true; if (scanThread.joinable()) scanThread.join(); sc.reset(); t = Target{}; return "\"ok\":true"; }
        if (cmd == "assemble") return assembleCmd(r, false);
        if (cmd == "patch") return assembleCmd(r, true);
        if (cmd == "patches") { std::ostringstream o2; o2 << "\"ok\":true,\"patches\":["; for (size_t i = 0; i < patches.size(); ++i) o2 << (i ? "," : "") << patchJson(patches[i]); o2 << "]"; return o2.str(); }
        if (cmd == "patch_undo") return undoPatch((int)Num(r["patch"]), r["force"].boolean(false));
        if (cmd == "patch_undo_all") { std::string last = "\"ok\":true"; while (!patches.empty()) { last = undoPatch(patches.back().id, r["force"].boolean(false)); if (last.find("\"ok\":false") != std::string::npos) return last; } return last; }
        if (cmd == "save_patched") return savePatched(r["module"].str(), r["path"].str());
        if (cmd == "decompile_start") {   // the same in the background (a large module's first index takes minutes)
            uint64_t a = 0; std::string err;
            if (!Resolve(t, r["addr"].str(), a, err)) return fail(err);
            if (!g_decomp) return fail("this build has no decompiler hook");
            const Module* m = nullptr; auto mods = t.modules();
            for (auto& x : mods) if (a >= x.base && a < x.end) m = &x;
            if (!m) return fail("the address " + Hex(a) + " is not inside a module image");
            std::lock_guard<std::mutex> g(decMu);
            decSeq++; decAddr = a; decState = "running"; decResult.clear(); decErr.clear(); decModule = m->name; decLiveBase = m->base; decSince = std::chrono::steady_clock::now();
            decWant = { m->name, m->path, (uint32_t)(a - m->base), decSeq };
            decCv.notify_all();
            if (!decThread.joinable()) decThread = std::thread([this] { decWorker(); });
            return "\"ok\":true,\"seq\":" + std::to_string(decSeq);
        }
        if (cmd == "decompile_result") {
            std::lock_guard<std::mutex> g(decMu);
            double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - decSince).count();
            std::ostringstream o; o << "\"ok\":true,\"seq\":" << decSeq << ",\"state\":\"" << decState << "\",\"addr\":\"" << Hex(decAddr) << "\",\"module\":\"" << Esc(decModule) << "\",\"secs\":" << (int)secs;
            if (decState == "done") o << ",\"live_base\":\"" << Hex(decLiveBase) << "\"," << decResult;
            if (decState == "error") o << ",\"error\":\"" << Esc(decErr) << "\"";
            return o.str();
        }
        if (cmd == "decompile") {   // the function around an address, decompiled with its line map (the CPU view's C pane)
            uint64_t a = 0; std::string err;
            if (!Resolve(t, r["addr"].str(), a, err)) return fail(err);
            if (!g_decomp) return fail("this build has no decompiler hook");
            for (auto& m : t.modules()) {
                if (a < m.base || a >= m.end) continue;
                std::string js;
                if (!g_decomp(m.name, m.path, (uint32_t)(a - m.base), js, err)) return fail(err);
                return "\"ok\":true,\"module\":\"" + Esc(m.name) + "\",\"live_base\":\"" + Hex(m.base) + "\"," + js;
            }
            return fail("the address " + Hex(a) + " is not inside a module image");
        }
        if (cmd == "disasm") {
            uint64_t a = 0; std::string err;
            if (!Resolve(t, r["addr"].str(), a, err)) return fail(err);
            return disasm(a, (int)std::min<uint64_t>(r.has("count") ? Num(r["count"]) : 40, 2000), (int)std::min<uint64_t>(Num(r["before"]), 200));
        }
        if (cmd.compare(0, 4, "dbg_") == 0 || cmd.compare(0, 4, "rec_") == 0 || cmd.compare(0, 3, "bp_") == 0) return debugCmd(cmd, r);
        if (cmd.compare(0, 3, "aa_") == 0) return scriptCmd(cmd, r);
        if (cmd.compare(0, 6, "store_") == 0) return storeCmd(cmd, r);
        if (cmd.compare(0, 5, "refs_") == 0) return refsCmd(cmd, r);
        if (livedata::Data::mine(cmd)) return data->handle(cmd, r);
        if (cmd == "memmap" || cmd == "protect" || cmd == "modlist" || cmd == "threads" || cmd == "callstack" || cmd == "symbols") return viewCmd(cmd, r);
        if (cmd == "quit") { quit = true; return "\"ok\":true"; }
        return fail("unknown command '" + cmd + "'");
    }

    std::string debugCmd(const std::string& cmd, const rmjson::Value& r) {
        auto fail = [&](const std::string& e) { return std::string("\"ok\":false,\"error\":\"") + Esc(e) + "\""; };
        int tid = (int)Num(r["tid"]);
        if (cmd == "dbg_attach") {
            std::string a = dbg->attach(t.pid);
            if (a.find("\"ok\":true") != std::string::npos && a.find("already") == std::string::npos) {
                resetSessions();
                std::string h = installExceptionHooks();
                excHooked = h.find("not loaded") == std::string::npos;
                if (!h.empty()) a += ",\"exceptions\":\"" + Esc(h) + "\"";
                uint64_t ldr = exportAddr("ntdll.dll", "LdrLoadDll"); if (ldr) loadHooked = dbg->setLoadHook(ldr).find("\"ok\":true") != std::string::npos;
                if (!breakOnLoadFilter.empty()) dbg->setBreakOnLoad(breakOnLoadFilter);
                a += ",\"restored\":" + std::to_string(restoreSessions());
            }
            return a;
        }
        if (cmd == "dbg_exceptions") {   // rules: {"C0000005":"break", ...}; unhandled: true / false
            if (r.has("rules") || r.has("unhandled")) {
                std::map<uint32_t, std::string> rules;
                if (r["rules"].isObj()) for (auto& [k, v] : r["rules"].o) {
                    std::string a = v.str(); if (a != "break" && a != "log" && a != "ignore") return fail("action for " + k + ": break | log | ignore");
                    rules[(uint32_t)strtoul(k.c_str(), nullptr, 16)] = a;
                }
                std::string res = dbg->setExceptionRules(rules, r["unhandled"].boolean(true));
                if (res.find("\"ok\":false") != std::string::npos) return res;
            }
            if (r.has("break_on_load")) { breakOnLoadFilter = r["break_on_load"].str(); dbg->setBreakOnLoad(breakOnLoadFilter); }
            return dbg->exceptionRules() + ",\"break_on_load\":\"" + Esc(breakOnLoadFilter) + "\"";
        }
        if (cmd == "dbg_exc_skip") return dbg->skipException();
        if (cmd == "dbg_detach") return dbg->detach();
        if (cmd == "dbg_status") return dbg->status();
        if (cmd == "dbg_log") return dbg->logSince(Num(r["since"]));
        if (cmd == "dbg_pause") return dbg->pause();
        if (cmd == "dbg_continue") return dbg->cont();
        if (cmd == "dbg_step") return dbg->step(r["kind"].str().empty() ? "into" : r["kind"].str(), tid);
        if (cmd == "dbg_regs") return dbg->regs(tid);
        if (cmd == "dbg_suspend") return dbg->suspend(tid, r["on"].boolean(true));
        if (cmd == "dbg_select") return dbg->select(tid);
        if (cmd == "dbg_set_reg") return dbg->setReg(tid, r["name"].str(), r["value"].str());
        if (cmd == "rec_start") {   // follow: "module" (calls out of the module run freely), "all"
            uint64_t regs[16], rip = 0, gs = 0, lo = 0, hi = 0; int used = 0; std::string e;
            if (!dbg->rawRegs(0, regs, rip, gs, used, e)) return fail(e);
            const std::string f = r["follow"].str(); if (!f.empty() && f != "module" && f != "all") return fail("follow: module or all");
            if (f != "all") {
                for (auto& m : t.modules()) if (rip >= m.base && rip < m.end) { lo = m.base; hi = m.end; }
                if (!hi) {   // not a Windows module (a Linux program, a library of the system): the mappings of its file
                    const auto maps = t.maps(); std::string path;
                    for (auto& m : maps) if (rip >= m.lo && rip < m.hi && IsFilePath(m.path)) path = m.path;
                    for (auto& m : maps) if (!path.empty() && m.path == path) { lo = lo ? std::min(lo, m.lo) : m.lo; hi = std::max(hi, m.hi); }
                }
            }
            return dbg->record(Num(r["max"]), lo, hi, r["until"].str() == "return");
        }
        if (cmd == "rec_clear") return dbg->recordClear();
        if (cmd == "rec_goto") return dbg->recordGoto(r.has("pos") ? Num(r["pos"]) : ~0ull);
        if (cmd == "rec_list") return dbg->recordList(Num(r["from"]), r.has("count") ? Num(r["count"]) : 100);
        if (cmd == "rec_back") {
            uint64_t a = 0; std::string e; livedbg::Debugger::Ranges in;
            if (r["kind"].str() == "to" && !Resolve(t, r["addr"].str(), a, e)) return fail(e);
            for (size_t i = 0; i < r["ranges"].size(); ++i) {
                uint64_t lo = 0, hi = 0;
                if (!Resolve(t, r["ranges"][i][(size_t)0].str(), lo, e) || !Resolve(t, r["ranges"][i][(size_t)1].str(), hi, e)) return fail("ranges: " + e);
                in.push_back({ lo, hi });
            }
            return dbg->back(r["kind"].str(), a, in);
        }
        if (cmd == "rec_entry") { uint64_t a = 0; std::string e; if (!Resolve(t, r["addr"].str(), a, e)) return fail(e); return dbg->entryValues(a); }
        if (cmd == "rec_origin") {
            uint64_t a = 0; std::string e;
            if (r["reg"].str().empty() && !Resolve(t, r["addr"].str(), a, e)) return fail(e);
            return dbg->origin(r["reg"].str(), a, r.has("size") ? (int)Num(r["size"]) : 8);
        }
        if (cmd == "dbg_eval") return dbg->eval(tid, r["expr"].str());
        if (cmd == "dbg_run_to") { uint64_t a = 0; std::string e; if (!Resolve(t, r["addr"].str(), a, e)) return fail(e); return dbg->runTo(a); }
        if (cmd == "bp_list") return dbg->listBps();
        if (cmd == "bp_remove") { std::string res = dbg->removeBp((int)Num(r["bp"])); if (res.find("\"ok\":true") != std::string::npos) saveSessions(); return res; }
        if (cmd == "bp_enable") { std::string res = dbg->enableBp((int)Num(r["bp"]), r["on"].boolean(true)); if (res.find("\"ok\":true") != std::string::npos) saveSessions(); return res; }
        if (cmd == "bp_accessors") return dbg->accessors((int)Num(r["bp"]));
        if (cmd == "bp_add" || cmd == "bp_update") {
            livedbg::Bp b;
            std::string k = r["kind"].str().empty() ? "sw" : r["kind"].str();
            if (k == "sw") b.kind = livedbg::Kind::Sw; else if (k == "hw") b.kind = livedbg::Kind::HwExec; else if (k == "write") b.kind = livedbg::Kind::HwWrite;
            else if (k == "access") b.kind = livedbg::Kind::HwAccess; else return fail("kind: sw, hw, write or access");
            std::string e;
            if (!Resolve(t, r["addr"].str(), b.addr, e)) return fail("address: " + e);
            b.addrExpr = r["addr"].str();
            b.size = r.has("size") ? (int)Num(r["size"]) : (b.kind == livedbg::Kind::Sw || b.kind == livedbg::Kind::HwExec ? 1 : 4);
            b.cond = r["cond"].str(); b.log = r["log"].str();
            std::string a = r["action"].str();
            b.action = a == "log" ? livedbg::Action::Log : a == "count" ? livedbg::Action::Count : livedbg::Action::Break;
            b.oneshot = r["oneshot"].boolean(false); b.enabled = r.has("enabled") ? r["enabled"].boolean(true) : true;
            std::string res = cmd == "bp_add" ? dbg->addBp(b) : dbg->updateBp((int)Num(r["bp"]), b);
            if (res.find("\"ok\":true") != std::string::npos) saveSessions();
            return res;
        }
        return fail("unknown command '" + cmd + "'");
    }

    int run() {
        std::string line;
        while (!quit && std::getline(std::cin, line)) {
            if (line.empty()) continue;
            rmjson::Value r; std::string err;
            if (!rmjson::Parse(line, r, err)) { reply("{\"id\":null,\"ok\":false,\"error\":\"bad JSON: " + Esc(err) + "\"}"); continue; }
            std::string id = r.has("id") ? (r["id"].isNum() ? std::to_string((long long)r["id"].num()) : "\"" + Esc(r["id"].str()) + "\"") : "null";
            // diagnostics: RM_LIVE_TRACE=<file> logs each command's start and time (the app does not keep our stderr)
            static FILE* trace = getenv("RM_LIVE_TRACE") ? fopen(getenv("RM_LIVE_TRACE"), "a") : nullptr;
            auto t0 = std::chrono::steady_clock::now();
            if (trace) { fprintf(trace, "> %s\n", r["cmd"].str().c_str()); fflush(trace); }
            std::string res = handle(r);
            if (trace) { fprintf(trace, "< %s %lld ms\n", r["cmd"].str().c_str(), (long long)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count()); fflush(trace); }
            reply("{\"id\":" + id + "," + res + "}");
        }
        return 0;
    }
};

// ---- self-test: scan this process ---------------------------------------------------------------------------------
int SelfTest() {
    int fails = 0;
    auto check = [&](const char* what, bool ok, const std::string& info = "") { printf("%s  %s%s%s\n", ok ? "PASS" : "FAIL", what, ok || info.empty() ? "" : ": ", ok ? "" : info.c_str()); if (!ok) ++fails; };
    // a buffer with known values at known places
    std::vector<uint8_t> buf(1 << 20, 0);
    uint32_t marks[3] = { 0x1000, 0x2340, 0x7FFF0 };
    for (uint32_t o : marks) { uint32_t v = 0x13371337; memcpy(&buf[o], &v, 4); }
    float f = 99.75f; memcpy(&buf[0x5000], &f, 4);
    const char* s = "reverseme-live-selftest"; memcpy(&buf[0x9000], s, strlen(s));
    uint64_t base = (uint64_t)(uintptr_t)buf.data();
    livescan::Reader rd = [](uint64_t a, void* d, size_t n) { memcpy(d, (void*)(uintptr_t)a, n); return n; };
    std::vector<livescan::Region> regs{ { base, buf.size() } };
    auto has = [&](livescan::Scanner& sc, uint64_t a) { for (auto& h : sc.page(0, 1000000)) if (h.addr == a) return true; return false; };
    std::string err;
    livescan::Scanner sc; livescan::Query q;
    q.type = livescan::VType::U32; q.value = "0x13371337";
    check("exact 4-byte scan finds every copy", sc.first(q, regs, rd, 4, err) && sc.count() == 3 && has(sc, base + 0x2340), std::to_string(sc.count()) + " " + err);
    uint32_t nv = 0x13371338; memcpy(&buf[0x2340], &nv, 4);
    livescan::Query n; n.mode = livescan::Mode::Changed;
    check("next scan 'changed' keeps the one that changed", sc.next(n, rd, 4, err) && sc.count() == 1 && has(sc, base + 0x2340), std::to_string(sc.count()));
    sc.undo();
    check("undo scan brings the previous results back", sc.count() == 3);
    n.mode = livescan::Mode::IncreasedBy; n.value = "1";
    check("next scan 'increased by 1'", sc.next(n, rd, 4, err) && sc.count() == 1, err);
    livescan::Query fq; fq.type = livescan::VType::F32; fq.value = "100";
    sc.first(fq, regs, rd, 2, err);
    check("float scan rounds like Cheat Engine (100 finds 99.75)", has(sc, base + 0x5000), std::to_string(sc.count()));
    fq.value = "99.7";
    sc.first(fq, regs, rd, 2, err);
    check("float 99.7 does not match 99.75 (one decimal: [99.65, 99.75))", !has(sc, base + 0x5000));
    livescan::Query sq; sq.type = livescan::VType::Str; sq.value = "live-selftest";
    check("string scan", sc.first(sq, regs, rd, 2, err) && has(sc, base + 0x9000 + 10), std::to_string(sc.count()));
    livescan::Query aq; aq.type = livescan::VType::Aob; aq.value = "37 13 ?? 13";
    check("array of bytes with a wildcard", sc.first(aq, regs, rd, 2, err) && sc.count() >= 2, std::to_string(sc.count()) + " " + err);
    livescan::Query uq; uq.type = livescan::VType::U32; uq.mode = livescan::Mode::Unknown;
    sc.first(uq, regs, rd, 2, err);
    uint32_t bump = 5; memcpy(&buf[0x7000], &bump, 4);
    livescan::Query inc; inc.mode = livescan::Mode::Increased; inc.signedInt = false;
    check("unknown initial value, then increased", sc.next(inc, rd, 2, err) && sc.count() == 1 && has(sc, base + 0x7000), std::to_string(sc.count()));
    // the expression parser on this process: [ptr]+off
    Target self; self.pid = (int)getpid();
    uint64_t holder = (uint64_t)(uintptr_t)&buf[0x100]; uint64_t target = base + 0x2000; memcpy(&buf[0x100], &target, 8);
    char ex[64]; snprintf(ex, sizeof ex, "[%llx]+10", (unsigned long long)holder); uint64_t got = 0;
    check("address expression [pointer]+offset", Resolve(self, ex, got, err) && got == target + 0x10, err);
    // the debugger's recording against a plain copy of every state: random steps, some of which are not recorded and
    // change memory behind its back; old steps are dropped on the way
    {
        using namespace livedbg;
        std::mt19937_64 rng(7);
        struct Moment { RegBlock r; std::vector<uint8_t> m; };
        std::vector<Moment> truth; RegBlock now; std::vector<uint8_t> memory(512); const uint64_t at0 = 0x10020;
        for (auto& b : memory) b = (uint8_t)rng();
        Recording rec; rec.keep(1000); rec.begin(now, 1, 0, 0);
        size_t wrongRegs = 0, wrongMem = 0, notSaid = 0, saidForNothing = 0, wrongWriter = 0; uint64_t gaps = 0;
        std::vector<int64_t> writer(512, -1);          // the step (counted from the start) that wrote each byte last; -2: unseen
        for (int i = 0; i < 4500; ++i) {
            truth.push_back({ now, memory });
            RegBlock next = now; next.rip = rng() % 64; for (int k = 0; k < 2; ++k) next.g[rng() % 16] = rng(); if (rng() % 8 == 0) next.x[rng() % 32] = rng();
            const bool unseen = rng() % 700 == 0;
            if (unseen) {
                for (int k = 0; k < 40; ++k) { size_t o = rng() % 512; memory[o] = (uint8_t)rng(); writer[o] = -2; }
                rec.appendOpaque(next, true, false); ++gaps;
            } else {
                std::vector<Access> acc;
                for (int k = 0, n = (int)(rng() % 3); k < n; ++k) {
                    Access a; a.size = (uint16_t)(1u << (rng() % 5)); const size_t o = rng() % (512 - a.size); a.addr = at0 + o; a.wr = k == n - 1 && rng() % 2;
                    a.before.assign(memory.begin() + (long)o, memory.begin() + (long)(o + a.size));
                    if (a.wr) { for (int j = 0; j < a.size; ++j) { memory[o + j] = (uint8_t)rng(); writer[o + j] = i; } a.after.assign(memory.begin() + (long)o, memory.begin() + (long)(o + a.size)); }
                    acc.push_back(a);
                }
                rec.append(next, acc);
            }
            now = next;
            if (i % 50) continue;
            const uint64_t base2 = rec.dropped();
            for (int t2 = 0; t2 < 40; ++t2) {
                const uint64_t p = rng() % (rec.size() + 1);
                const Moment last{ now, memory }; const Moment& want = base2 + p < truth.size() ? truth[base2 + p] : last;
                const RegBlock r2 = rec.at(p); if (memcmp(&r2, &want.r, sizeof r2)) ++wrongRegs;
                const size_t o = rng() % 480; std::vector<uint8_t> got(memory.begin() + (long)o, memory.begin() + (long)(o + 32));
                const size_t unsure = rec.memory(p, at0 + o, got.data(), 32);
                size_t diff = 0; for (int j = 0; j < 32; ++j) diff += got[j] != want.m[o + j];
                if (diff > unsure) { ++wrongMem; if (!unsure) ++notSaid; }
                if (unsure && !rec.gapIn(p, rec.size())) ++saidForNothing;
            }
            const size_t o = rng() % 512; int64_t gap = -1; const int64_t w = rec.lastWrite(rec.size(), at0 + o, 1, gap);
            if (writer[o] >= (int64_t)base2 && w != writer[o] - (int64_t)base2) ++wrongWriter;
            if (writer[o] == -2 && gap < 0 && gaps && rec.gapIn(0, rec.size())) ++wrongWriter;
        }
        const std::string info = std::to_string(wrongRegs) + " registers, " + std::to_string(wrongMem) + " memory (" + std::to_string(notSaid) + " unmarked), " + std::to_string(saidForNothing) + " marked for nothing";
        check("recording: registers at any earlier step, also after old steps were dropped", !wrongRegs && rec.dropped() > 2000, info + ", dropped " + std::to_string(rec.dropped()));
        check("recording: memory at any earlier step, and every byte that may differ is counted", !wrongMem && !saidForNothing && gaps > 2, info);
        check("recording: the last writer of a byte", !wrongWriter, std::to_string(wrongWriter));
    }
    printf("\n%d failed\n", fails);
    return fails ? 1 : 0;
}

} // namespace

int Run(int argc, char** argv) {
    for (int i = 2; i < argc; ++i) if (std::string(argv[i]) == "--self-test") return SelfTest();
    // the protocol keeps the real stdout to itself; anything else printing to stdout (the CLI code behind the hooks)
    // lands on stderr from now on
    fflush(stdout);
#ifdef _WIN32
    int proto = _dup(1);   // not inherited by the programs we start; lines end in \n alone on both sides
    if (proto >= 0) { _setmode(proto, _O_BINARY); g_proto = _fdopen(proto, "wb"); _dup2(2, 1); }
#else
    int proto = dup(1);
    if (proto >= 0) { g_proto = fdopen(proto, "w"); dup2(2, 1); }
#endif
    Server s;
    return s.run();
}

} // namespace liveserver
