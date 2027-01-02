// LiveDump.cpp -- write a Windows minidump (MDMP, full memory) of a live Wine / Proton process from Linux, with no help
// from Wine: memory through process_vm_readv, registers through ptrace.
//
// Why natively: a hung Wine process is often hung BECAUSE its wineserver is gone (a Proton session torn down under a
// program protontricks started inside it: every server call then blocks forever) -- and then no Win32 tool (dbghelp,
// createdump, a debugger under Wine) can reach it at all. This only needs the Linux view.
//
// Thread contexts: a thread running PE code is described by its ptrace registers. A thread inside Wine's Unix side (a
// system call -- where every blocked thread is) has Unix registers; the program's are in Wine's per-thread syscall
// frame. Found as in live/Server.cpp `callstack`: a pointer near TEB+0x2F0..0x400 leads to a machine-frame shape
// (rip in a PE module, cs 0x33, eflags bit 1, rsp inside the TEB's stack bounds, ss 0x2B); Wine's x86_64
// `struct syscall_frame` keeps rip at +0x70, so the frame starts 0x70 below it, and the non-volatile registers sit at
// fixed offsets (rbx +0x08, rsi +0x20, rdi +0x28, r12..r15 +0x50..+0x68, rbp +0x98) -- what an unwinder (the CLR's DAC)
// needs to walk the program's stack from there.
//
// Streams: SystemInfo, ModuleList (PE TimeDateStamp / CheckSum / SizeOfImage from the in-memory header, VS_FIXEDFILEINFO
// from the file on disk), ThreadList (Windows thread ids from TEB.ClientId, CONTEXT, a copy of each stack), MiscInfo
// (the Windows process id), Memory64List (every readable mapping but devices).
#include "mem/Mem.h"
#include "LiveLinux.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <string>
#include <vector>
#include <map>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <dirent.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <sys/ptrace.h>
#include <sys/user.h>

#ifndef PTRACE_SEIZE
#define PTRACE_SEIZE 0x4206
#endif
#ifndef PTRACE_INTERRUPT
#define PTRACE_INTERRUPT 0x4207
#endif

namespace live {
namespace {

struct Region { uint64_t lo, hi; };

std::vector<Region> ReadableRegions(int pid) {
    std::vector<Region> v;
    std::ifstream f("/proc/" + std::to_string(pid) + "/maps");
    std::string line;
    while (std::getline(f, line)) {
        unsigned long long lo = 0, hi = 0; char perm[8] = {};
        if (sscanf(line.c_str(), "%llx-%llx %7s", &lo, &hi, perm) != 3 || perm[0] != 'r') continue;
        size_t sl = line.find('/'), br = line.find('[');
        std::string path = sl != std::string::npos ? line.substr(sl) : br != std::string::npos ? line.substr(br) : "";
        if (path.rfind("/dev/", 0) == 0 || path == "[vvar]" || path == "[vvar_vclock]" || path == "[vsyscall]") continue;   // devices (GPU), kernel pages
        if (hi - lo > (64ull << 30)) continue;
        if (!v.empty() && v.back().hi == lo) v.back().hi = hi; else v.push_back({ lo, hi });
    }
    return v;
}

size_t Rd(int pid, uint64_t a, void* b, size_t n) {
    iovec l{ b, n }, r{ (void*)(uintptr_t)a, n };
    ssize_t got = process_vm_readv(pid, &l, 1, &r, 1, 0);
    return got > 0 ? (size_t)got : 0;
}
template <class T> T Rv(int pid, uint64_t a) { T x{}; Rd(pid, a, &x, sizeof x); return x; }

// VS_FIXEDFILEINFO (52 bytes, signature 0xFEEF04BD) out of the module file's version resource
bool FixedFileInfo(const std::string& path, uint8_t out[52]) {
    std::ifstream f(path, std::ios::binary); if (!f) return false;
    std::string d((std::istreambuf_iterator<char>(f)), {});
    for (size_t i = 0; i + 52 <= d.size(); i += 4)
        if ((uint8_t)d[i] == 0xBD && (uint8_t)d[i + 1] == 0x04 && (uint8_t)d[i + 2] == 0xEF && (uint8_t)d[i + 3] == 0xFE) { memcpy(out, d.data() + i, 52); return true; }
    return false;
}

struct Buf {
    std::vector<uint8_t> b;
    uint32_t at() const { return (uint32_t)b.size(); }
    void put(const void* p, size_t n) { const uint8_t* q = (const uint8_t*)p; b.insert(b.end(), q, q + n); }
    template <class T> void put(T v) { put(&v, sizeof v); }
    void align(size_t a) { while (b.size() % a) b.push_back(0); }
    template <class T> void set(uint32_t off, T v) { memcpy(b.data() + off, &v, sizeof v); }
    uint32_t str(const std::string& s) {   // MINIDUMP_STRING: byte length, UTF-16, NUL
        align(4); uint32_t r = at(); put<uint32_t>((uint32_t)(s.size() * 2));
        for (unsigned char c : s) put<uint16_t>(c);
        put<uint16_t>(0); return r;
    }
};

std::string WinPath(const std::string& p) { if (p.empty() || p[0] != '/') return p; std::string w = "Z:" + p; for (auto& c : w) if (c == '/') c = '\\'; return w; }

} // namespace

// Stop every thread, write the dump, let them go. false + err on failure; stats to `note`.
bool WriteMiniDump(int pid, const std::string& out, std::string& err, std::string& note) {
    // 1. stop the threads (a consistent heap and real registers)
    std::vector<int> tids;
    if (DIR* d = opendir(("/proc/" + std::to_string(pid) + "/task").c_str())) {
        while (dirent* e = readdir(d)) if (isdigit((unsigned char)e->d_name[0])) tids.push_back(atoi(e->d_name));
        closedir(d);
    }
    if (tids.empty()) { err = "process " + std::to_string(pid) + " has no threads"; return false; }
    mem::Spare() = true;   // ending here could take the other program along
    std::vector<int> seized;
    for (int t : tids) {
        if (ptrace(PTRACE_SEIZE, t, 0, 0) != 0) {
            int e = errno;
            for (int s : seized) ptrace(PTRACE_DETACH, s, 0, 0);
            err = std::string("cannot stop thread ") + std::to_string(t) + ": " + strerror(e) +
                  (e == EPERM ? " (ptrace not permitted: Steam-started games allow it; otherwise ptrace_scope=0 or cap_sys_ptrace)" : "") +
                  (e == EBUSY || e == EPERM ? " -- a `reverseme attach` session or another debugger on it must `detach` first" : "");
            return false;
        }
        seized.push_back(t);
    }
    std::map<int, user_regs_struct> regs;
    for (int t : seized) {
        ptrace(PTRACE_INTERRUPT, t, 0, 0);
        int st = 0; waitpid(t, &st, __WALL);
        user_regs_struct r{}; if (ptrace(PTRACE_GETREGS, t, 0, &r) == 0) regs[t] = r;
    }
    auto release = [&] { for (int t : seized) ptrace(PTRACE_DETACH, t, 0, 0); };

    auto mods = Modules(pid);
    auto inModule = [&](uint64_t a) { for (auto& m : mods) if (a >= m.base && a < m.end) return true; return false; };

    // 2. per thread: TEB, Windows ids, the program's registers
    struct Th { uint32_t wtid = 0; uint64_t teb = 0; uint8_t ctx[0x4D0] = {}; uint64_t rsp = 0, stackBase = 0; std::string how; };
    std::vector<Th> ths; uint32_t wpid = 0; size_t fromFrame = 0, direct = 0, unknown = 0;
    for (auto& [t, r] : regs) {
        Th h; h.teb = r.gs_base ? r.gs_base : r.fs_base;
        if (!h.teb || Rv<uint64_t>(pid, h.teb + 0x30) != h.teb) { ++unknown; continue; }   // NT_TIB.Self: not a Windows thread
        h.wtid = (uint32_t)Rv<uint64_t>(pid, h.teb + 0x48);
        if (!wpid) wpid = (uint32_t)Rv<uint64_t>(pid, h.teb + 0x40);
        h.stackBase = Rv<uint64_t>(pid, h.teb + 0x08);
        uint64_t stackLimit = Rv<uint64_t>(pid, h.teb + 0x10);
        uint64_t g[18] = { r.rax, r.rcx, r.rdx, r.rbx, r.rsp, r.rbp, r.rsi, r.rdi, r.r8, r.r9, r.r10, r.r11, r.r12, r.r13, r.r14, r.r15, r.rip, r.eflags };
        if (inModule(r.rip)) { h.how = "registers"; ++direct; }
        else {   // in Wine's Unix side: the program's registers from the syscall frame
            bool ok = false;
            for (uint64_t off = 0x2F0; off < 0x400 && !ok; off += 8) {
                uint64_t pf = Rv<uint64_t>(pid, h.teb + off); if (pf < 0x10000) continue;
                uint64_t fr[64] = {}; size_t got = Rd(pid, pf, fr, sizeof fr) / 8;
                for (size_t i = 0; i + 4 < got; ++i)
                    if (fr[i + 1] == 0x33 && fr[i + 4] == 0x2B && (fr[i + 2] & 2) && fr[i + 3] >= stackLimit && fr[i + 3] < h.stackBase && inModule(fr[i]) && i * 8 >= 0x70) {
                        uint64_t base = pf + i * 8 - 0x70; uint64_t sf[20] = {};
                        if (Rd(pid, base, sf, sizeof sf) != sizeof sf) break;
                        // syscall_frame: rax rbx rcx rdx rsi rdi r8 r9 r10 r11 r12 r13 r14 r15 rip cs eflags rsp ss rbp
                        g[0] = sf[0]; g[3] = sf[1]; g[1] = sf[2]; g[2] = sf[3]; g[6] = sf[4]; g[7] = sf[5];
                        g[8] = sf[6]; g[9] = sf[7]; g[10] = sf[8]; g[11] = sf[9]; g[12] = sf[10]; g[13] = sf[11]; g[14] = sf[12]; g[15] = sf[13];
                        g[16] = sf[14]; g[17] = sf[16]; g[4] = sf[17]; g[5] = sf[19];
                        ok = true; break;
                    }
            }
            if (ok) { h.how = "Wine syscall frame"; ++fromFrame; } else { h.how = "registers (Unix side)"; ++unknown; }
        }
        // CONTEXT (x64): flags CONTEXT_AMD64|CONTROL|INTEGER|SEGMENTS, segments, eflags, rax..r15, rip
        uint32_t flags = 0x10000B; memcpy(h.ctx + 0x30, &flags, 4);
        uint16_t seg[6] = { 0x33, 0x2B, 0x2B, 0x53, 0x2B, 0x2B }; memcpy(h.ctx + 0x38, seg, sizeof seg);
        uint32_t efl = (uint32_t)g[17]; memcpy(h.ctx + 0x44, &efl, 4);
        const int ord[16] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };   // rax rcx rdx rbx rsp rbp rsi rdi r8..r15
        for (int k = 0; k < 16; ++k) memcpy(h.ctx + 0x78 + 8 * k, &g[ord[k]], 8);
        memcpy(h.ctx + 0xF8, &g[16], 8);
        h.rsp = g[4];
        ths.push_back(h);
    }

    // 3. the small streams
    Buf B;
    const uint32_t nStreams = 5;
    B.put<uint32_t>(0x504D444D); B.put<uint32_t>(0xA793); B.put<uint32_t>(nStreams); B.put<uint32_t>(32);
    B.put<uint32_t>(0); B.put<uint32_t>((uint32_t)time(nullptr)); B.put<uint64_t>(0x2 /* MiniDumpWithFullMemory */);
    const uint32_t dir = B.at(); for (uint32_t i = 0; i < nStreams * 3; ++i) B.put<uint32_t>(0);
    auto entry = [&](int i, uint32_t type, uint32_t size, uint32_t rva) { B.set(dir + i * 12, type); B.set(dir + i * 12 + 4, size); B.set(dir + i * 12 + 8, rva); };

    // SystemInfo (7): AMD64, Windows 10
    B.align(8); uint32_t si = B.at();
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    B.put<uint16_t>(9); B.put<uint16_t>(6); B.put<uint16_t>(0); B.put<uint8_t>((uint8_t)std::min<long>(ncpu, 255)); B.put<uint8_t>(1);
    B.put<uint32_t>(10); B.put<uint32_t>(0); B.put<uint32_t>(19045); B.put<uint32_t>(2);
    uint32_t csdAt = B.at(); B.put<uint32_t>(0); B.put<uint16_t>(0x100); B.put<uint16_t>(0);
    for (int i = 0; i < 6; ++i) B.put<uint32_t>(0);
    uint32_t siSize = B.at() - si;
    uint32_t csd = B.str(""); B.set(csdAt, csd);
    entry(0, 7, siSize, si);

    // ModuleList (4)
    B.align(8); uint32_t ml = B.at(); B.put<uint32_t>((uint32_t)mods.size());
    std::vector<uint32_t> nameAt;
    for (auto& m : mods) {
        uint32_t peOff = Rv<uint32_t>(pid, m.base + 0x3C);
        uint32_t stamp = Rv<uint32_t>(pid, m.base + peOff + 8), sum = Rv<uint32_t>(pid, m.base + peOff + 0x58), size = Rv<uint32_t>(pid, m.base + peOff + 0x50);
        if (!size) size = (uint32_t)(m.end - m.base);
        uint8_t ffi[52] = {}; FixedFileInfo(m.path, ffi);
        B.put<uint64_t>(m.base); B.put<uint32_t>(size); B.put<uint32_t>(sum); B.put<uint32_t>(stamp);
        nameAt.push_back(B.at()); B.put<uint32_t>(0);
        B.put(ffi, 52);
        for (int i = 0; i < 4; ++i) B.put<uint32_t>(0);   // CvRecord, MiscRecord
        B.put<uint64_t>(0); B.put<uint64_t>(0);
    }
    uint32_t mlSize = B.at() - ml;
    for (size_t i = 0; i < mods.size(); ++i) B.set(nameAt[i], B.str(WinPath(mods[i].path.empty() ? mods[i].name : mods[i].path)));
    entry(1, 4, mlSize, ml);

    // ThreadList (3): contexts and stack copies (capped 1 MB) after the records
    B.align(8); uint32_t tl = B.at(); B.put<uint32_t>((uint32_t)ths.size());
    std::vector<uint32_t> recAt;
    for (auto& h : ths) {
        recAt.push_back(B.at());
        B.put<uint32_t>(h.wtid); B.put<uint32_t>(0); B.put<uint32_t>(0x20); B.put<uint32_t>(0); B.put<uint64_t>(h.teb);
        for (int i = 0; i < 6; ++i) B.put<uint32_t>(0);   // Stack {start, size, rva}, ThreadContext {size, rva}
    }
    uint32_t tlSize = B.at() - tl;
    for (size_t i = 0; i < ths.size(); ++i) {
        auto& h = ths[i];
        B.align(16); uint32_t c = B.at(); B.put(h.ctx, sizeof h.ctx);
        B.set(recAt[i] + 40, (uint32_t)sizeof h.ctx); B.set(recAt[i] + 44, c);
        if (h.rsp && h.stackBase > h.rsp && h.stackBase - h.rsp < (64u << 20)) {
            uint64_t lo = h.rsp & ~0xFull, n = std::min<uint64_t>(h.stackBase - lo, 1u << 20);
            std::vector<uint8_t> st(n, 0); Rd(pid, lo, st.data(), n);
            B.align(16); uint32_t s = B.at(); B.put(st.data(), n);
            B.set(recAt[i] + 24, lo); B.set(recAt[i] + 32, (uint32_t)n); B.set(recAt[i] + 36, s);
        }
    }
    entry(2, 3, tlSize, tl);

    // MiscInfo (15): the Windows process id
    B.align(8); uint32_t mi = B.at();
    B.put<uint32_t>(24); B.put<uint32_t>(1); B.put<uint32_t>(wpid); B.put<uint32_t>(0); B.put<uint32_t>(0); B.put<uint32_t>(0);
    entry(3, 15, 24, mi);

    // Memory64List (9): descriptors here, the data after everything
    auto regions = ReadableRegions(pid);
    B.align(8); uint32_t m64 = B.at();
    B.put<uint64_t>(regions.size()); uint32_t baseRvaAt = B.at(); B.put<uint64_t>(0);
    for (auto& r : regions) { B.put<uint64_t>(r.lo); B.put<uint64_t>(r.hi - r.lo); }
    entry(4, 9, B.at() - m64, m64);
    B.align(16);
    B.set<uint64_t>(baseRvaAt, B.at());

    FILE* f = fopen(out.c_str(), "wb");
    if (!f) { release(); err = "cannot write " + out + ": " + strerror(errno); return false; }
    fwrite(B.b.data(), 1, B.b.size(), f);
    std::vector<uint8_t> chunk(1 << 20);
    uint64_t total = 0, unread = 0;
    for (auto& r : regions)
        for (uint64_t a = r.lo; a < r.hi; a += chunk.size()) {
            size_t n = (size_t)std::min<uint64_t>(chunk.size(), r.hi - a);
            size_t got = Rd(pid, a, chunk.data(), n);
            if (got < n) {   // page by page: an unreadable page stays zeros
                for (size_t p = got; p < n; p += 4096) { size_t k = std::min<size_t>(4096, n - p); if (Rd(pid, a + p, chunk.data() + p, k) != k) { memset(chunk.data() + p, 0, k); unread += k; } }
            }
            fwrite(chunk.data(), 1, n, f); total += n;
        }
    fclose(f);
    release();
    std::ostringstream o;
    o << ths.size() << " Windows threads (" << fromFrame << " from Wine's syscall frame, " << direct << " running PE code, " << unknown
      << " without a program context), " << mods.size() << " modules, " << regions.size() << " regions, " << (total >> 20) << " MB"
      << (unread ? " (" + std::to_string(unread >> 20) + " MB unreadable, zeros)" : "") << "; Windows pid " << wpid;
    note = o.str();
    return true;
}

int Dump(const std::vector<std::string>& args) {
    std::string target, out;
    // the dump file is positional: `--out` is reverseme's global stdout redirect
    for (size_t i = 0; i < args.size(); ++i) {
        if (target.empty()) target = args[i];
        else if (out.empty()) out = args[i];
        else { fprintf(stderr, "dump: unexpected argument '%s'\n", args[i].c_str()); return 2; }
    }
    if (target.empty()) { fprintf(stderr, "usage: reverseme dump <Prog.exe | pid> [file.dmp]\n"); return 2; }
    int pid = FindWinePid(target);
    if (pid <= 0) { fprintf(stderr, "dump: no Wine process runs '%s'\n", target.c_str()); return 3; }
    if (out.empty()) out = std::to_string(pid) + ".dmp";
    std::string err, note;
    if (!WriteMiniDump(pid, out, err, note)) { fprintf(stderr, "dump: %s\n", err.c_str()); return 4; }
    printf("wrote %s: %s\n", out.c_str(), note.c_str());
    return 0;
}

} // namespace live
