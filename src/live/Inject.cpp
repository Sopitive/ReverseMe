// live/Inject.cpp -- see Inject.h.
#include "live/Inject.h"
#include "live/OsWin.h"
#include <algorithm>
#include <cstring>
#include <fstream>
#include <sstream>
#ifndef _WIN32
#include <cerrno>
#include <csignal>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#endif

namespace liveinj {

namespace {
#ifndef _WIN32
struct MapLine { uint64_t lo, hi; std::string perm, path; };
std::vector<MapLine> Maps(int pid) {
    std::vector<MapLine> v;
    std::ifstream f("/proc/" + std::to_string(pid) + "/maps");
    std::string line;
    while (std::getline(f, line)) {
        MapLine m{}; char perm[8] = {}; unsigned long long lo = 0, hi = 0;
        if (sscanf(line.c_str(), "%llx-%llx %7s", &lo, &hi, perm) != 3) continue;
        m.lo = lo; m.hi = hi; m.perm = perm;
        size_t p = line.find('/'); if (p == std::string::npos) p = line.find('[');
        if (p != std::string::npos) m.path = line.substr(p);
        v.push_back(m);
    }
    return v;
}
#endif
constexpr uint64_t kGran = 0x10000, kLowest = 0x10000, kTop = 0x7FFFFFFF0000ull, kReach = 0x80000000ull - 0x10000;
uint64_t Up(uint64_t a) { return (a + kGran - 1) & ~(kGran - 1); }
uint64_t Down(uint64_t a) { return a & ~(kGran - 1); }
}

#ifndef _WIN32
uint64_t FindSyscallInsn(int pid) {
    auto maps = Maps(pid);
    // the C library first (its pages are what every thread already runs), then any executable mapping
    std::stable_sort(maps.begin(), maps.end(), [](const MapLine& a, const MapLine& b) {
        auto rank = [](const MapLine& m) { return m.path.find("libc.so") != std::string::npos ? 0 : m.path.find("ntdll") != std::string::npos ? 1 : 2; };
        return rank(a) < rank(b); });
    for (auto& m : maps) {
        if (m.perm.size() < 3 || m.perm[0] != 'r' || m.perm[2] != 'x' || m.path == "[vsyscall]") continue;
        std::vector<uint8_t> buf(64 * 1024);
        for (uint64_t a = m.lo; a < m.hi; a += buf.size() - 1) {
            size_t n = (size_t)std::min<uint64_t>(buf.size(), m.hi - a);
            iovec l{ buf.data(), n }, r{ (void*)a, n };
            ssize_t got = process_vm_readv(pid, &l, 1, &r, 1, 0);
            if (got < 2) break;
            for (ssize_t i = 0; i + 1 < got; ++i) if (buf[i] == 0x0F && buf[i + 1] == 0x05) return a + (uint64_t)i;
        }
    }
    return 0;
}

bool Syscall(int tid, uint64_t sysAddr, long nr, const std::vector<uint64_t>& args, uint64_t& ret, int& otherStop, std::string& err) {
    otherStop = -1;
    if (!sysAddr) { err = "no syscall instruction found in the target's code"; return false; }
    user_regs_struct saved{};
    if (ptrace(PTRACE_GETREGS, tid, 0, &saved) != 0) { err = "cannot read thread " + std::to_string(tid) + "'s registers: " + strerror(errno); return false; }
    user_regs_struct r = saved;
    uint64_t a[6] = {}; for (size_t i = 0; i < args.size() && i < 6; ++i) a[i] = args[i];
    r.rax = (uint64_t)nr; r.rdi = a[0]; r.rsi = a[1]; r.rdx = a[2]; r.r10 = a[3]; r.r8 = a[4]; r.r9 = a[5];
    r.rip = sysAddr; r.orig_rax = (uint64_t)-1; r.eflags &= ~0x100ull;
    if (ptrace(PTRACE_SETREGS, tid, 0, &r) != 0) { err = std::string("cannot set registers: ") + strerror(errno); return false; }
    bool ok = false;
    for (int tries = 0; tries < 8; ++tries) {
        if (ptrace(PTRACE_SINGLESTEP, tid, 0, 0) != 0) { err = std::string("single-step: ") + strerror(errno); break; }
        int st = 0;
        if (waitpid(tid, &st, __WALL) != tid) { err = std::string("wait: ") + strerror(errno); break; }
        if (WIFEXITED(st) || WIFSIGNALED(st)) { err = "the thread ended"; return false; }
        if (!WIFSTOPPED(st)) continue;
        user_regs_struct after{}; ptrace(PTRACE_GETREGS, tid, 0, &after);
        if (WSTOPSIG(st) == SIGTRAP && after.rip == sysAddr + 2) { ret = after.rax; ok = true; break; }
        if (after.rip == sysAddr + 2) { ret = after.rax; ok = true; if (WSTOPSIG(st) != SIGTRAP) otherStop = st; break; }
        // a signal arrived before the step ran: keep it for later, step again
        if (WSTOPSIG(st) != SIGTRAP) otherStop = st;
    }
    ptrace(PTRACE_SETREGS, tid, 0, &saved);
    if (!ok && err.empty()) err = "the system call did not complete";
    return ok;
}

bool WithSeized(int pid, const std::function<bool(int, int&, std::string&)>& f, std::string& err) {
    if (ptrace(PTRACE_SEIZE, pid, 0, 0) != 0) { err = "cannot trace process " + std::to_string(pid) + ": " + strerror(errno); return false; }
    int st = 0, other = -1;
    if (ptrace(PTRACE_INTERRUPT, pid, 0, 0) != 0 || waitpid(pid, &st, __WALL) != pid) { err = std::string("cannot stop it: ") + strerror(errno); ptrace(PTRACE_DETACH, pid, 0, 0); return false; }
    // a signal-delivery stop came first: the thread is stopped all the same; the signal goes back at the detach
    if (WIFSTOPPED(st) && ((unsigned)st >> 16) != PTRACE_EVENT_STOP) {
        other = st;
        // the interrupt is still owed: take it so the detach leaves nothing behind
        int st2 = 0; if (waitpid(pid, &st2, __WALL | WNOHANG) == pid && WIFSTOPPED(st2) && ((unsigned)st2 >> 16) != PTRACE_EVENT_STOP) other = st2;
    }
    int more = -1;
    bool ok = f(pid, more, err);
    if (more >= 0) other = more;
    int sig = other >= 0 && WIFSTOPPED(other) && WSTOPSIG(other) != SIGTRAP ? WSTOPSIG(other) : 0;
    ptrace(PTRACE_DETACH, pid, 0, (void*)(long)sig);
    return ok;
}
#else
uint64_t FindSyscallInsn(int) { return 0; }
bool Syscall(int, uint64_t, long, const std::vector<uint64_t>&, uint64_t&, int&, std::string& err) { err = "not on Windows"; return false; }
bool WithSeized(int, const std::function<bool(int, int&, std::string&)>&, std::string& err) { err = "not on Windows"; return false; }
#endif

std::vector<Gap> FreeGaps(int pid) {
#ifdef _WIN32
    std::vector<Gap> v; for (auto& [lo, hi] : liveos::FreeGaps(pid)) if (lo < kTop) v.push_back({ lo, std::min(hi, kTop) });
    return v;
#else
    auto maps = Maps(pid);
    std::sort(maps.begin(), maps.end(), [](const MapLine& a, const MapLine& b) { return a.lo < b.lo; });
    std::vector<Gap> v; uint64_t at = kLowest;
    for (auto& m : maps) {
        if (m.lo >= kTop) break;
        if (m.lo > at) v.push_back({ at, m.lo });
        at = std::max(at, m.hi);
    }
    if (at < kTop) v.push_back({ at, kTop });
    return v;
#endif
}

std::vector<uint64_t> NearCandidates(int pid, uint64_t near, uint64_t size) {
    size = Up(size ? size : 1);
    uint64_t lo = near > kReach + kLowest ? near - kReach : kLowest;
    uint64_t hi = near + kReach > near ? near + kReach - size : kTop;
    std::vector<std::pair<uint64_t, uint64_t>> c;   // distance, address
    for (auto& g : FreeGaps(pid)) {
        uint64_t gLo = std::max(Up(g.lo), Up(lo)), gHi = std::min(g.hi, hi + size);
        if (gHi < size || Down(gHi - size) < gLo) continue;
        uint64_t last = Down(gHi - size);
        uint64_t a = near <= gLo ? gLo : near >= last ? last : Up(near);
        if (a > last) a = last;
        c.push_back({ a > near ? a - near : near - a, a });
        // a second choice at the gap's other end: the closest one may be taken between now and the mmap
        uint64_t b = a == gLo ? last : gLo;
        if (b != a) c.push_back({ b > near ? b - near : near - b, b });
    }
    std::sort(c.begin(), c.end());
    std::vector<uint64_t> v; for (auto& x : c) v.push_back(x.second);
    return v;
}

} // namespace liveinj
