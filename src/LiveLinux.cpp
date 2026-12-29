// LiveLinux.cpp — Linux implementation of ReverseMe's live-process verbs.
// See LiveLinux.h for the architecture. This file is Linux-only and is built
// only when RM_NO_LIVE is 0 under RM_LINUX (see build.sh / rm_config.h). It is
// deliberately self-contained POSIX and does not use the Win32 compat shims.

#include "LiveLinux.h"
#include "LiveDisplace.h"
#include "LivePe.h"
#include "live/Unwind.h"      // stack unwinding for the sampling profiler
#include "live/Profile.h"     // the engine-agnostic profiler core
#include "live/PerfSampler.h" // shared perf_event_open sampler (engine B)
#include "live/OffCpu.h"     // off-CPU poller (no ptrace stop) + /proc helpers
#include "live/ProfAnalysis.h" // per-thread / waits / frames / report / diff analyses
#include "live/ProfSymbols.h" // shared symbolizer: content auto-match + auto-find PDBs (profsym::Resolver)
#include "Names.h"            // rmnames: symbolize a sampled address
#include "pdb/Pdb.h"          // rmpdb: load real names from a .pdb (profile --pdb)

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <cctype>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <deque>
#include <fstream>     // profile report: re-render a stored samples.jsonl
#include <array>
#include <cstddef>
#include <algorithm>
#include <chrono>
#include <cmath>

#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <signal.h>
#include <poll.h>
#include <time.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/signalfd.h>
#include <sys/mman.h>          // perf ring-buffer mmap (profile --engine perf)
#include <sys/ioctl.h>         // PERF_EVENT_IOC_*
#include <sys/syscall.h>       // SYS_perf_event_open
#include <linux/perf_event.h>  // perf_event_open sampling

#ifndef PTRACE_SEIZE
#define PTRACE_SEIZE 0x4206
#endif
#ifndef PTRACE_INTERRUPT
#define PTRACE_INTERRUPT 0x4207
#endif
#ifndef PTRACE_EVENT_CLONE
#define PTRACE_EVENT_CLONE 3
#endif
#ifndef PTRACE_EVENT_STOP
#define PTRACE_EVENT_STOP 128
#endif
#ifndef PTRACE_O_TRACECLONE
#define PTRACE_O_TRACECLONE 0x00000008
#endif

namespace live {
namespace {

// ===========================================================================
// Small formatting helpers (match the Windows Util.cpp output byte-for-byte).
// ===========================================================================
std::string Hex64(uint64_t v) {
    char b[32]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v);
    return b;
}
std::string HexDump(const uint8_t* data, size_t n, size_t bytesPerLine = 16) {
    std::string out; char tmp[16];
    for (size_t i = 0; i < n; i += bytesPerLine) {
        snprintf(tmp, sizeof tmp, "%06zx  ", i); out += tmp;
        for (size_t j = 0; j < bytesPerLine; j++) {
            if (i + j < n) { snprintf(tmp, sizeof tmp, "%02x ", data[i + j]); out += tmp; }
            else out += "   ";
        }
        out += " ";
        for (size_t j = 0; j < bytesPerLine && (i + j) < n; j++) {
            uint8_t c = data[i + j];
            out += (c >= 32 && c <= 126) ? (char)c : '.';
        }
        out += "\n";
    }
    return out;
}

bool IsProbablyUserPtr(uint64_t v) {
    if (v < 0x10000ULL) return false;
    if (v >= 0x0000800000000000ULL) return false;   // non-canonical / kernel
    return true;
}

// ===========================================================================
// Session file: $XDG_RUNTIME_DIR/reverseme/ (fallback /tmp/reverseme-<uid>/).
// Holds just pid + exe + agent socket path; module bases are re-derived from
// /proc/<pid>/maps on every command so module+offset always resolves against
// the LIVE bases (Wine can relocate).
// ===========================================================================
std::string SessionDir() {
    const char* xdg = getenv("XDG_RUNTIME_DIR");
    std::string d = (xdg && *xdg) ? (std::string(xdg) + "/reverseme")
                                  : ("/tmp/reverseme-" + std::to_string(getuid()));
    mkdir(d.c_str(), 0700);
    return d;
}
std::string SessionPath() { return SessionDir() + "/session.json"; }
std::string AgentSockPath(int pid) { return SessionDir() + "/agent-" + std::to_string(pid) + ".sock"; }

bool WriteSession(int pid, const std::string& exe, const std::string& sock) {
    FILE* f = fopen(SessionPath().c_str(), "w");
    if (!f) return false;
    fprintf(f, "{\n  \"pid\": %d,\n  \"exe\": \"%s\",\n  \"sock\": \"%s\"\n}\n",
            pid, exe.c_str(), sock.c_str());
    fclose(f);
    return true;
}
// Lenient reader: pulls pid/exe/sock out of the tiny JSON we write.
bool ReadSession(int& pid, std::string& exe, std::string& sock) {
    FILE* f = fopen(SessionPath().c_str(), "r");
    if (!f) return false;
    std::string s; char buf[512]; size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0) s.append(buf, n);
    fclose(f);
    auto grab = [&](const char* key, std::string& out) -> bool {
        std::string k = std::string("\"") + key + "\"";
        auto p = s.find(k); if (p == std::string::npos) return false;
        p = s.find(':', p); if (p == std::string::npos) return false;
        ++p; while (p < s.size() && (s[p] == ' ' || s[p] == '\t')) ++p;
        if (p < s.size() && s[p] == '"') {
            ++p; auto e = s.find('"', p); if (e == std::string::npos) return false;
            out = s.substr(p, e - p);
        } else {
            auto e = p; while (e < s.size() && (isdigit((unsigned char)s[e]) || s[e] == '-')) ++e;
            out = s.substr(p, e - p);
        }
        return true;
    };
    std::string pidS;
    if (!grab("pid", pidS)) return false;
    pid = atoi(pidS.c_str());
    grab("exe", exe); grab("sock", sock);
    return pid != 0;
}
void ClearSession() { unlink(SessionPath().c_str()); }

// ===========================================================================
// /proc/<pid>/maps -> module (base,end) by basename. The image base of a PE is
// the lowest mapped address of that file.
// ===========================================================================
struct Module { std::string name, path; uint64_t base, end; };

std::string Lower(std::string s) { for (char& c : s) c = (char)tolower((unsigned char)c); return s; }

std::vector<Module> LiveModules(int pid) {
    std::map<std::string, Module> byName;  // keyed on lowercased basename
    std::string mp = "/proc/" + std::to_string(pid) + "/maps";
    FILE* f = fopen(mp.c_str(), "r");
    if (!f) return {};
    char line[1024];
    while (fgets(line, sizeof line, f)) {
        uint64_t a, b; char perms[8]; char path[768] = {0};
        // "a-b perms off dev inode path"
        int got = sscanf(line, "%llx-%llx %7s %*x %*x:%*x %*d %767[^\n]",
                         (unsigned long long*)&a, (unsigned long long*)&b, perms, path);
        if (got < 3) continue;
        if (!path[0]) continue;
        // trim leading spaces of path
        char* p = path; while (*p == ' ') ++p;
        std::string full = p;
        std::string base = full; auto sl = full.find_last_of('/');
        if (sl != std::string::npos) base = full.substr(sl + 1);
        std::string lb = Lower(base);
        if (lb.size() < 4) continue;
        std::string ext = lb.substr(lb.size() - 4);
        if (ext != ".exe" && ext != ".dll") continue;
        auto it = byName.find(lb);
        if (it == byName.end()) byName[lb] = Module{ base, full, a, b };
        else { if (a < it->second.base) it->second.base = a; if (b > it->second.end) it->second.end = b; }
    }
    fclose(f);
    std::vector<Module> out;
    for (auto& kv : byName) out.push_back(kv.second);
    std::sort(out.begin(), out.end(), [](const Module& x, const Module& y){ return x.base < y.base; });
    return out;
}

bool ResolveAddr(int pid, const std::string& expr, uint64_t& out) {
    auto plus = expr.find('+');
    if (plus == std::string::npos) {
        // bare hex VA (with or without 0x)
        char* e = nullptr;
        uint64_t v = strtoull(expr.c_str(), &e, 16);
        if (!e || *e != '\0') return false;
        out = v; return true;
    }
    std::string mod = Lower(expr.substr(0, plus));
    uint64_t off = strtoull(expr.substr(plus + 1).c_str(), nullptr, 16);
    for (auto& m : LiveModules(pid)) if (Lower(m.name) == mod) { out = m.base + off; return true; }
    return false;
}
bool VaToModule(int pid, uint64_t va, std::string& mod, uint64_t& off) {
    for (auto& m : LiveModules(pid)) if (va >= m.base && va < m.end) { mod = m.name; off = va - m.base; return true; }
    return false;
}

// ===========================================================================
// Cross-process memory (no stop required with ptrace_scope<=1, same uid).
// ===========================================================================
bool MemRead(int pid, uint64_t addr, size_t n, std::vector<uint8_t>& out) {
    out.assign(n, 0);
    iovec l{ out.data(), n };
    iovec r{ (void*)(uintptr_t)addr, n };
    ssize_t got = process_vm_readv(pid, &l, 1, &r, 1, 0);
    if (got <= 0) { out.clear(); return false; }
    out.resize((size_t)got);
    return true;
}
bool MemReadExact(int pid, uint64_t addr, void* dst, size_t n) {
    std::vector<uint8_t> b;
    if (!MemRead(pid, addr, n, b) || b.size() < n) return false;
    memcpy(dst, b.data(), n); return true;
}
ssize_t MemWrite(int pid, uint64_t addr, const uint8_t* src, size_t n) {
    iovec l{ (void*)src, n };
    iovec r{ (void*)(uintptr_t)addr, n };
    ssize_t w = process_vm_writev(pid, &l, 1, &r, 1, 0);
    if (w == (ssize_t)n) return w;
    // Fallback: /proc/pid/mem (works when a tracer — e.g. our agent — is attached).
    std::string mp = "/proc/" + std::to_string(pid) + "/mem";
    int fd = open(mp.c_str(), O_RDWR);
    if (fd >= 0) { ssize_t pw = pwrite(fd, src, n, (off_t)addr); close(fd); if (pw == (ssize_t)n) return pw; }
    return w;
}

std::vector<uint8_t> HexToBytes(const std::string& hex) {
    std::vector<uint8_t> out;
    for (size_t i = 0; i + 1 < hex.size(); ) {
        if (isspace((unsigned char)hex[i])) { ++i; continue; }
        out.push_back((uint8_t)strtol(hex.substr(i, 2).c_str(), nullptr, 16));
        i += 2;
    }
    return out;
}

bool NeedSession(int& pid) {
    std::string exe, sock;
    if (!ReadSession(pid, exe, sock)) {
        fprintf(stderr, "Not attached (missing/invalid session file: %s)\n", SessionPath().c_str());
        return false;
    }
    // Confirm the process is still alive.
    if (kill(pid, 0) != 0 && errno == ESRCH) {
        fprintf(stderr, "Not attached: recorded PID %d is gone (run `attach` again)\n", pid);
        ClearSession();
        return false;
    }
    return true;
}

// ===========================================================================
// Agent socket client. Connect, send one command line, read the full reply.
// ===========================================================================
int AgentConnect(const std::string& sock) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    sockaddr_un a{}; a.sun_family = AF_UNIX;
    strncpy(a.sun_path, sock.c_str(), sizeof a.sun_path - 1);
    if (connect(fd, (sockaddr*)&a, sizeof a) != 0) { close(fd); return -1; }
    return fd;
}
// How long a one-shot command waits for the agent's whole reply before giving up on it
// (REVERSEME_AGENT_TIMEOUT seconds, default 30; a wedged agent must not hang the CLI).
int AgentTimeoutMs() {
    const char* e = getenv("REVERSEME_AGENT_TIMEOUT");
    double s = (e && *e) ? atof(e) : 30.0;
    return s > 0 ? (int)(s * 1000) : 30000;
}
bool g_agentTimedOut = false;            // the last AgentSend gave up waiting (vs. no agent at all)
bool AgentSend(const std::string& cmd, std::string& resp) {
    g_agentTimedOut = false;
    int pid; std::string exe, sock;
    if (!ReadSession(pid, exe, sock)) return false;
    int fd = AgentConnect(sock);
    if (fd < 0) return false;
    std::string line = cmd; if (line.empty() || line.back() != '\n') line += '\n';
    if (write(fd, line.data(), line.size()) != (ssize_t)line.size()) { close(fd); return false; }
    shutdown(fd, SHUT_WR);
    resp.clear(); char buf[4096]; ssize_t n;
    struct timespec t0; clock_gettime(CLOCK_MONOTONIC, &t0);
    int limit = AgentTimeoutMs();
    for (;;) {
        struct timespec t1; clock_gettime(CLOCK_MONOTONIC, &t1);
        long left = limit - ((t1.tv_sec - t0.tv_sec) * 1000L + (t1.tv_nsec - t0.tv_nsec) / 1000000L);
        if (left <= 0) { close(fd); g_agentTimedOut = true; return false; }
        pollfd p{ fd, POLLIN, 0 };
        int r = poll(&p, 1, (int)left);
        if (r < 0 && errno == EINTR) continue;
        if (r == 0) continue;                                  // re-checks the deadline
        if (r < 0) break;
        n = read(fd, buf, sizeof buf);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        resp.append(buf, n);
    }
    close(fd);
    return true;
}
void AgentErr() {
    if (g_agentTimedOut)
        fprintf(stderr, "Agent error: no reply within %d s (REVERSEME_AGENT_TIMEOUT); the agent looks stuck. "
                        "`detach` stops it and restores the target.\n", AgentTimeoutMs() / 1000);
    else fprintf(stderr, "Agent error (not attached, or agent not running). Try `attach` again.\n");
}
int AgentVerb(const std::string& cmd) {
    std::string resp;
    if (!AgentSend(cmd, resp)) {
        AgentErr();
        return 1;
    }
    fputs(resp.c_str(), stdout);
    return (resp.rfind("ERR", 0) == 0) ? 1 : 0;
}

// ===========================================================================
// AGENT SERVER
// ===========================================================================
struct BpRec {
    uint64_t addr = 0;
    enum Type { SwExec, HwExec, HwWrite, HwAccess } type = SwExec;
    int size = 1;
    bool autoResume = false;
    bool isHook = false;
    std::string cond;
    uint8_t origByte = 0;        // sw
    int hwSlot = -1;             // hw
    // sw: displaced execution (LiveDisplace.h). planned=false -> restore-and-step fallback.
    bool planned = false;
    uint64_t slot = 0;           // Copy: the slot address in a scratch block
    displace::Plan plan;
    std::string stepNote;        // why there is no plan (STATUS shows it)
    // Roles. A CLI `bp`/`hook` is `user`; `instrument` adds an entry hook (instrId != 0) and
    // per-call return breakpoints (retRefs = live frames returning here). The int3 stays
    // while any role remains (LiveInstr.h).
    bool user = true;
    uint32_t instrId = 0;
    int retRefs = 0;
    // hot-hook guard: hits in the current one-second window (HandleTrapOn)
    std::chrono::steady_clock::time_point winStart{};
    uint32_t winHits = 0;
};

struct AgentState {
    int pid = 0;
    std::string sock;
    std::map<pid_t, bool> tids;          // thread id -> present
    std::map<uint64_t, BpRec> bps;       // by address
    std::deque<std::string> logs;        // hook/auto log ring
    size_t maxLogs = 1000;
    size_t dropped = 0;
    bool paused = false;                 // a non-auto bp is holding a thread
    pid_t pausedTid = 0;
    std::string pausedLog;
    bool bpUsed[4] = {false,false,false,false};
    // per-hook recorded calls (for `call <slot>`): addr -> ring of {rcx,rdx,r8,r9}
    std::map<uint64_t, std::deque<std::array<uint64_t,4>>> callRing;
    size_t maxFiles = 128;
    // displaced-step scratch blocks in the target: {base, bytes used}. Never freed: a thread
    // may sit inside a slot when we detach, so the block must outlive the session.
    std::vector<std::pair<uint64_t, uint64_t>> blocks;
    uint64_t retTrap = 0;                // int3 in a block: DoCall's private return trap
    bool allocTried = false;
    std::set<uint64_t> tempTraps;        // addresses DoCall ever put a temporary int3 on
    std::deque<std::pair<pid_t,int>> pending;   // stops reaped while poking, handled next loop
    // instrument channel (LiveInstr.h)
    int instrFd = -1;
    std::string instrBuf;
    pid_t heldTid = 0;                   // the thread an instrument event is holding stopped
    uint64_t heldAddr = 0;               // ...and the int3 it is stopped on
    pid_t trapTid = 0;                   // the thread HandleTrap is handling (stopped until it returns)
    uint64_t evSeq = 0;
    struct Frame { uint64_t ret, rsp, hook; };
    std::map<pid_t, std::vector<Frame>> frames;   // per-thread onLeave stacks
    std::vector<std::string> disarmed;   // hot hooks the guard took out (STATUS lists them)
} g;

long PeekWord(pid_t t, uint64_t addr) { errno = 0; return ptrace(PTRACE_PEEKTEXT, t, (void*)addr, 0); }
void PokeByte(pid_t t, uint64_t addr, uint8_t b) {
    uint64_t aligned = addr & ~0x7ULL; int sh = (int)(addr & 7) * 8;
    errno = 0; long w = ptrace(PTRACE_PEEKTEXT, t, (void*)aligned, 0);
    uint64_t wv = (uint64_t)w;
    wv = (wv & ~(0xFFULL << sh)) | ((uint64_t)b << sh);
    ptrace(PTRACE_POKETEXT, t, (void*)aligned, (void*)wv);
}
uint8_t PeekByte(pid_t t, uint64_t addr) {
    uint64_t aligned = addr & ~0x7ULL; int sh = (int)(addr & 7) * 8;
    long w = ptrace(PTRACE_PEEKTEXT, t, (void*)aligned, 0);
    return (uint8_t)(((uint64_t)w >> sh) & 0xFF);
}

// Debug-register access for one thread.
#ifndef DR_OFFSET
#define DR_OFFSET(i) (offsetof(struct user, u_debugreg) + (i) * sizeof(long))
#endif
void SetDrAll(uint64_t addr, int slot, BpRec::Type type, int size) {
    uint64_t rw = (type == BpRec::HwWrite) ? 1 : (type == BpRec::HwAccess ? 3 : 0);
    uint64_t len = (size == 2) ? 1 : (size == 4 ? 3 : (size == 8 ? 2 : 0));
    for (auto& kv : g.tids) {
        pid_t t = kv.first;
        ptrace(PTRACE_POKEUSER, t, (void*)DR_OFFSET(slot), (void*)addr);
        errno = 0;
        long dr7 = ptrace(PTRACE_PEEKUSER, t, (void*)DR_OFFSET(7), 0);
        uint64_t d = (uint64_t)dr7;
        d &= ~(3ULL << (16 + 4*slot)); d &= ~(3ULL << (18 + 4*slot));
        d |= (rw << (16 + 4*slot)) | (len << (18 + 4*slot)) | (1ULL << (2*slot));
        ptrace(PTRACE_POKEUSER, t, (void*)DR_OFFSET(7), (void*)d);
    }
}
void ClearDrAll(int slot) {
    for (auto& kv : g.tids) {
        pid_t t = kv.first;
        long dr7 = ptrace(PTRACE_PEEKUSER, t, (void*)DR_OFFSET(7), 0);
        uint64_t d = (uint64_t)dr7; d &= ~(1ULL << (2*slot));
        ptrace(PTRACE_POKEUSER, t, (void*)DR_OFFSET(7), (void*)d);
    }
}

// PTRACE_POKETEXT/POKEUSER require the tracee to be in a ptrace-stop. With
// PTRACE_SEIZE the threads run free, so briefly interrupt one, run `fn` while it
// is stopped, then let it continue. A thread can already have a breakpoint stop
// queued when we interrupt it: waitpid then reaps THAT stop. It is stopped either
// way, so `fn` still runs, but the stop must not be lost (continuing it would run
// past the int3 at rip+1): it goes to g.pending and the main loop handles it.
bool IsInterruptStop(int st) { return WIFSTOPPED(st) && ((unsigned)st >> 16) == PTRACE_EVENT_STOP; }
int StopThread(pid_t t) {
    ptrace(PTRACE_INTERRUPT, t, 0, 0);
    int st = 0; if (waitpid(t, &st, __WALL) < 0) return -1;
    return st;
}
void ReleaseThread(pid_t t, int st) {
    if (st == -1 || WIFEXITED(st) || WIFSIGNALED(st)) return;
    if (IsInterruptStop(st)) ptrace(PTRACE_CONT, t, 0, 0);
    else g.pending.push_back({ t, st });
}
template <class F>
void WithStopped(pid_t t, F&& fn) {
    int st = StopThread(t);
    fn();
    ReleaseThread(t, st);
}

// Stop every thread (debug-register writes must hit each thread individually).
template <class F>
void WithAllStopped(F&& fn) {
    std::vector<pid_t> ts; for (auto& kv : g.tids) ts.push_back(kv.first);
    for (pid_t t : ts) ptrace(PTRACE_INTERRUPT, t, 0, 0);
    std::vector<int> sts; for (pid_t t : ts) { int st = 0; if (waitpid(t, &st, __WALL) < 0) st = -1; sts.push_back(st); }
    fn();
    for (size_t i = 0; i < ts.size(); ++i) ReleaseThread(ts[i], sts[i]);
}

void PushLog(const std::string& s) {
    if (g.logs.size() >= g.maxLogs) { g.logs.pop_front(); g.dropped++; }
    g.logs.push_back(s);
}

// The module containing va, from a list refreshed at most every 2 s (a miss refreshes it, at most every 200 ms).
// LiveModules re-reads /proc/<pid>/maps and every module's PE header: on MCC that is milliseconds, and CaptureState
// paid it on EVERY hook hit while the calling thread stood stopped -- a hooked hot function froze the game.
bool VaToModuleCached(int pid, uint64_t va, std::string& mod, uint64_t& off) {
    using clk = std::chrono::steady_clock;
    static std::vector<Module> mods; static int mpid = 0; static clk::time_point at{};
    auto find = [&] { for (auto& m : mods) if (va >= m.base && va < m.end) { mod = m.name; off = va - m.base; return true; } return false; };
    const auto now = clk::now();
    if (mpid == pid && now - at < std::chrono::seconds(2) && find()) return true;
    if (mpid != pid || now - at >= std::chrono::milliseconds(200)) { mods = LiveModules(pid); mpid = pid; at = now; return find(); }
    return false;
}

std::string CaptureState(pid_t t, const user_regs_struct& r) {
    std::string o;
    o += "\xE2\x94\x81\xE2\x94\x81\xE2\x94\x81\xE2\x94\x81 Breakpoint Hit \xE2\x94\x81\xE2\x94\x81\xE2\x94\x81\xE2\x94\x81\xE2\x94\x81\xE2\x94\x81\xE2\x94\x81\xE2\x94\x81\xE2\x94\x81\xE2\x94\x81\xE2\x94\x81\xE2\x94\x81\xE2\x94\x81\xE2\x94\x81\xE2\x94\x81\xE2\x94\x81\xE2\x94\x81\xE2\x94\x81\xE2\x94\x81\xE2\x94\x81\xE2\x94\x81\xE2\x94\x81\n";
    std::string mod; uint64_t off;
    o += "  tid: " + std::to_string(t) + "\n";
    if (VaToModuleCached(g.pid, r.rip, mod, off)) o += "  RIP: " + Hex64(r.rip) + " (" + mod + "+" + Hex64(off) + ")\n";
    else o += "  RIP: " + Hex64(r.rip) + "\n";
    o += "  RAX: " + Hex64(r.rax) + "  RCX: " + Hex64(r.rcx) + "\n";
    o += "  RDX: " + Hex64(r.rdx) + "  R8:  " + Hex64(r.r8) + "  R9:  " + Hex64(r.r9) + "\n";
    // MS x64 ABI integer args are rcx,rdx,r8,r9. Dump what they point at.
    auto dump = [&](const char* name, uint64_t v) {
        if (!IsProbablyUserPtr(v)) return;
        std::vector<uint8_t> b;
        if (MemRead(g.pid, v, 64, b) && !b.empty()) {
            o += "  " + std::string(name) + " -> " + Hex64(v) + "\n";
            o += HexDump(b.data(), b.size());
        }
    };
    dump("*RCX", r.rcx); dump("*RDX", r.rdx); dump("*R8", r.r8); dump("*R9", r.r9);
    return o;
}

bool EvalCond(const std::string& cond, const user_regs_struct& r) {
    if (cond.empty()) return true;
    auto pos = cond.find("==");
    if (pos == std::string::npos) return true;
    std::string reg = cond.substr(0, pos);
    while (!reg.empty() && isspace((unsigned char)reg.back())) reg.pop_back();
    while (!reg.empty() && isspace((unsigned char)reg.front())) reg.erase(reg.begin());
    uint64_t want = strtoull(cond.substr(pos + 2).c_str(), nullptr, 0);
    reg = Lower(reg);
    uint64_t v;
    if (reg == "rcx") v = r.rcx; else if (reg == "rdx") v = r.rdx;
    else if (reg == "r8") v = r.r8; else if (reg == "r9") v = r.r9;
    else if (reg == "rax") v = r.rax; else return true;
    return v == want;
}

void SeizeThreads() {
    std::string td = "/proc/" + std::to_string(g.pid) + "/task";
    DIR* d = opendir(td.c_str());
    if (!d) return;
    dirent* e;
    while ((e = readdir(d))) {
        if (e->d_name[0] == '.') continue;
        pid_t t = atoi(e->d_name);
        if (!t) continue;
        if (ptrace(PTRACE_SEIZE, t, 0, (void*)(long)PTRACE_O_TRACECLONE) == 0)
            g.tids[t] = true;
    }
    closedir(d);
}

// Step a SW int3 breakpoint: back rip up, restore byte, single-step, reinsert.
// Only the fallback now (no displaced plan): other threads can run through the address
// unseen while the byte is restored.
void StepOverSw(pid_t t, BpRec& bp, user_regs_struct& r) {
    r.rip = bp.addr; ptrace(PTRACE_SETREGS, t, 0, &r);
    PokeByte(t, bp.addr, bp.origByte);
    ptrace(PTRACE_SINGLESTEP, t, 0, 0);
    int st; waitpid(t, &st, __WALL);
    PokeByte(t, bp.addr, 0xCC);
    ptrace(PTRACE_GETREGS, t, 0, &r);
}

// Move a thread stopped on bp's int3 past the covered instruction WITHOUT removing the
// int3: continue in the displaced slot, or emulate the branch/call/ret. Sets the
// registers (r is updated); the caller continues the thread.
void AdvancePastSw(pid_t t, BpRec& bp, user_regs_struct& r) {
    using displace::Kind;
    if (!bp.planned) { StepOverSw(t, bp, r); return; }
    const displace::Plan& p = bp.plan;
    uint64_t next = bp.addr + p.len;
    switch (p.kind) {
    case Kind::Copy: r.rip = bp.slot; break;
    case Kind::Jmp:  r.rip = p.target; break;
    case Kind::Jcc:  r.rip = displace::JccTaken(p.cc, r.eflags) ? p.target : next; break;
    case Kind::Call: r.rsp -= 8; MemWrite(g.pid, r.rsp, (const uint8_t*)&next, 8); r.rip = p.target; break;
    case Kind::Ret: { uint64_t ra = 0; MemReadExact(g.pid, r.rsp, &ra, 8); r.rip = ra; r.rsp += 8 + p.retPop; break; }
    default: StepOverSw(t, bp, r); return;
    }
    ptrace(PTRACE_SETREGS, t, 0, &r);
}

void RecordHookCall(uint64_t addr, const user_regs_struct& r) {
    auto& ring = g.callRing[addr];
    ring.push_back({ r.rcx, r.rdx, r.r8, r.r9 });
    while (ring.size() > g.maxFiles) ring.pop_front();
}

// Float side of a call (instrument NativeFunction): xmm0-3 argument bits, xmm0 result, and
// requireSafe = refuse to hijack a main thread that is not executing PE code.
struct CallFp { std::vector<uint64_t> in; uint32_t mask = 0; bool requireSafe = false; uint64_t xmm0Out = 0; };
bool DoCall(uint64_t target, std::vector<uint64_t> vals, const std::vector<std::vector<uint8_t>>& buffers,
            const std::vector<int>& bufSlots, uint64_t& retOut, std::string& err, pid_t onTid = 0, uint64_t trapAt = 0,
            CallFp* fp = nullptr);
void EnsureScratchFromTrap(pid_t t, BpRec& bp);
bool InstrTrap(pid_t t, uint64_t addr, user_regs_struct& r);
void SwReleaseIfUnused(uint64_t addr);   // LiveInstr.h: restore an int3 no role needs any more

// Handle one SIGTRAP stop on tid t.
void HandleTrapOn(pid_t t);
void HandleTrap(pid_t t) {
    // While t is handled it is in a ptrace-stop: pokes go through it (interrupting it again
    // would wait forever).
    pid_t outer = g.trapTid;
    g.trapTid = t;
    HandleTrapOn(t);
    g.trapTid = outer;
}
void HandleTrapOn(pid_t t) {
    user_regs_struct r{};
    if (ptrace(PTRACE_GETREGS, t, 0, &r) != 0) { ptrace(PTRACE_CONT, t, 0, 0); return; }

    // SW int3? rip is one past the 0xCC.
    uint64_t swAddr = r.rip - 1;
    auto sw = g.bps.find(swAddr);
    if (sw != g.bps.end() && sw->second.type == BpRec::SwExec) {
        if (!sw->second.planned && !g.allocTried && g.blocks.empty()) EnsureScratchFromTrap(t, sw->second);
        if (sw->second.instrId || sw->second.retRefs) {   // instrument roles first (LiveInstr.h)
            uint64_t a = swAddr;
            if (InstrTrap(t, a, r)) return;        // continued (or the bp went away) inside
            sw = g.bps.find(a);
            if (sw == g.bps.end()) { r.rip = a; ptrace(PTRACE_SETREGS, t, 0, &r); ptrace(PTRACE_CONT, t, 0, 0); return; }
        }
        BpRec& bp = sw->second;                    // re-bound: the instrument side may have edited g.bps
        if (!bp.user) { AdvancePastSw(t, bp, r); ptrace(PTRACE_CONT, t, 0, 0); return; }
        if (!EvalCond(bp.cond, r)) { AdvancePastSw(t, bp, r); ptrace(PTRACE_CONT, t, 0, 0); return; }
        if (bp.autoResume || bp.isHook) {
            // hot-hook guard: every hit is a trap, an agent round trip and a log entry while the calling thread stands
            // stopped. A function called thousands of times a second (per frame, per object) stalls its callers and with
            // them the game. Over kHotHits in one second the hook disarms itself and says so.
            constexpr uint32_t kHotHits = 5000;
            const auto now = std::chrono::steady_clock::now();
            if (now - bp.winStart >= std::chrono::seconds(1)) { bp.winStart = now; bp.winHits = 0; }
            if (++bp.winHits > kHotHits) {
                const uint64_t a = bp.addr;
                AdvancePastSw(t, bp, r);
                ptrace(PTRACE_CONT, t, 0, 0);
                std::string mod; uint64_t off = 0;
                std::string where = VaToModuleCached(g.pid, a, mod, off) ? mod + "+" + Hex64(off) : Hex64(a);
                g.disarmed.push_back(where);
                PushLog("[agent] hook " + where + " DISARMED: over " + std::to_string(kHotHits) + " calls in one second -- "
                        "a ptrace hook stops the calling thread on every call, and at that rate the program stalls. Hook a "
                        "less frequent caller, add a condition (`bp <addr> if rcx==<value>`), or use `instrument` (logs in "
                        "the target, no stop per call).\n");
                auto it = g.bps.find(a);
                if (it != g.bps.end()) { it->second.user = false; it->second.isHook = false; it->second.autoResume = false; it->second.cond.clear(); SwReleaseIfUnused(a); }
                return;
            }
        }
        std::string log = CaptureState(t, r);
        if (bp.isHook) RecordHookCall(bp.addr, r);
        if (bp.autoResume || bp.isHook) {
            PushLog(log);
            AdvancePastSw(t, bp, r);
            ptrace(PTRACE_CONT, t, 0, 0);
        } else {
            g.paused = true; g.pausedTid = t; g.pausedLog = log;
            // leave thread stopped; `resume` will step+continue it.
        }
        return;
    }

    // HW breakpoint? check DR6.
    errno = 0;
    long dr6 = ptrace(PTRACE_PEEKUSER, t, (void*)DR_OFFSET(6), 0);
    int slot = -1;
    for (int i = 0; i < 4; i++) if ((uint64_t)dr6 & (1ULL << i)) { slot = i; break; }
    ptrace(PTRACE_POKEUSER, t, (void*)DR_OFFSET(6), (void*)0);  // clear DR6
    if (slot >= 0) {
        BpRec* bp = nullptr;
        for (auto& kv : g.bps) if (kv.second.hwSlot == slot) { bp = &kv.second; break; }
        if (bp) {
            if (!EvalCond(bp->cond, r)) {
                if (bp->type == BpRec::HwExec) r.eflags |= 0x10000; // RF: skip re-trigger
                ptrace(PTRACE_SETREGS, t, 0, &r);
                ptrace(PTRACE_CONT, t, 0, 0); return;
            }
            std::string log = CaptureState(t, r);
            if (bp->isHook) RecordHookCall(bp->addr, r);
            if (bp->autoResume || bp->isHook) {
                PushLog(log);
                if (bp->type == BpRec::HwExec) { r.eflags |= 0x10000; ptrace(PTRACE_SETREGS, t, 0, &r); }
                ptrace(PTRACE_CONT, t, 0, 0);
            } else {
                g.paused = true; g.pausedTid = t; g.pausedLog = log;
                if (bp->type == BpRec::HwExec) { r.eflags |= 0x10000; ptrace(PTRACE_SETREGS, t, 0, &r); }
            }
            return;
        }
    }

    // An int3 WE placed that is gone now (a breakpoint removed, or DoCall's temporary
    // return trap restored) while this thread's trap was still queued: re-run the original
    // instruction at rip-1. Continuing at rip would start mid-instruction.
    if (g.tempTraps.count(swAddr) && PeekByte(t, swAddr) != 0xCC) {
        r.rip = swAddr; ptrace(PTRACE_SETREGS, t, 0, &r);
    }
    // Not ours — let it run (don't forward SIGTRAP we didn't cause).
    ptrace(PTRACE_CONT, t, 0, 0);
}

// Register-hijack call: run target(args) on one thread and return its rax.
// Buffers (if any) are copied into the SAME frozen frame, above the stack-arg
// region, and the matching entry in `vals` (given by bufSlots[k]) is patched to
// point at the copy. The whole thing happens while the thread is stopped so the
// buffer cannot be clobbered before the call consumes it.
bool DoCall(uint64_t target, std::vector<uint64_t> vals,
            const std::vector<std::vector<uint8_t>>& buffers,
            const std::vector<int>& bufSlots,
            uint64_t& retOut, std::string& err, pid_t onTid, uint64_t trapAt, CallFp* fp) {
    // onTid == 0: the main thread, interrupted wherever it is (a thread parked inside a
    // Wine syscall must NOT make nested syscalls: Wine keeps one syscall frame per thread).
    // onTid != 0: a thread the caller already holds stopped at a breakpoint (PE code, a
    // safe point); it stays stopped afterwards with its registers restored.
    pid_t t = onTid ? onTid : g.pid;
    // Interrupt the thread and wait for it to stop (a queued breakpoint stop is kept, see
    // ReleaseThread, and handled after the call with the thread's registers restored).
    int st0 = onTid ? 0x137f : StopThread(t), st = 0;
    if (st0 == -1) { err = "ERR waitpid failed\n"; return false; }
    user_regs_struct orig{};
    if (ptrace(PTRACE_GETREGS, t, 0, &orig) != 0) { err = "ERR GETREGS failed\n"; if (!onTid) ReleaseThread(t, st0); return false; }
    if (fp && fp->requireSafe && !onTid) {
        // A thread inside Wine's Unix side (a syscall, the wineserver) must not run PE code that
        // makes syscalls of its own: Wine keeps one syscall frame per thread and the outer call
        // returns to garbage. Only hijack a thread that is executing PE code right now.
        bool inPe = false;
        for (auto& m : LiveModules(g.pid)) if (orig.rip >= m.base && orig.rip < m.end) inPe = true;
        if (!inPe) {
            err = "ERR the main thread is inside Wine (rip=" + Hex64(orig.rip) + ", not in a PE module), where a call "
                  "is unsafe; call from inside a breakpoint callback instead (it runs on the stopped thread)\n";
            ReleaseThread(t, st0); return false;
        }
    }
    // The call may clobber SSE state (and the caller may pass float args): saved and restored.
    user_fpregs_struct origF{}; bool haveF = ptrace(PTRACE_GETFPREGS, t, 0, &origF) == 0;
    if (fp && haveF && fp->mask) {
        user_fpregs_struct nf = origF;
        for (int k = 0; k < 4; ++k) if (fp->mask & (1u << k)) memcpy(&nf.xmm_space[k * 4], &fp->in[k], 8);
        ptrace(PTRACE_SETFPREGS, t, 0, &nf);
    }

    user_regs_struct r = orig;
    r.orig_rax = (unsigned long long)-1;  // don't let the kernel restart a syscall
    r.rax = 0;
    r.rip = target;

    int nstack = (int)vals.size() > 4 ? (int)vals.size() - 4 : 0;
    size_t bufTotal = 0; for (auto& b : buffers) bufTotal += (b.size() + 15) & ~size_t(15);

    uint64_t sp = (orig.rsp - (uint64_t)(2048 + bufTotal)) & ~0xFULL;
    sp -= 8;                                // ret-addr slot; now sp % 16 == 8 (ABI entry)
    // Return trap: the private int3 in a scratch block when there is one (no other thread
    // ever executes it), else a temporary int3 at the thread's own rip. Another thread that
    // runs into that temporary int3 is rewound by HandleTrap (g.tempTraps).
    // trapAt: an address that already holds one of our int3s (the caller's breakpoint).
    bool ownTrap = g.retTrap || trapAt;
    uint64_t trapAddr = g.retTrap ? g.retTrap : trapAt ? trapAt : orig.rip;
    uint8_t savedTrapByte = PeekByte(t, trapAddr);
    if (!ownTrap) { g.tempTraps.insert(trapAddr); PokeByte(t, trapAddr, 0xCC); }

    // ret addr
    { uint64_t ra = trapAddr; MemWrite(g.pid, sp, (uint8_t*)&ra, 8); }
    // stack args above shadow
    uint64_t argRegion = sp + 8 + 32;
    // buffers live above the stack-arg region (higher addresses = safe from the callee)
    uint64_t bufBase = (argRegion + 8 * (uint64_t)nstack + 15) & ~0xFULL;
    uint64_t cur = bufBase;
    for (size_t b = 0; b < buffers.size(); b++) {
        if (!buffers[b].empty()) MemWrite(g.pid, cur, buffers[b].data(), buffers[b].size());
        if (b < bufSlots.size() && bufSlots[b] >= 0 && bufSlots[b] < (int)vals.size()) vals[bufSlots[b]] = cur;
        cur += (buffers[b].size() + 15) & ~uint64_t(15);
    }
    for (int i = 0; i < nstack; i++) { uint64_t v = vals[4 + i]; MemWrite(g.pid, argRegion + 8*i, (uint8_t*)&v, 8); }

    r.rsp = sp;
    r.rcx = vals.size() > 0 ? vals[0] : 0;
    r.rdx = vals.size() > 1 ? vals[1] : 0;
    r.r8  = vals.size() > 2 ? vals[2] : 0;
    r.r9  = vals.size() > 3 ? vals[3] : 0;
    ptrace(PTRACE_SETREGS, t, 0, &r);

    // Run until we hit our trap (ignore/forward other stops).
    bool ok = false;
    for (int guard = 0; guard < 100000; guard++) {
        ptrace(PTRACE_CONT, t, 0, 0);
        if (waitpid(t, &st, __WALL) < 0) { err = "ERR waitpid during call\n"; break; }
        if (WIFEXITED(st) || WIFSIGNALED(st)) { err = "ERR target exited during call\n"; return false; }
        user_regs_struct cur{}; ptrace(PTRACE_GETREGS, t, 0, &cur);
        if (WIFSTOPPED(st) && WSTOPSIG(st) == SIGTRAP && cur.rip == trapAddr + 1) {
            retOut = cur.rax; ok = true;
            if (fp) { user_fpregs_struct rf{}; if (ptrace(PTRACE_GETFPREGS, t, 0, &rf) == 0) memcpy(&fp->xmm0Out, &rf.xmm_space[0], 8); }
            break;
        }
        if (WIFSTOPPED(st) && WSTOPSIG(st) == SIGTRAP) {
            // An existing breakpoint fired inside the call: move past it without logging
            // (the int3 stays). Anything else (our own pending interrupt) just continues.
            auto bi = g.bps.find(cur.rip - 1);
            if (bi != g.bps.end() && bi->second.type == BpRec::SwExec) AdvancePastSw(t, bi->second, cur);
            continue;
        }
        // A real fault/signal inside the called function: abort cleanly, report it.
        if (WIFSTOPPED(st)) {
            char b[256];
            snprintf(b, sizeof b, "ERR call faulted: signal %d at rip=%s rcx=%s rdx=%s r8=%s rsp=%s\n",
                     WSTOPSIG(st), Hex64(cur.rip).c_str(), Hex64(cur.rcx).c_str(),
                     Hex64(cur.rdx).c_str(), Hex64(cur.r8).c_str(), Hex64(cur.rsp).c_str());
            err = b;
            break;
        }
    }

    if (!ownTrap) PokeByte(t, trapAddr, savedTrapByte);   // restore
    ptrace(PTRACE_SETREGS, t, 0, &orig);    // restore registers exactly
    if (haveF) ptrace(PTRACE_SETFPREGS, t, 0, &origF);
    if (!onTid) ReleaseThread(t, st0);      // let the thread run on (or handle its queued stop)
    if (!ok && err.empty()) err = "ERR call did not return to trap\n";
    return ok;
}

// ---- displaced-step scratch blocks -----------------------------------------
// kernelbase/kernel32!VirtualAlloc in the target (Wine forwards kernel32 -> kernelbase).
uint64_t FindVirtualAlloc() {
    livepe::ReadFn rd = [](uint64_t a, void* d, size_t n) { return MemReadExact(g.pid, a, d, n); };
    auto mods = LiveModules(g.pid);
    for (const char* want : { "kernelbase.dll", "kernel32.dll" })
        for (auto& m : mods) if (Lower(m.name) == want) {
            uint32_t rva = 0; std::string fwd;
            if (livepe::Find(rd, m.base, "VirtualAlloc", rva, fwd) && fwd.empty()) return m.base + rva;
        }
    return 0;
}

// A 64 KB RWX block within +-2 GB of `near` (so RIP-relative operands can be re-based),
// allocated by calling VirtualAlloc with the existing call machinery ON A THREAD STOPPED AT
// A BREAKPOINT (tid, whose int3 at trapAt doubles as the return trap): that thread is in
// PE code, never inside a Wine syscall, so the nested NtAllocateVirtualMemory is safe.
// Hints walk down from the containing module's base, then up from its end; a block
// anywhere still serves instructions without RIP-relative operands. 0 on failure.
uint64_t AllocScratchNear(uint64_t near, pid_t tid, uint64_t trapAt) {
    static uint64_t va = FindVirtualAlloc();
    if (!va) return 0;
    uint64_t lo = near, hi = near;
    for (auto& m : LiveModules(g.pid)) if (near >= m.base && near < m.end) { lo = m.base; hi = m.end; }
    std::vector<uint64_t> hints;
    for (int k = 1; k <= 24; ++k) { uint64_t h = (lo & ~0xFFFFULL) - 0x10000ULL * (uint64_t)k * 16; if (h < lo) hints.push_back(h); }
    for (int k = 1; k <= 24; ++k) hints.push_back(((hi + 0xFFFF) & ~0xFFFFULL) + 0x10000ULL * (uint64_t)k * 16);
    hints.push_back(0);
    for (uint64_t h : hints) {
        uint64_t ret = 0; std::string err;
        // VirtualAlloc(hint, 64 KB, MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE)
        bool okc = DoCall(va, { h, 0x10000, 0x3000, 0x40 }, {}, {}, ret, err, tid, trapAt);
        if (!okc) return 0;
        if (ret) {
            g.blocks.push_back({ ret, 16 });            // first 16 bytes: the private return trap
            uint8_t cc[16]; memset(cc, 0xCC, sizeof cc); MemWrite(g.pid, ret, cc, sizeof cc);
            if (!g.retTrap) g.retTrap = ret;
            return ret;
        }
    }
    return 0;
}

// Plan displaced execution for a new software breakpoint (before its int3 is written).
// On failure bp.planned stays false and the breakpoint uses the restore-and-step fallback.
void PlanBp(BpRec& bp, std::string& note, pid_t tid = 0, uint64_t trapAt = 0) {
    uint8_t code[16]; size_t n = 0;
    std::vector<uint8_t> b;
    if (MemRead(g.pid, bp.addr, sizeof code, b)) { n = b.size(); memcpy(code, b.data(), n); }
    if (!n) { note = "unreadable code"; return; }
    for (size_t i = 0; i < n; ++i) {                 // our other int3s inside the window
        auto it = g.bps.find(bp.addr + i);
        if (it != g.bps.end() && it->second.type == BpRec::SwExec) code[i] = it->second.origByte;
    }
    code[0] = bp.origByte;
    auto tryBlock = [&](std::pair<uint64_t, uint64_t>& blk) -> bool {
        if (blk.second + displace::kSlotSize > 0x10000) return false;
        uint64_t slot = blk.first + blk.second;
        displace::Plan p = displace::Make(code, n, bp.addr, slot);
        if (p.kind == displace::Kind::Unsupported) { note = p.why; return false; }
        bp.plan = p; bp.planned = true;
        if (p.kind == displace::Kind::Copy) {
            MemWrite(g.pid, slot, p.slot.data(), p.slot.size());
            bp.slot = slot; blk.second += displace::kSlotSize;
        }
        return true;
    };
    // Branches/returns are emulated and need no block.
    displace::Plan probe = displace::Make(code, n, bp.addr, bp.addr);
    if (probe.kind != displace::Kind::Copy && probe.kind != displace::Kind::Unsupported) { bp.plan = probe; bp.planned = true; return; }
    if (probe.kind == displace::Kind::Unsupported && strcmp(probe.why, "slot out of rip-relative range") != 0) { note = probe.why; return; }
    note.clear();
    for (auto& blk : g.blocks) if (tryBlock(blk)) return;
    if (tid && g.blocks.size() < 16 && AllocScratchNear(bp.addr, tid, trapAt)) { if (tryBlock(g.blocks.back())) return; }
    else if (g.blocks.empty()) note = g.allocTried ? "could not allocate a scratch block (VirtualAlloc not found or failed)"
                                                   : "until the first hit (the scratch block is allocated from a hit)";
}

// First hit of a breakpoint with no scratch block yet: allocate one from this stopped
// thread, then plan every software breakpoint still on the fallback.
void EnsureScratchFromTrap(pid_t t, BpRec& hit) {
    g.allocTried = true;
    std::string note;
    PlanBp(hit, hit.stepNote, t, hit.addr);
    for (auto& kv : g.bps) if (kv.second.type == BpRec::SwExec && !kv.second.planned)
        PlanBp(kv.second, kv.second.stepNote, t, hit.addr);
}

#include "LiveInstr.h"   // the instrument channel (uses everything above)

// ---- command handlers (return the reply string) ---------------------------
std::string HandleCommand(const std::string& cmd);

void CleanupAndExit(int code) {
    // Leave the target PRISTINE: stop every thread, restore each software int3
    // byte and clear every debug register, THEN detach (detach resumes them).
    // Threads already stopped (a queued stop we reaped, the paused one) are not
    // interrupted again (waitpid would never return). A thread whose unhandled stop
    // is a trap on one of our int3s is rewound to re-run the original instruction.
    if (g.instrFd >= 0) { close(g.instrFd); g.instrFd = -1; }
    std::map<pid_t, int> stopped;
    for (auto& ps : g.pending) stopped[ps.first] = ps.second;
    if (g.paused) stopped[g.pausedTid] = (SIGTRAP << 8) | 0x7f;
    std::vector<pid_t> ts; for (auto& kv : g.tids) ts.push_back(kv.first);
    for (pid_t t : ts) if (!stopped.count(t)) ptrace(PTRACE_INTERRUPT, t, 0, 0);
    for (pid_t t : ts) if (!stopped.count(t)) { int st = 0; if (waitpid(t, &st, __WALL) >= 0) stopped[t] = st; }
    if (!ts.empty()) {
        pid_t any = ts.front();
        for (auto& kv : g.bps) {
            BpRec& bp = kv.second;
            if (bp.type == BpRec::SwExec) PokeByte(any, bp.addr, bp.origByte);
            else if (bp.hwSlot >= 0) ClearDrAll(bp.hwSlot);
        }
        for (auto& kv : stopped) {
            int st = kv.second;
            if (!WIFSTOPPED(st) || WSTOPSIG(st) != SIGTRAP || ((unsigned)st >> 16) != 0) continue;
            user_regs_struct r{};
            if (ptrace(PTRACE_GETREGS, kv.first, 0, &r) != 0) continue;
            if (g.tempTraps.count(r.rip - 1) && PeekByte(any, r.rip - 1) != 0xCC) { r.rip -= 1; ptrace(PTRACE_SETREGS, kv.first, 0, &r); }
        }
    }
    for (pid_t t : ts) ptrace(PTRACE_DETACH, t, 0, 0);
    unlink(g.sock.c_str());
    unlink((SessionDir() + "/patches-" + std::to_string(g.pid) + ".txt").c_str());   // clean exit: no journal
    _exit(code);
}

// One reaped wait status of tracee thread t.
void OnStop(pid_t t, int st) {
    if (WIFEXITED(st) || WIFSIGNALED(st)) {
        g.tids.erase(t);
        if (t == g.pid) CleanupAndExit(0);   // target gone
        return;
    }
    if (!WIFSTOPPED(st)) return;
    if (!g.tids.count(t)) g.tids[t] = true;   // a new thread's first stop can beat the clone event
    int sig = WSTOPSIG(st);
    unsigned event = (unsigned)st >> 16;
    if (event == PTRACE_EVENT_CLONE) {
        unsigned long newtid = 0;
        ptrace(PTRACE_GETEVENTMSG, t, 0, &newtid);
        if (newtid) { g.tids[(pid_t)newtid] = true;
            // apply existing HW bps to the new thread
            for (auto& kv : g.bps) if (kv.second.hwSlot >= 0)
                SetDrAll(kv.second.addr, kv.second.hwSlot, kv.second.type, kv.second.size);
        }
        ptrace(PTRACE_CONT, t, 0, 0);
        return;
    }
    if (event == PTRACE_EVENT_STOP) {        // a (stale) PTRACE_INTERRUPT / new-thread stop
        if (!(g.paused && g.pausedTid == t)) ptrace(PTRACE_CONT, t, 0, 0);
        return;
    }
    if (sig == SIGTRAP) {
        if (g.paused && g.pausedTid == t) { /* already parked */ return; }
        HandleTrap(t);
    } else if (sig == SIGSTOP || sig == SIGCONT) {
        ptrace(PTRACE_CONT, t, 0, 0);
    } else {
        // forward real signals. The signal is ptrace's DATA argument (request, pid, addr, data): passing it as addr
        // resumed the thread with no signal, so a faulting instruction re-ran forever -- under Wine every exception
        // (access violation, guard page) and its thread-suspend SIGUSR1 is a signal, so attaching froze the game
        ptrace(PTRACE_CONT, t, 0, (void*)(long)sig);
    }
}

} // namespace

// ===========================================================================
// AgentMain — the persistent ptrace daemon.
// ===========================================================================
int AgentMain(int argc, char** argv) {
    if (argc < 3) { fprintf(stderr, "usage: __rmagent <pid> <sock>\n"); return 2; }
    g.pid = atoi(argv[1]);
    g.sock = argv[2];

    SeizeThreads();
    if (g.tids.empty()) { fprintf(stderr, "agent: could not seize pid %d (%s)\n", g.pid, strerror(errno)); return 1; }

    // Listen socket.
    unlink(g.sock.c_str());
    int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    sockaddr_un a{}; a.sun_family = AF_UNIX;
    strncpy(a.sun_path, g.sock.c_str(), sizeof a.sun_path - 1);
    if (bind(lfd, (sockaddr*)&a, sizeof a) != 0) { perror("agent bind"); return 1; }
    listen(lfd, 8);
    fcntl(lfd, F_SETFL, O_NONBLOCK);

    signal(SIGPIPE, SIG_IGN);

    // Wake on SIGCHLD (every tracee ptrace-stop raises it) instead of polling: the agent
    // sleeps in poll() on the listen socket + a signalfd, so a breakpoint hit is handled
    // within microseconds rather than on the next 20 ms tick.
    sigset_t chld; sigemptyset(&chld); sigaddset(&chld, SIGCHLD);
    sigprocmask(SIG_BLOCK, &chld, nullptr);
    int sfd = signalfd(-1, &chld, SFD_NONBLOCK | SFD_CLOEXEC);

    for (;;) {
        // 1) drain ptrace events (non-blocking). The signalfd is drained first so a
        //    stop that lands while we waitpid() below re-arms it for the next poll.
        if (sfd >= 0) { signalfd_siginfo si; while (read(sfd, &si, sizeof si) == (ssize_t)sizeof si) {} }
        // ...at most kDrain per round: a hot breakpoint keeps stops coming forever, and an unbounded drain never got
        // back to the command socket (unhook / detach / status went unanswered while the game stood)
        constexpr int kDrain = 512;
        int drained = 0;
        for (; drained < kDrain; ++drained) {
            int st; pid_t t = waitpid(-1, &st, __WALL | WNOHANG);
            if (t <= 0) break;
            OnStop(t, st);
        }
        // stops reaped while poking memory (WithStopped / DoCall), now in arrival order
        while (!g.pending.empty()) { auto ps = g.pending.front(); g.pending.pop_front(); OnStop(ps.first, ps.second); }

        // 2) sleep until a command arrives or a tracee stops (the 250 ms timeout is
        //    only a safety net; with no signalfd it falls back to the old 20 ms tick)
        pollfd pfds[3] = { { lfd, POLLIN, 0 }, { sfd, POLLIN, 0 }, { g.instrFd, POLLIN, 0 } };
        int pr = poll(pfds, 3, drained >= kDrain ? 0 : sfd >= 0 ? 250 : 20);   // stops still queued: just look at the sockets
        if (pr > 0 && g.instrFd >= 0 && (pfds[2].revents & (POLLIN | POLLHUP | POLLERR))) {
            // the instrument host, between events: one read, then every complete line
            char b[8192]; ssize_t n = read(g.instrFd, b, sizeof b);
            if (n <= 0) InstrTeardown();
            else {
                g.instrBuf.append(b, (size_t)n);
                size_t nl;
                while (g.instrFd >= 0 && (nl = g.instrBuf.find('\n')) != std::string::npos) {
                    std::string ln = g.instrBuf.substr(0, nl); g.instrBuf.erase(0, nl + 1);
                    std::string rep = InstrCommand(ln);
                    if (!rep.empty()) InstrWrite(rep);
                }
            }
        }
        pollfd& pfd = pfds[0];
        if (pr > 0 && (pfd.revents & POLLIN)) {
            int cfd = accept(lfd, nullptr, nullptr);
            if (cfd >= 0) {
                std::string in; char buf[4096]; ssize_t n;
                // read until newline or EOF of this one-shot command
                while ((n = read(cfd, buf, sizeof buf)) > 0) {
                    in.append(buf, n);
                    if (in.find('\n') != std::string::npos) break;
                }
                std::string rest; size_t nl = in.find('\n');
                if (nl != std::string::npos) { rest = in.substr(nl + 1); in.erase(nl); }
                while (!in.empty() && (in.back() == '\n' || in.back() == '\r')) in.pop_back();
                if (in == "INSTR") {                  // a persistent instrument channel (LiveInstr.h)
                    if (g.instrFd >= 0) { const char* e = "ERR an instrument session is already connected\n"; write(cfd, e, strlen(e)); close(cfd); }
                    else {
                        g.instrFd = cfd; g.instrBuf = rest;
                        InstrWrite("OK INSTR pid=" + std::to_string(g.pid) + "\n");
                    }
                    continue;
                }
                std::string resp = HandleCommand(in);
                write(cfd, resp.data(), resp.size());
                close(cfd);
                if (in == "QUIT") CleanupAndExit(0);
            }
        }
    }
}

namespace {

std::string HandleCommand(const std::string& cmd) {
    // tokenize
    std::vector<std::string> t; { std::string cur; for (char c : cmd) { if (isspace((unsigned char)c)) { if (!cur.empty()) { t.push_back(cur); cur.clear(); } } else cur += c; } if (!cur.empty()) t.push_back(cur); }
    if (t.empty()) return "ERR empty\n";
    const std::string& verb = t[0];

    if (verb == "PING") return "OK agent pid=" + std::to_string(g.pid) + " threads=" + std::to_string(g.tids.size()) +
                               " agent=" + std::to_string(getpid()) + "\n";

    if (verb == "STATUS") {
        if (g.paused) return "PAUSED tid=" + std::to_string(g.pausedTid) + "\n" + g.pausedLog;
        std::string o = "RUNNING\n  pid=" + std::to_string(g.pid) + " threads=" + std::to_string(g.tids.size()) +
                        " breakpoints=" + std::to_string(g.bps.size()) + "\n";
        for (auto& d : g.disarmed) o += "  hook " + d + " DISARMED (over 5000 calls/s: it would stall the program; see getlogs)\n";
        for (auto& kv : g.bps) {
            const BpRec& b = kv.second;
            const char* ty = b.type == BpRec::SwExec ? "sw" : b.type == BpRec::HwExec ? "hw" :
                             b.type == BpRec::HwWrite ? "write" : "access";
            o += "  " + Hex64(b.addr) + "  " + ty + (b.isHook ? " hook" : "") + (b.autoResume ? " auto" : "") +
                 (b.cond.empty() ? "" : "  if " + b.cond);
            if (b.type == BpRec::SwExec) o += b.planned ? "  [displaced]" : "  [single-step: " + b.stepNote + "]";
            o += "\n";
        }
        return o;
    }

    if (verb == "GETLOGS") {
        std::string o;
        if (g.dropped) { o += "[agent] " + std::to_string(g.dropped) + " entries dropped (buffer full)\n"; g.dropped = 0; }
        for (auto& e : g.logs) o += e;
        g.logs.clear();
        if (o.empty()) return "OK (no new entries)\n";
        return o;
    }

    if (verb == "RESUME") {
        if (!g.paused) return "OK (not paused)\n";
        pid_t tt = g.pausedTid; g.paused = false; g.pausedTid = 0; g.pausedLog.clear();
        // step over the sw byte if needed then continue
        user_regs_struct r{}; ptrace(PTRACE_GETREGS, tt, 0, &r);
        auto it = g.bps.find(r.rip - 1);
        if (it != g.bps.end() && it->second.type == BpRec::SwExec) AdvancePastSw(tt, it->second, r);
        ptrace(PTRACE_CONT, tt, 0, 0);
        return "OK\n";
    }

    if (verb == "SETMAX" && t.size() >= 2) {
        unsigned long n = strtoul(t[1].c_str(), nullptr, 0);
        if (n < 1) n = 1; if (n > 100000) n = 100000;
        g.maxFiles = n;
        return "OK\n";
    }

    if ((verb == "BP" || verb == "HOOK") && t.size() >= 2) {
        uint64_t addr = strtoull(t[1].c_str(), nullptr, 16);
        { auto ex = g.bps.find(addr); if (ex != g.bps.end() && ex->second.user) return "ERR exists\n"; }
        BpRec bp; bp.addr = addr;
        if (verb == "HOOK") { bp.type = BpRec::SwExec; bp.autoResume = true; bp.isHook = true; }
        else {
            for (size_t i = 2; i < t.size(); i++) {
                const std::string& n = t[i];
                if (n == "sw") bp.type = BpRec::SwExec;
                else if (n == "hw") bp.type = BpRec::HwExec;
                else if (n == "write") bp.type = BpRec::HwWrite;
                else if (n == "access") bp.type = BpRec::HwAccess;
                else if (n == "auto") bp.autoResume = true;
                else if (isdigit((unsigned char)n[0])) bp.size = atoi(n.c_str());
                else { bp.cond = n; for (size_t j = i + 1; j < t.size(); j++) bp.cond += " " + t[j]; break; }
            }
        }
        if (bp.type == BpRec::SwExec) {
            // shares the int3 with an instrument hook / return breakpoint at the same address
            if (g.tids.empty()) return "ERR no threads\n";
            std::string err; BpRec* rec = SwAt(addr, 0, err);
            if (!rec) return "ERR " + err + "\n";
            rec->user = true; rec->autoResume = bp.autoResume; rec->isHook = bp.isHook; rec->cond = bp.cond;
            return "OK\n";
        } else {
            if (g.bps.count(addr)) return "ERR exists\n";
            int slot = -1; for (int i = 0; i < 4; i++) if (!g.bpUsed[i]) { slot = i; break; }
            if (slot < 0) return "ERR no HW slots\n";
            bp.hwSlot = slot; g.bpUsed[slot] = true;
            WithAllStopped([&]{ SetDrAll(addr, slot, bp.type, bp.size); });
        }
        g.bps[addr] = bp;
        return "OK\n";
    }

    if ((verb == "BPCLEAR" || verb == "UNHOOK") && t.size() >= 2) {
        uint64_t addr = strtoull(t[1].c_str(), nullptr, 16);
        auto it = g.bps.find(addr);
        if (it == g.bps.end() || !it->second.user) return "ERR not set\n";
        if (it->second.type == BpRec::SwExec) {
            it->second.user = false; it->second.isHook = false; it->second.cond.clear();
            SwReleaseIfUnused(addr);
            return "OK\n";
        } else { int slot = it->second.hwSlot; WithAllStopped([&]{ ClearDrAll(slot); }); g.bpUsed[slot] = false; }
        g.bps.erase(it);
        return "OK\n";
    }

    if (verb == "CALLNOW" && t.size() >= 2) {
        uint64_t target = strtoull(t[1].c_str(), nullptr, 16);
        uint64_t ret = 0; std::string err;
        if (DoCall(target, {}, {}, {}, ret, err)) return "OK RET=" + Hex64(ret) + "\n";
        return err;
    }

    if (verb == "CALL" && t.size() >= 3) {
        uint64_t addr = strtoull(t[1].c_str(), nullptr, 16);
        size_t slot = strtoull(t[2].c_str(), nullptr, 0);
        auto it = g.callRing.find(addr);
        if (it == g.callRing.end() || slot >= it->second.size()) return "ERR slot not found (hook it first and let it capture calls)\n";
        auto& a = it->second[slot];
        uint64_t ret = 0; std::string err;
        if (DoCall(addr, { a[0], a[1], a[2], a[3] }, {}, {}, ret, err)) return "OK RET=" + Hex64(ret) + "\n";
        return err;
    }

    if (verb == "CALLV" && t.size() >= 2) {
        // CALLV <addr> <sig u64|void> <nargs> [v|b:<value or hex> ...]
        // values resolved client-side into tokens; 'v:<hex>' literal, 'b:<hex>' buffer bytes.
        uint64_t target = strtoull(t[1].c_str(), nullptr, 16);
        std::string sig = t.size() > 2 ? t[2] : "u64";
        std::vector<uint64_t> vals;
        std::vector<std::vector<uint8_t>> buffers;
        std::vector<int> bufSlot;   // which vals[] index each buffer fills
        // t = CALLV <addr> <sig> <nargs> <tok0> <tok1> ...  -> args start at index 4
        for (size_t i = 4; i < t.size(); i++) {
            const std::string& tok = t[i];
            if (tok.rfind("v:", 0) == 0) vals.push_back(strtoull(tok.c_str() + 2, nullptr, 0));
            else if (tok.rfind("b:", 0) == 0) {
                buffers.push_back(HexToBytes(tok.substr(2)));
                bufSlot.push_back((int)vals.size());
                vals.push_back(0);  // placeholder; DoCall patches it to the buffer pointer
            } else vals.push_back(strtoull(tok.c_str(), nullptr, 0));
        }
        uint64_t ret = 0; std::string err;
        if (DoCall(target, vals, buffers, bufSlot, ret, err)) {
            if (sig == "void") return "OK\n";
            return "OK RET=" + Hex64(ret) + "\n";
        }
        return err;
    }

    if (verb == "WRITE" && t.size() >= 3) {
        // Patch bytes via POKETEXT (works on read-only / executable pages, which
        // process_vm_writev cannot touch). Used as the `write` verb's fallback.
        uint64_t addr = strtoull(t[1].c_str(), nullptr, 16);
        std::vector<uint8_t> bytes = HexToBytes(t[2]);
        if (bytes.empty() || g.tids.empty()) return "ERR bad WRITE\n";
        pid_t any = g.tids.begin()->first;
        WithStopped(any, [&]{ for (size_t i = 0; i < bytes.size(); i++) PokeByte(any, addr + i, bytes[i]); });
        return "OK wrote " + std::to_string(bytes.size()) + " bytes\n";
    }

    if (verb == "QUIT") return "BYE\n";

    return "ERR unknown command\n";
}

} // namespace

// ===========================================================================
// CLIENT-SIDE verb implementations
// ===========================================================================

int Attach(const std::string& exeName) {
    // Find the pid whose /proc/<pid>/maps contains a mapped file matching exeName.
    std::string want = Lower(exeName);
    auto sl = want.find_last_of('/'); if (sl != std::string::npos) want = want.substr(sl + 1);

    int foundPid = 0; std::string foundPath; uint64_t foundBase = 0;
    DIR* d = opendir("/proc");
    dirent* e;
    while (d && (e = readdir(d))) {
        if (!isdigit((unsigned char)e->d_name[0])) continue;
        int pid = atoi(e->d_name);
        for (auto& m : LiveModules(pid)) {
            if (Lower(m.name) == want) { foundPid = pid; foundPath = m.path; foundBase = m.base; break; }
        }
        if (foundPid) break;
    }
    if (d) closedir(d);
    // Allow attaching by raw pid too.
    if (!foundPid) { int pid = atoi(exeName.c_str()); if (pid > 0 && kill(pid, 0) == 0) { foundPid = pid; } }
    if (!foundPid) { fprintf(stderr, "Attach failed (no process maps a module named '%s')\n", exeName.c_str()); return 1; }
    return StartSession(foundPid, foundPath, foundBase, false) ? 0 : 1;
}

// Record the session for foundPid and spawn its agent. false only when the session file
// cannot be written; an agent that did not come up is a note (memory verbs still work).
bool StartSession(int foundPid, std::string foundPath, uint64_t foundBase, bool quiet) {
    if (foundPath.empty())            // the PE main image (/proc/<pid>/exe is wine-preloader)
        for (auto& m : LiveModules(foundPid)) {
            std::string ln = Lower(m.name);
            if (ln.size() > 4 && ln.compare(ln.size() - 4, 4, ".exe") == 0) { foundPath = m.path; foundBase = m.base; break; }
        }
    // Confirm by reading the PE 'MZ' header from the image base.
    if (foundBase) {
        uint8_t mz[2] = {0};
        if (MemReadExact(foundPid, foundBase, mz, 2) && !(mz[0] == 'M' && mz[1] == 'Z'))
            if (!quiet) fprintf(stderr, "warning: no MZ at image base %s (continuing)\n", Hex64(foundBase).c_str());
    }

    // If a previous session's agent is still live, tell it to quit first so we
    // don't orphan it or fight over the socket / ptrace attachment.
    { int oldPid; std::string oldExe, oldSock;
      if (ReadSession(oldPid, oldExe, oldSock)) { std::string r; AgentSend("QUIT", r); usleep(150 * 1000); } }
    // A killed agent may have left int3s behind (patch journal): put the bytes back first.
    RestoreJournal(foundPid, quiet);

    std::string sock = AgentSockPath(foundPid);
    if (!WriteSession(foundPid, foundPath, sock)) { fprintf(stderr, "Failed to write session file.\n"); return false; }

    // Spawn the persistent ptrace agent (fire-and-forget background process).
    unlink(sock.c_str());
    pid_t child = fork();
    if (child == 0) {
        setsid();
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) { dup2(devnull, 0); dup2(devnull, 1); dup2(devnull, 2); }
        char selfpath[4096]; ssize_t n = readlink("/proc/self/exe", selfpath, sizeof selfpath - 1);
        if (n > 0) { selfpath[n] = 0;
            execl(selfpath, selfpath, "__rmagent", std::to_string(foundPid).c_str(), sock.c_str(), (char*)nullptr);
        }
        _exit(127);
    }
    // Wait briefly for the agent socket + a PING reply.
    bool agentUp = false;
    for (int i = 0; i < 200; i++) {
        std::string resp;
        if (AgentSend("PING", resp) && resp.rfind("OK", 0) == 0) { agentUp = true; break; }
        usleep(10 * 1000);
    }
    if (quiet) return true;
    printf("Attached to PID %d (%s)\n", foundPid, foundPath.c_str());
    if (!agentUp)
        printf("  note: memory verbs ready; breakpoint/hook/call agent did NOT start "
               "(check ptrace_scope). read/write/deref/chain/vtable still work.\n");
    return true;
}

// The agent process serving `sock` (its cmdline is "<self> __rmagent <pid> <sock>"); 0 = none.
int FindAgentProcess(const std::string& sock) {
    DIR* d = opendir("/proc");
    if (!d) return 0;
    int found = 0;
    while (dirent* e = readdir(d)) {
        int p = atoi(e->d_name);
        if (p <= 0) continue;
        FILE* f = fopen(("/proc/" + std::string(e->d_name) + "/cmdline").c_str(), "rb");
        if (!f) continue;
        char b[4096]; size_t n = fread(b, 1, sizeof b - 1, f); fclose(f); b[n] = 0;
        std::vector<std::string> a; for (size_t i = 0; i < n; i += strlen(b + i) + 1) a.push_back(b + i);
        if (a.size() >= 4 && a[1] == "__rmagent" && a[3] == sock) { found = p; break; }
    }
    closedir(d);
    return found;
}

bool EndSession() {
    int pid; std::string exe, sock;
    if (!ReadSession(pid, exe, sock)) return false;
    std::string resp; bool up = AgentSend("QUIT", resp);   // tells the agent to restore + detach
    if (!up && g_agentTimedOut) {
        // A wedged agent: stop it hard (the kernel ends its ptrace attachment) and put the
        // bytes back from its patch journal ourselves.
        int ap = FindAgentProcess(sock);
        fprintf(stderr, "[live] the agent%s did not answer QUIT within %d s; killing it and restoring from its journal\n",
                ap ? (" (pid " + std::to_string(ap) + ")").c_str() : "", AgentTimeoutMs() / 1000);
        if (ap > 0) {
            kill(ap, SIGKILL);
            for (int i = 0; i < 100 && kill(ap, 0) == 0; ++i) {
                char st[64] = {}; FILE* f = fopen(("/proc/" + std::to_string(ap) + "/stat").c_str(), "r");
                if (f) { if (!fgets(st, sizeof st, f)) st[0] = 0; fclose(f); }
                if (strstr(st, ") Z")) break;                   // a zombie: the attachment is gone
                usleep(20000);
            }
        }
    }
    if (!up || resp.rfind("BYE", 0) != 0) RestoreJournal(pid, false);   // no agent: restore from its journal
    ClearSession();
    unlink(sock.c_str());
    return true;
}

int Detach() {
    if (!EndSession()) { fprintf(stderr, "Not attached.\n"); return 1; }
    printf("Detached\n");
    return 0;
}

int Status() {
    int pid; std::string exe, sock;
    if (!ReadSession(pid, exe, sock)) { fprintf(stderr, "Not attached.\n"); return 1; }
    printf("Attached to PID %d\n  exe: %s\n", pid, exe.c_str());
    printf("  modules:\n");
    for (auto& m : LiveModules(pid)) printf("    %-40s %s - %s\n", m.name.c_str(), Hex64(m.base).c_str(), Hex64(m.end).c_str());
    std::string resp;
    if (AgentSend("STATUS", resp)) printf("  agent: %s", resp.c_str());
    else printf("  agent: (not running)\n");
    return 0;
}

int Read(const std::string& addrExpr, const std::string& sizeStr) {
    int pid; if (!NeedSession(pid)) return 1;
    uint64_t addr; if (!ResolveAddr(pid, addrExpr, addr)) { fprintf(stderr, "ERR bad address: %s\n", addrExpr.c_str()); return 1; }
    uint32_t size = (uint32_t)strtoul(sizeStr.c_str(), nullptr, 0);
    std::vector<uint8_t> b;
    if (!MemRead(pid, addr, size, b)) { fprintf(stderr, "ERR read failed at %s\n", Hex64(addr).c_str()); return 1; }
    printf("ADDR=%s\n", Hex64(addr).c_str());
    printf("SIZE=0x%zx\n", b.size());
    fputs(HexDump(b.data(), b.size()).c_str(), stdout);
    return 0;
}

int Write(const std::string& addrExpr, const std::string& hex) {
    int pid; if (!NeedSession(pid)) return 1;
    uint64_t addr; if (!ResolveAddr(pid, addrExpr, addr)) { fprintf(stderr, "ERR bad address: %s\n", addrExpr.c_str()); return 1; }
    std::vector<uint8_t> bytes = HexToBytes(hex);
    if (bytes.empty()) { fprintf(stderr, "ERR empty/invalid hex\n"); return 1; }
    ssize_t w = MemWrite(pid, addr, bytes.data(), bytes.size());
    if (w == (ssize_t)bytes.size()) { printf("OK wrote %zu bytes\n", bytes.size()); return 0; }
    // process_vm_writev refuses read-only / executable pages: fall back to the
    // agent, which patches via PTRACE_POKETEXT (code patching, like VirtualProtect+write).
    std::string resp;
    if (AgentSend("WRITE " + Hex64(addr).substr(2) + " " + hex, resp) && resp.rfind("OK", 0) == 0) {
        fputs(resp.c_str(), stdout); return 0;
    }
    fprintf(stderr, "ERR write failed (process_vm_writev wrote %zd/%zu; agent fallback: %s)\n",
            w, bytes.size(), resp.empty() ? "unavailable" : resp.c_str());
    return 1;
}

int Deref(const std::string& addrExpr, const std::string& sizeStr) {
    int pid; if (!NeedSession(pid)) return 1;
    uint64_t addr; if (!ResolveAddr(pid, addrExpr, addr)) { fprintf(stderr, "ERR bad address: %s\n", addrExpr.c_str()); return 1; }
    uint32_t size = (uint32_t)strtoul(sizeStr.c_str(), nullptr, 0);
    uint64_t ptr = 0;
    if (!MemReadExact(pid, addr, &ptr, 8)) { fprintf(stderr, "ERR deref read failed at %s\n", Hex64(addr).c_str()); return 1; }
    std::vector<uint8_t> b;
    if (!MemRead(pid, ptr, size, b)) { fprintf(stderr, "ERR read at dereferenced ptr %s failed\n", Hex64(ptr).c_str()); return 1; }
    printf("BASE=%s\n", Hex64(addr).c_str());
    printf("PTR =%s\n", Hex64(ptr).c_str());
    printf("SIZE=0x%zx\n", b.size());
    fputs(HexDump(b.data(), b.size()).c_str(), stdout);
    return 0;
}

int Chain(const std::string& addrExpr, const std::string& csv, const std::string& sizeStr) {
    int pid; if (!NeedSession(pid)) return 1;
    uint64_t addr; if (!ResolveAddr(pid, addrExpr, addr)) { fprintf(stderr, "ERR bad address: %s\n", addrExpr.c_str()); return 1; }
    uint32_t size = (uint32_t)strtoul(sizeStr.c_str(), nullptr, 0);
    uint64_t cur = addr; int step = 0;
    printf("CHAIN start=%s\n", Hex64(cur).c_str());
    std::string s = csv; size_t pos = 0;
    while (pos <= s.size()) {
        size_t comma = s.find(',', pos);
        std::string tok = s.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos);
        if (!tok.empty()) {
            uint64_t off = strtoull(tok.c_str(), nullptr, 0);
            uint64_t readAt = cur + off, ptr = 0;
            if (!MemReadExact(pid, readAt, &ptr, 8)) { fprintf(stderr, "ERR chain step %d at %s failed\n", step, Hex64(readAt).c_str()); return 1; }
            printf("  [%d] +%llx  %s -> %s\n", step, (unsigned long long)off, Hex64(readAt).c_str(), Hex64(ptr).c_str());
            cur = ptr; step++;
        }
        if (comma == std::string::npos) break; pos = comma + 1;
    }
    std::vector<uint8_t> b;
    if (!MemRead(pid, cur, size, b)) { fprintf(stderr, "ERR final read at %s failed\n", Hex64(cur).c_str()); return 1; }
    printf("FINAL=%s\n", Hex64(cur).c_str());
    printf("SIZE =0x%zx\n", b.size());
    fputs(HexDump(b.data(), b.size()).c_str(), stdout);
    return 0;
}

int Vtable(const std::string& addrExpr, const std::string& countStr) {
    int pid; if (!NeedSession(pid)) return 1;
    uint64_t addr; if (!ResolveAddr(pid, addrExpr, addr)) { fprintf(stderr, "ERR bad address: %s\n", addrExpr.c_str()); return 1; }
    uint32_t count = (uint32_t)strtoul(countStr.c_str(), nullptr, 0);
    uint64_t vptr = 0;
    if (!MemReadExact(pid, addr, &vptr, 8)) { fprintf(stderr, "ERR failed to read vtable ptr at %s\n", Hex64(addr).c_str()); return 1; }
    printf("---- VTable Explorer ----------------------\n");
    printf("Object : %s (%s)\n", addrExpr.c_str(), Hex64(addr).c_str());
    printf("VTable : %s\n\n", Hex64(vptr).c_str());
    for (uint32_t i = 0; i < count; i++) {
        uint64_t entryAddr = vptr + i * 8, fn = 0;
        if (!MemReadExact(pid, entryAddr, &fn, 8)) { printf("  [%2u] +%x : %s -> [READ FAILED]\n", i, i * 8, Hex64(entryAddr).c_str()); break; }
        std::string mod; uint64_t off;
        if (VaToModule(pid, fn, mod, off)) printf("  [%2u] +%x : %s  (%s+%s)\n", i, i * 8, Hex64(fn).c_str(), mod.c_str(), Hex64(off).c_str());
        else printf("  [%2u] +%x : %s\n", i, i * 8, Hex64(fn).c_str());
    }
    return 0;
}

// ---- agent-backed ----------------------------------------------------------
int Bp(const std::vector<std::string>& bpArgs) {
    int pid; if (!NeedSession(pid)) return 1;
    if (bpArgs.empty()) { fprintf(stderr, "usage: bp <addr> [sw|hw|write|access] [size] [auto] [cond]\n"); return 1; }
    uint64_t addr; if (!ResolveAddr(pid, bpArgs[0], addr)) { fprintf(stderr, "ERR bad address: %s\n", bpArgs[0].c_str()); return 1; }
    std::string line = "BP " + Hex64(addr).substr(2);
    for (size_t i = 1; i < bpArgs.size(); i++) line += " " + bpArgs[i];
    return AgentVerb(line);
}
int BpClear(const std::string& addrExpr) {
    int pid; if (!NeedSession(pid)) return 1;
    uint64_t addr; if (!ResolveAddr(pid, addrExpr, addr)) { fprintf(stderr, "ERR bad address: %s\n", addrExpr.c_str()); return 1; }
    return AgentVerb("BPCLEAR " + Hex64(addr).substr(2));
}
int Resume() { int pid; if (!NeedSession(pid)) return 1; return AgentVerb("RESUME"); }
int GetLogs() {
    int pid; if (!NeedSession(pid)) return 1;
    std::string resp; if (!AgentSend("GETLOGS", resp)) { fprintf(stderr, "Agent error (GETLOGS).\n"); return 1; }
    if (!resp.empty() && resp != "OK (no new entries)\n") fputs(resp.c_str(), stdout);
    return 0;
}

static volatile sig_atomic_t s_watchStop = 0;
int Watch(int intervalMs) {
    int pid; if (!NeedSession(pid)) return 1;
    fprintf(stderr, "[watch] Polling hook logs every %dms - Ctrl+C to stop.\n", intervalMs);
    signal(SIGINT, [](int){ s_watchStop = 1; });
    while (!s_watchStop) {
        std::string resp;
        if (!AgentSend("GETLOGS", resp)) { fprintf(stderr, "Agent error (GETLOGS).\n"); return 1; }
        if (!resp.empty() && resp != "OK (no new entries)\n") { fputs(resp.c_str(), stdout); fflush(stdout); }
        for (int slept = 0; slept < intervalMs && !s_watchStop; slept += 25) usleep(25 * 1000);
    }
    return 0;
}
int Hook(const std::string& addrExpr) {
    int pid; if (!NeedSession(pid)) return 1;
    uint64_t addr; if (!ResolveAddr(pid, addrExpr, addr)) { fprintf(stderr, "ERR bad address: %s\n", addrExpr.c_str()); return 1; }
    return AgentVerb("HOOK " + Hex64(addr).substr(2));
}
int Unhook(const std::string& addrExpr) {
    int pid; if (!NeedSession(pid)) return 1;
    uint64_t addr; if (!ResolveAddr(pid, addrExpr, addr)) { fprintf(stderr, "ERR bad address: %s\n", addrExpr.c_str()); return 1; }
    return AgentVerb("UNHOOK " + Hex64(addr).substr(2));
}
int CallNow(const std::string& addrExpr) {
    int pid; if (!NeedSession(pid)) return 1;
    uint64_t addr; if (!ResolveAddr(pid, addrExpr, addr)) { fprintf(stderr, "ERR bad address: %s\n", addrExpr.c_str()); return 1; }
    return AgentVerb("CALLNOW " + Hex64(addr).substr(2));
}
int Call(const std::string& addrExpr, const std::string& slot) {
    int pid; if (!NeedSession(pid)) return 1;
    uint64_t addr; if (!ResolveAddr(pid, addrExpr, addr)) { fprintf(stderr, "ERR bad address: %s\n", addrExpr.c_str()); return 1; }
    return AgentVerb("CALL " + Hex64(addr).substr(2) + " " + slot);
}

// Minimal JSON reader for the calljson spec (same shape as the Windows JsonLite).
int CallJson(const std::string& maybeExpr, const std::string& maybeFile) {
    int pid; if (!NeedSession(pid)) return 1;
    std::string expr, file;
    if (maybeFile.empty()) { file = maybeExpr; } else { expr = maybeExpr; file = maybeFile; }
    FILE* f = fopen(file.c_str(), "rb");
    if (!f) { fprintf(stderr, "ERR cannot open %s\n", file.c_str()); return 1; }
    std::string s; char buf[4096]; size_t n; while ((n = fread(buf, 1, sizeof buf, f)) > 0) s.append(buf, n); fclose(f);

    // extremely small parser: find "target", "signature", and the "args" array of {type,val}
    std::string sig = "u64", target = expr;
    auto findStr = [&](const char* key, std::string& out) {
        std::string k = std::string("\"") + key + "\"";
        auto p = s.find(k); if (p == std::string::npos) return false;
        p = s.find(':', p); if (p == std::string::npos) return false; ++p;
        while (p < s.size() && isspace((unsigned char)s[p])) ++p;
        if (p >= s.size() || s[p] != '"') return false; ++p;
        auto e = s.find('"', p); if (e == std::string::npos) return false;
        out = s.substr(p, e - p); return true;
    };
    findStr("signature", sig); findStr("target", target);
    if (target.empty()) { fprintf(stderr, "ERR no target (pass expr or \"target\" in json)\n"); return 1; }
    uint64_t taddr; if (!ResolveAddr(pid, target, taddr)) { fprintf(stderr, "ERR bad target address: %s\n", target.c_str()); return 1; }

    // parse args array
    std::vector<std::string> toks;  // CALLV tokens
    auto ap = s.find("\"args\"");
    if (ap != std::string::npos) {
        auto lb = s.find('[', ap), rb = s.find(']', lb);
        std::string arr = (lb != std::string::npos && rb != std::string::npos) ? s.substr(lb + 1, rb - lb - 1) : "";
        size_t i = 0;
        while (i < arr.size()) {
            auto ob = arr.find('{', i); if (ob == std::string::npos) break;
            auto oe = arr.find('}', ob); if (oe == std::string::npos) break;
            std::string obj = arr.substr(ob, oe - ob + 1);
            std::string type = "value", val;
            // type
            { auto tp = obj.find("\"type\""); if (tp != std::string::npos) { auto q = obj.find('"', obj.find(':', tp)); if (q != std::string::npos) { auto q2 = obj.find('"', q + 1); type = obj.substr(q + 1, q2 - q - 1); } } }
            // val/value
            { size_t vp = obj.find("\"val\""); if (vp == std::string::npos) vp = obj.find("\"value\"");
              if (vp != std::string::npos) { auto c = obj.find(':', vp); ++c; while (c < obj.size() && isspace((unsigned char)obj[c])) ++c;
                  if (c < obj.size() && obj[c] == '"') { auto e = obj.find('"', c + 1); val = obj.substr(c + 1, e - c - 1); }
                  else { auto e = c; while (e < obj.size() && obj[e] != ',' && obj[e] != '}') ++e; val = obj.substr(c, e - c); while(!val.empty()&&isspace((unsigned char)val.back()))val.pop_back(); } } }
            if (type == "buf" || type == "buffer") toks.push_back("b:" + val);
            else {
                // value may be a module+off expr; resolve it
                uint64_t v;
                if (val.find('+') != std::string::npos && ResolveAddr(pid, val, v)) toks.push_back("v:" + std::to_string(v));
                else toks.push_back("v:" + std::to_string(strtoull(val.c_str(), nullptr, 0)));
            }
            i = oe + 1;
        }
    }
    std::string line = "CALLV " + Hex64(taddr).substr(2) + " " + sig + " " + std::to_string(toks.size());
    for (auto& tk : toks) line += " " + tk;
    return AgentVerb(line);
}

int SetMax(const std::string& n) { int pid; if (!NeedSession(pid)) return 1; return AgentVerb("SETMAX " + n); }

int Join(const std::string&, const std::string&, const std::string&, const std::string&) {
    fprintf(stderr,
        "join: not ported. On Windows this was an MCC-specific network-join helper "
        "(ReverseMeDll/SimJoin.cpp) that hooked SimpleNetworkLibrary at hardcoded "
        "offsets and injected handshake/connect packets into a live MCC session. It "
        "is tied to that one binary's layout and is out of scope for the generic "
        "Linux live tools. See docs/LIVE.md.\n");
    return 2;
}

// ============================ profile: sampling profiler ============================
// docs/PROFILE.md. Self-contained foreground sampler; see LiveLinux.h. Holds ptrace only for the
// sampling window (SEIZE/INTERRUPT/GETREGS/CONT per sample, DETACH at the end) and sets no int3,
// so the target is left byte-for-byte pristine.
namespace {

volatile sig_atomic_t g_profStop = 0;
void ProfOnSigint(int) { g_profStop = 1; }

size_t ProfRead(int pid, uint64_t a, void* b, size_t n) {
    iovec l{ b, n }; iovec r{ (void*)a, n };
    ssize_t g = process_vm_readv(pid, &l, 1, &r, 1, 0);
    return g < 0 ? 0 : (size_t)g;
}

// If a valid PE32+ image starts at `base`, return its SizeOfImage. This is how a module's true,
// TIGHT extent is found -- never a range merged across mappings, which (for a Wine DLL mapped at two
// disjoint addresses, or a basename shared by two files) balloons to swallow the whole address space.
bool ProfPeSize(int pid, uint64_t base, uint64_t& size) {
    uint16_t mz = 0; if (ProfRead(pid, base, &mz, 2) != 2 || mz != 0x5A4D) return false;          // 'MZ'
    uint32_t lfa = 0; if (ProfRead(pid, base + 0x3C, &lfa, 4) != 4 || lfa < 0x40 || lfa > 0x1000) return false;
    uint32_t sig = 0; if (ProfRead(pid, base + lfa, &sig, 4) != 4 || sig != 0x00004550) return false;  // 'PE\0\0'
    uint16_t magic = 0; if (ProfRead(pid, base + lfa + 24, &magic, 2) != 2 || magic != 0x20B) return false;  // PE32+
    uint32_t si = 0; if (ProfRead(pid, base + lfa + 80, &si, 4) != 4 || si < 0x1000 || si > (1u << 31)) return false;  // SizeOfImage
    size = si; return true;
}

// Build the symbolizer's module list. Unlike LiveModules (which merges by basename into [min,max] --
// catastrophic when Wine maps a DLL at two disjoint addresses, as it does for kernel32), this treats
// every mapping that STARTS with a PE header as its own image, sized tightly by SizeOfImage. That
// gives correct per-instance ranges AND discovers PE images a game's own loader mapped without Wine
// (anonymous, or a non-.dll name). Code with no PE header (JIT / translated) is left out, so it
// symbolizes as an honest raw address rather than being mislabeled into a neighbor.
std::vector<ModuleInfo> ProfModules(int pid) {
    struct Reg { uint64_t lo; std::string path; };
    std::vector<Reg> regs;
    std::string mp = "/proc/" + std::to_string(pid) + "/maps";
    FILE* f = fopen(mp.c_str(), "r"); if (!f) return {};
    char line[1024];
    while (fgets(line, sizeof line, f)) {
        uint64_t a, b; char perms[8] = {0}, path[768] = {0};
        int got = sscanf(line, "%llx-%llx %7s %*x %*x:%*x %*d %767[^\n]", (unsigned long long*)&a, (unsigned long long*)&b, perms, path);
        if (got < 3) continue;
        char* p = path; while (*p == ' ') ++p;
        regs.push_back({ a, std::string(p) });
    }
    fclose(f);
    std::sort(regs.begin(), regs.end(), [](const Reg& x, const Reg& y) { return x.lo < y.lo; });

    std::vector<ModuleInfo> out;
    for (auto& r : regs) {
        bool cov = false; for (auto& m : out) if (r.lo >= m.base && r.lo < m.end) { cov = true; break; }
        if (cov) continue;                                  // interior of an image already registered
        uint64_t sz = 0; if (!ProfPeSize(pid, r.lo, sz)) continue;
        std::string nm;
        if (!r.path.empty() && r.path[0] != '[') { auto sl = r.path.find_last_of('/'); nm = sl == std::string::npos ? r.path : r.path.substr(sl + 1); }
        if (nm.empty()) { char b[40]; snprintf(b, sizeof b, "image_%llx", (unsigned long long)r.lo); nm = b; }
        out.push_back({ nm, r.path, r.lo, r.lo + sz });
    }
    return out;
}

// The thread's scheduler run-state, read BEFORE we interrupt it: interrupting forces it to 't'
// (traced-stopped), which would hide whether it was actually running (R) or blocked (S/D/...).
char ProfRunState(int pid, pid_t tid) {
    char p[80]; snprintf(p, sizeof p, "/proc/%d/task/%d/stat", pid, (int)tid);
    int fd = open(p, O_RDONLY); if (fd < 0) return '?';
    char buf[512]; ssize_t n = read(fd, buf, sizeof buf - 1); close(fd);
    if (n <= 0) return '?';
    buf[n] = 0;
    char* rp = strrchr(buf, ')'); if (!rp) return '?';        // "pid (comm) STATE ..."
    ++rp; while (*rp == ' ') ++rp;
    return *rp;
}

// The syscall a blocked thread is parked in, mapped to a readable wait label (Linux x86-64 numbers;
// a Wine/Proton thread blocks in native Linux syscalls). "" when not in a syscall / unknown.
std::string ProfWaitReason(int pid, pid_t tid) {
    char p[80]; snprintf(p, sizeof p, "/proc/%d/task/%d/syscall", pid, (int)tid);
    int fd = open(p, O_RDONLY); if (fd < 0) return "";
    char buf[256]; ssize_t n = read(fd, buf, sizeof buf - 1); close(fd);
    if (n <= 0) return "";
    buf[n] = 0;
    long nr = strtol(buf, nullptr, 0);
    switch (nr) {
        case -1: return "";                                        // running / not in a syscall
        case 202: return "futex";                                  // lock / condvar / event (most game waits)
        case 0: case 17: case 19: return "read";                   // read/pread/readv (file/pipe)
        case 45: case 47: return "recv";                           // recvfrom/recvmsg (socket)
        case 1: case 18: case 20: return "write";                  // write/pwrite/writev
        case 44: case 46: return "send";                           // sendto/sendmsg (socket)
        case 7: case 23: case 271: return "poll";                  // poll/select/ppoll
        case 232: case 281: return "epoll";                        // epoll_wait/epoll_pwait (event loop)
        case 35: case 230: case 219: return "sleep";               // nanosleep/clock_nanosleep/restart_syscall
        case 16: return "ioctl";                                   // GPU submit/fence (DRM), device I/O
        case 43: return "accept";                                  // accept/accept4
        case 61: case 247: return "wait";                          // wait4/waitid
        case 34: return "pause";
        default: { char b[32]; snprintf(b, sizeof b, "syscall:%ld", nr); return b; }
    }
}

// The parent pid from /proc/<pid>/stat (field 4, after the "(comm)" state field).
bool ProfPpid(int pid, int& ppid) {
    char p[64]; snprintf(p, sizeof p, "/proc/%d/stat", pid);
    int fd = open(p, O_RDONLY); if (fd < 0) return false;
    char b[512]; ssize_t n = read(fd, b, sizeof b - 1); close(fd); if (n <= 0) return false; b[n] = 0;
    char* rp = strrchr(b, ')'); if (!rp) return false; ++rp;
    char state; return sscanf(rp, " %c %d", &state, &ppid) == 2;
}
// Is `pid` `anc` or a descendant of it? Used so --launch binds to the process WE started (not an
// unrelated process that happens to map the same module name).
bool ProfIsDescendant(int pid, int anc) {
    for (int i = 0; i < 64 && pid > 1; ++i) { if (pid == anc) return true; int pp = 0; if (!ProfPpid(pid, pp)) return false; pid = pp; }
    return pid == anc;
}

// user_regs_struct -> the 16-register array liveunwind::Walk expects (rax rcx rdx rbx rsp rbp rsi rdi r8..r15).
void ProfRegs(const user_regs_struct& u, uint64_t o[16]) {
    o[0] = u.rax; o[1] = u.rcx; o[2] = u.rdx; o[3] = u.rbx; o[4] = u.rsp; o[5] = u.rbp;
    o[6] = u.rsi; o[7] = u.rdi; o[8] = u.r8;  o[9] = u.r9;  o[10] = u.r10; o[11] = u.r11;
    o[12] = u.r12; o[13] = u.r13; o[14] = u.r14; o[15] = u.r15;
}

std::string ProfJsonEsc(const std::string& s) {
    std::string o; o.reserve(s.size() + 2);
    for (char c : s) { if (c == '"' || c == '\\') o += '\\'; o += c; }
    return o;
}

bool ProfMkdirs(const std::string& path) {
    std::string cur;
    for (size_t i = 0; i < path.size(); ++i) {
        cur += path[i];
        if (path[i] == '/' || i + 1 == path.size()) { if (cur != "/" && !cur.empty()) mkdir(cur.c_str(), 0755); }
    }
    struct stat st{}; return ::stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

struct ProfOpts {
    std::string target, out, engine = "auto";   // auto -> ptrace (on+off-CPU); "perf" = low-overhead in-kernel sampling
    std::string event = "cpu-clock";             // perf engine: what to sample on (time, or a HW counter)
    int hz = 1000, maxFrames = 64, stackBytes = 16384;   // stackBytes: perf STACK_USER capture per sample
    double durSec = 0;              // 0 = until Ctrl-C
    bool offCpu = true;
    double minPercent = 0.5;
    std::set<pid_t> onlyTids;       // empty = all threads
    std::vector<std::pair<std::string, std::string>> pdbMap;    // --pdb MODULE=file.pdb (real names)
    std::vector<std::pair<std::string, std::string>> modAlias;  // --map LOADED=KNOWN (name store alias)
    // perf engine extras (docs/PROFILE.md section 11)
    int offHz = 50;                 // off-CPU /proc poll rate (no ptrace stop)
    bool switches = true;           // context-switch records: exact busy/runq per thread, per frame, wakers
    std::string frameFn;            // frame marks: a HW execute breakpoint here ("auto" = winevulkan.dll!vkQueuePresentKHR)
    std::string frameThread;        // only this thread (name substring or tid) gets the breakpoint
    size_t budget = 2500;           // compact report size in tokens
    bool trace = false;             // also write trace.json (Chrome / Perfetto)
    // diff: noise-aware comparison; --gate turns significant regressions into exit 1 (A/B in a script / CI)
    bool gate = false, allowEnvDiff = false; double gateMinDelta = 1.0, gateZ = 3.0;
};

// One perf capture's extra streams (besides the on-CPU stacks in rawSamples).
struct ProfPerfExtra {
    std::vector<liveprof::Switch> switches;
    std::vector<std::pair<int, uint64_t>> marks;
    std::map<uint32_t, int> wineToLinux;
    std::map<int, std::string> names;
    std::set<int> seenTids;
    uint64_t t0 = 0, t1 = 0;
    uint64_t offPasses = 0, offWalked = 0, offReused = 0, offRaced = 0;
    bool offUnreadable = false;
};

bool ProfilePerfCollect(int pid, const ProfOpts& opt,
    const std::vector<liveunwind::ModuleRange>& mr, uint64_t bpAddr, const std::set<int>& bpTids,
    std::map<uint64_t, std::pair<uint64_t, std::string>>& pcInfo,
    std::vector<liveprof::Sample>& rawSamples, size_t cap, ProfPerfExtra& ex,
    uint64_t& nrecs, uint64_t& dropped, double& sampleSec, std::string& err);

// ---- per-thread snapshot (schedstat deltas, nice, affinity) and run hygiene -------------------------------
struct ProfSnap { uint64_t run = 0, runq = 0, slices = 0; bool ok = false; };
std::map<int, ProfSnap> ProfSchedSnap(int pid) {
    std::map<int, ProfSnap> m;
    for (int tid : liveoff::Tasks(pid)) { ProfSnap s; s.ok = liveoff::Schedstat(pid, tid, s.run, s.runq, s.slices); m[tid] = s; }
    return m;
}
void ProfNiceCpus(int pid, int tid, int& nice, std::string& cpus) {
    std::string base = "/proc/" + std::to_string(pid) + "/task/" + std::to_string(tid);
    std::ifstream st(base + "/stat"); std::string s; std::getline(st, s);
    size_t rp = s.rfind(')');
    if (rp != std::string::npos) {   // fields after ")": state(3) ... priority(18) nice(19)
        std::vector<std::string> f; std::string cur;
        for (size_t i = rp + 2; i < s.size(); ++i) { if (s[i] == ' ') { f.push_back(cur); cur.clear(); } else cur += s[i]; }
        f.push_back(cur);
        if (f.size() > 16) nice = atoi(f[16].c_str());
    }
    std::ifstream ss(base + "/status"); std::string l;
    while (std::getline(ss, l)) if (l.rfind("Cpus_allowed_list:", 0) == 0) { size_t p = l.find_first_not_of(" \t", 18); cpus = p == std::string::npos ? "" : l.substr(p); }
}
// CPU ticks (utime+stime) of every process, for "another heavy process was running" warnings.
std::map<int, std::pair<uint64_t, std::string>> ProfProcTicks() {
    std::map<int, std::pair<uint64_t, std::string>> m;
    DIR* d = opendir("/proc"); if (!d) return m;
    while (dirent* e = readdir(d)) {
        int p = atoi(e->d_name); if (p <= 0) continue;
        char path[64]; snprintf(path, sizeof path, "/proc/%d/stat", p);
        int fd = open(path, O_RDONLY | O_CLOEXEC); if (fd < 0) continue;
        char b[1024]; ssize_t n = read(fd, b, sizeof b - 1); close(fd); if (n <= 0) continue; b[n] = 0;
        char* lp = strchr(b, '('); char* rp = strrchr(b, ')'); if (!lp || !rp) continue;
        std::string comm(lp + 1, rp);
        unsigned long long ut = 0, st = 0;
        if (sscanf(rp + 2, "%*c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u %llu %llu", &ut, &st) == 2) m[p] = { ut + st, comm };
    }
    closedir(d);
    return m;
}
uint64_t ProfMeminfo(const char* key) {
    std::ifstream f("/proc/meminfo"); std::string l; size_t kl = strlen(key);
    while (std::getline(f, l)) if (l.compare(0, kl, key) == 0) return strtoull(l.c_str() + kl + 1, nullptr, 10);
    return 0;
}
// "build:" lines tag a run (diff warns when they differ); "warn:" lines flag a contaminated run.
std::vector<std::string> ProfBuildTags(int pid, const std::vector<ModuleInfo>& mods) {
    std::vector<std::string> out;
    {   // the Wine / Proton build, from where its ntdll.so is mapped
        std::ifstream f("/proc/" + std::to_string(pid) + "/maps"); std::string l;
        while (std::getline(f, l)) {
            size_t p = l.find('/'); if (p == std::string::npos) continue;
            std::string path = l.substr(p);
            if (path.size() > 9 && path.compare(path.size() - 9, 9, "/ntdll.so") == 0) {
                size_t lib = path.find("/lib");
                out.push_back("build: wine " + (lib == std::string::npos ? path : path.substr(0, lib)));
                break;
            }
        }
    }
    {   // the command line (VIctory's --set switches, the title, the profile flags)
        std::ifstream f("/proc/" + std::to_string(pid) + "/cmdline", std::ios::binary);
        std::string c((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        for (char& ch : c) if (ch == 0) ch = ' ';
        while (!c.empty() && c.back() == ' ') c.pop_back();
        if (c.size() > 1500) c = c.substr(0, 1500) + "...";
        if (!c.empty()) out.push_back("build: cmdline " + c);
    }
    for (auto& m : mods) {   // the main images, by size (a rebuild changes it)
        std::string ln = Lower(m.name);
        if (ln.size() > 4 && ln.compare(ln.size() - 4, 4, ".exe") == 0 && !m.path.empty() && m.path[0] == '/') {
            struct stat st{}; if (::stat(m.path.c_str(), &st) == 0) { char b[640]; snprintf(b, sizeof b, "build: image %s %lld bytes", m.name.c_str(), (long long)st.st_size); out.push_back(b); }
        }
    }
    return out;
}

// profile report <dir>: re-run every analysis on a stored capture (no target, no ptrace) and re-emit the files.
int ProfileReport(const std::string& dir, const ProfOpts& opt) {
    liveprof::Capture cap; std::string err;
    if (!liveprof::LoadCapture(dir, cap, err)) { fprintf(stderr, "profile report: %s\n", err.c_str()); return 2; }
    std::map<std::string, uint64_t> labelId;
    std::vector<std::string> labels;
    auto idOf = [&](const std::string& L) -> uint64_t {
        auto it = labelId.find(L); if (it != labelId.end()) return it->second;
        uint64_t id = labels.size() + 1; labelId[L] = id; labels.push_back(L); return id;
    };
    liveprof::SymFn sym = [&](uint64_t pc) -> liveprof::FrameSym {
        return (pc >= 1 && pc <= labels.size()) ? liveprof::FrameSym{ pc, "", labels[pc - 1] } : liveprof::FrameSym{};
    };
    liveprof::Profile prof(sym);
    for (auto& s : cap.samples) {
        liveprof::Sample x; x.tid = s.tid; x.t_ns = s.t_ns; x.state = s.off ? liveprof::State::OffCpu : liveprof::State::OnCpu; x.wait = s.wait; x.w = s.w;
        for (auto& l : s.stack) x.pcs.push_back(idOf(l));
        prof.add(x);
    }
    liveprof::Options o; o.minPercent = opt.minPercent; o.title = cap.title;
    auto writeFile = [&](const std::string& name, const std::string& body) {
        FILE* fp = fopen((dir + "/" + name).c_str(), "w"); if (fp) { fputs(body.c_str(), fp); fclose(fp); }
    };
    liveprof::ReportOptions ro; ro.budgetTokens = opt.budget;
    std::string sum = liveprof::Summary(cap, ro);
    writeFile("summary.txt", sum);
    writeFile("top.txt", prof.topText(o));
    writeFile("collapsed.txt", prof.collapsed(true));
    writeFile("flame.svg", prof.flameSvg(o));
    writeFile("threads.txt", liveprof::ThreadsText(cap));
    writeFile("waits.txt", liveprof::WaitsText(cap));
    if (!cap.marks.empty()) writeFile("frames.txt", liveprof::FramesText(cap));
    if (opt.trace) writeFile("trace.json", liveprof::ChromeTrace(cap));
    fputs(sum.c_str(), stdout);
    printf("\nre-rendered %zu samples -> %s\n", cap.samples.size(), dir.c_str());
    return 0;
}

// A and B are session dirs, or comma-separated lists of them (several runs per side: the gate then measures
// run-to-run variation). The plain diff compares the first run of each side.
int ProfileDiff(const std::string& a, const std::string& b, const ProfOpts& opt) {
    auto loadSide = [](const std::string& list, std::vector<liveprof::Capture>& out) {
        size_t p = 0; std::string err;
        for (;;) { size_t c = list.find(',', p); std::string d = list.substr(p, c == std::string::npos ? std::string::npos : c - p);
            if (!d.empty()) { out.emplace_back(); if (!liveprof::LoadCapture(d, out.back(), err)) { fprintf(stderr, "profile diff: %s\n", err.c_str()); return false; } }
            if (c == std::string::npos) break; p = c + 1; }
        return !out.empty();
    };
    std::vector<liveprof::Capture> As, Bs;
    if (!loadSide(a, As) || !loadSide(b, Bs)) return 2;
    liveprof::Capture& A = As[0]; liveprof::Capture& B = Bs[0];
    liveprof::ReportOptions ro; ro.budgetTokens = opt.budget;
    fputs(liveprof::Diff(A, B, ro).c_str(), stdout);
    liveprof::GateOptions go; go.minDelta = opt.gateMinDelta; go.zMin = opt.gateZ;
    std::vector<const liveprof::Capture*> pa, pb; for (auto& c : As) pa.push_back(&c); for (auto& c : Bs) pb.push_back(&c);
    liveprof::GateResult g = liveprof::Gate(pa, pb, go);
    fputs(("\n" + g.text).c_str(), stdout);
    if (!opt.gate) return 0;
    if (!g.comparable && !opt.allowEnvDiff) { fprintf(stderr, "profile diff --gate: runs are not comparable (pass --allow-env-diff to gate anyway)\n"); return 2; }
    return g.regressions ? 1 : 0;
}

// Unit checks that need the live/ pieces but no target: wait classification, Wine syscall-frame recovery
// from a canned stack, and native (ELF) symbolization of this very process.
bool ProfLiveSelfTest(std::string& rep) {
    int fail = 0;
    auto chk = [&](const char* what, bool ok) { rep += std::string("  [") + (ok ? "ok" : "FAIL") + "] " + what + "\n"; if (!ok) ++fail; };
    chk("ioctl on /dev/ntsync = ntsync", liveoff::ClassifyWait(16, "/dev/ntsync", true) == "ntsync");
    chk("ioctl on /dev/nvidiactl = gpu-ioctl", liveoff::ClassifyWait(16, "/dev/nvidiactl", false) == "gpu-ioctl");
    chk("read on a pipe inside an NT call = wineserver", liveoff::ClassifyWait(0, "pipe:[123]", true) == "wineserver");
    chk("read on a pipe outside Wine = read-pipe", liveoff::ClassifyWait(0, "pipe:[123]", false) == "read-pipe");
    chk("futex / futex_waitv = futex", liveoff::ClassifyWait(202, "", true) == "futex" && liveoff::ClassifyWait(449, "", true) == "futex");
    chk("poll on /dev/nvidia0 = gpu-wait", liveoff::ClassifyWait(7, "/dev/nvidia0", false) == "gpu-wait");
    chk("clock_nanosleep = sleep, sched_yield = yield", liveoff::ClassifyWait(230, "", true) == "sleep" && liveoff::ClassifyWait(24, "", true) == "yield");

    // a canned Unix stack: 0x300 bytes of native frames, then a Wine syscall_frame whose rip is in a fake PE module
    std::vector<uint64_t> stk(0x400 / 8 + 40, 0x1111);
    const uint64_t SP = 0x7f0000001000ull, PEB = 0x140000000ull;
    size_t fb = 0x300 / 8;                               // frame base index
    for (int i = 0; i < 14; ++i) stk[fb + i] = 0xA000 + i;   // rax..r15
    stk[fb + 14] = PEB + 0x1234;  stk[fb + 15] = 0x33; stk[fb + 16] = 0x246; stk[fb + 17] = 0x5000000; stk[fb + 18] = 0x2b; stk[fb + 19] = 0xBBBB;
    std::vector<liveunwind::ModuleRange> mods = { { "game.exe", PEB, PEB + 0x100000 } };
    auto rd = [&](uint64_t a, void* b, size_t n) -> size_t {
        if (a < SP || a >= SP + stk.size() * 8) return 0;
        size_t off = (size_t)(a - SP), have = stk.size() * 8 - off, k = n < have ? n : have;
        memcpy(b, (const char*)stk.data() + off, k); return k;
    };
    uint64_t regs[16] = {0}, rip = 0;
    bool found = liveunwind::WineSyscallFrame(rd, SP, mods, regs, rip, 32768);
    chk("Wine syscall frame recovered: rip/rsp/rbp/rbx/r15", found && rip == PEB + 0x1234 && regs[4] == 0x5000000 && regs[5] == 0xBBBB && regs[3] == 0xA001 && regs[15] == 0xA00D);
    std::vector<liveunwind::ModuleRange> none;
    chk("no frame when rip is outside every PE module", !liveunwind::WineSyscallFrame(rd, SP, none, regs, rip, 32768));

    // native symbol of a function in this executable (needs the binary's .symtab; skipped when stripped)
    profsym::Resolver r; r.natives = profsym::NativeMods((int)getpid());
    uint64_t me = (uint64_t)(uintptr_t)&liveoff::ClassifyWait;
    auto fs = r.label(me + 3, 0, "");
    const profsym::ElfSyms& es = profsym::ElfOf("/proc/self/exe");
    if (!es.fn.empty()) chk("native label of this binary's ClassifyWait (ELF .symtab)", fs.label.find("ClassifyWait") != std::string::npos && fs.func == me);
    else rep += "  [skip] native label (binary has no symbols)\n";
    return fail == 0;
}

}  // namespace

int Profile(const std::vector<std::string>& args) {
    ProfOpts opt;
    bool selftest = false;
    std::vector<std::string> pos, launchCmd;
    for (size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        auto next = [&](const char* name) -> std::string {
            if (i + 1 >= args.size()) { fprintf(stderr, "profile: %s needs a value\n", name); return ""; }
            return args[++i];
        };
        if (a == "--launch") { for (++i; i < args.size(); ++i) launchCmd.push_back(args[i]); break; }  // rest of the line is the command
        else if (a == "--selftest") selftest = true;
        else if (a == "--hz") opt.hz = atoi(next("--hz").c_str());
        else if (a == "--dur") opt.durSec = atof(next("--dur").c_str());
        else if (a == "--max-frames") opt.maxFrames = atoi(next("--max-frames").c_str());
        else if (a == "--no-off-cpu") opt.offCpu = false;
        else if (a == "--off-cpu") opt.offCpu = true;
        else if (a == "--min-percent") opt.minPercent = atof(next("--min-percent").c_str());
        else if (a == "--out") opt.out = next("--out");
        else if (a == "--event") opt.event = next("--event");
        else if (a == "--stack-bytes") opt.stackBytes = atoi(next("--stack-bytes").c_str());
        else if (a == "--off-hz") opt.offHz = atoi(next("--off-hz").c_str());
        else if (a == "--no-switches") opt.switches = false;
        else if (a == "--frame-fn") opt.frameFn = next("--frame-fn");
        else if (a == "--frame-thread") opt.frameThread = next("--frame-thread");
        else if (a == "--budget") opt.budget = (size_t)atol(next("--budget").c_str());
        else if (a == "--trace") opt.trace = true;
        else if (a == "--gate") opt.gate = true;
        else if (a == "--allow-env-diff") opt.allowEnvDiff = true;
        else if (a == "--min-delta") opt.gateMinDelta = atof(next("--min-delta").c_str());
        else if (a == "--z") opt.gateZ = atof(next("--z").c_str());
        else if (a == "--pdb") { std::string s = next("--pdb"); size_t eq = s.find('='); if (eq == std::string::npos) { fprintf(stderr, "profile: --pdb needs MODULE=file.pdb\n"); return 2; } opt.pdbMap.push_back({ s.substr(0, eq), s.substr(eq + 1) }); }
        else if (a == "--map") { std::string s = next("--map"); size_t eq = s.find('='); if (eq == std::string::npos) { fprintf(stderr, "profile: --map needs LOADED=KNOWN\n"); return 2; } opt.modAlias.push_back({ s.substr(0, eq), s.substr(eq + 1) }); }
        else if (a == "--engine") { std::string e = next("--engine"); if (e != "ptrace" && e != "perf" && e != "auto") { fprintf(stderr, "profile: --engine must be ptrace, perf, or auto\n"); return 2; } opt.engine = e; }
        else if (a == "--threads") { std::string list = next("--threads"); if (list != "all") { size_t p = 0; while (p < list.size()) { size_t c = list.find(',', p); std::string x = list.substr(p, c == std::string::npos ? std::string::npos : c - p); if (!x.empty()) opt.onlyTids.insert((pid_t)atoi(x.c_str())); if (c == std::string::npos) break; p = c + 1; } } }
        else if (!a.empty() && a[0] == '-') { fprintf(stderr, "profile: unknown option %s\n", a.c_str()); return 2; }
        else pos.push_back(a);
    }
    if (opt.budget < 200) opt.budget = 200;

    if (selftest) {
        std::string rep; bool ok = liveprof::SelfTest(rep);
        std::string rep2; bool ok2 = liveprof::AnalysisSelfTest(rep2);
        std::string rep3; bool ok3 = ProfLiveSelfTest(rep3);
        fputs(rep.c_str(), stdout);
        fputs("\nanalysis (threads, waits, chains, frames, report, diff, persistence):\n", stdout);
        fputs(rep2.c_str(), stdout);
        fputs("\nlive pieces (wait classification, Wine syscall frame, native symbols):\n", stdout);
        fputs(rep3.c_str(), stdout);
        bool all = ok && ok2 && ok3;
        fputs(all ? "\nALL PROFILE SELFTESTS PASSED\n" : "\nPROFILE SELFTEST FAILED\n", stdout);
        return all ? 0 : 1;
    }

    if (!pos.empty() && pos[0] == "report") {
        if (pos.size() < 2) { fprintf(stderr, "usage: reverseme profile report <session-dir> [--budget N] [--trace]\n"); return 2; }
        return ProfileReport(pos[1], opt);
    }
    if (!pos.empty() && pos[0] == "diff") {
        if (pos.size() < 3) { fprintf(stderr, "usage: reverseme profile diff <A[,A2..]> <B[,B2..]> [--budget N] [--gate [--min-delta CORE%%] [--z Z] [--allow-env-diff]]\n"); return 2; }
        return ProfileDiff(pos[1], pos[2], opt);
    }

    if (pos.empty()) { fprintf(stderr, "usage: reverseme profile <exe|pid> [--engine perf] [--dur S] [--frame-fn auto] [--out DIR]\n       reverseme profile <exe> [opts] --launch <command...>   (start the target ourselves; traceable under ptrace_scope=1)\n       reverseme profile report <session-dir>   (re-run the analyses on a stored capture)\n       reverseme profile diff <session-A> <session-B>\n       reverseme profile --selftest\n"); return 2; }
    if (opt.hz < 1) opt.hz = 1;
    if (opt.hz > 20000) opt.hz = 20000;
    opt.target = pos[0];

    // --launch: start the target ourselves so it is our descendant (traceable even under
    // ptrace_scope=1, where an already-running non-child process cannot be seized).
    pid_t launched = 0;
    if (!launchCmd.empty()) {
        launched = fork();
        if (launched == 0) {
            setpgid(0, 0);   // own process group: Ctrl-C to the profiler does not kill the target
            int dn = open("/dev/null", O_RDWR);   // don't inherit our stdio (its fds would keep a pipe open past our exit)
            if (dn >= 0) { dup2(dn, 0); dup2(dn, 1); dup2(dn, 2); if (dn > 2) close(dn); }
            std::vector<char*> av; for (auto& s : launchCmd) av.push_back(const_cast<char*>(s.c_str())); av.push_back(nullptr);
            execvp(av[0], av.data());
            _exit(127);
        }
        if (launched < 0) { perror("profile: fork"); return 2; }
        fprintf(stderr, "profile: launched '%s' (pid %d); waiting for %s to appear...\n", launchCmd[0].c_str(), (int)launched, opt.target.c_str());
    }

    int pid = 0;
    for (int tries = 0; ; ++tries) {
        int found = FindWinePid(opt.target);
        if (found > 0 && (!launched || ProfIsDescendant(found, (int)launched))) { pid = found; break; }
        if (!launched) { pid = found; break; }         // not launching: take whatever matched (a miss is final)
        int wst = 0; if (waitpid(launched, &wst, WNOHANG) == launched) { fprintf(stderr, "profile: launched process exited before %s appeared\n", opt.target.c_str()); return 2; }
        if (tries >= 200) { pid = found; break; }       // ~10 s: fall back to whatever matched
        struct timespec ts{ 0, 50 * 1000 * 1000 }; nanosleep(&ts, nullptr);
    }
    if (pid <= 0) { fprintf(stderr, "profile: no running process for '%s'\n", opt.target.c_str()); return 2; }
    if (!launched && AgentAlive()) fprintf(stderr, "profile: a live agent is attached to this session; if seize fails, run `reverseme detach` first.\n");

    auto mods = ProfModules(pid);   // per-image-base, SizeOfImage-tight (see ProfModules); not LiveModules
    if (mods.empty()) { fprintf(stderr, "profile: no PE modules mapped in pid %d\n", pid); return 2; }
    fprintf(stderr, "profile: %zu PE images detected\n", mods.size());
    std::vector<liveunwind::ModuleRange> mr; mr.reserve(mods.size());
    for (auto& m : mods) mr.push_back({ m.name, m.base, m.end });
    auto modOf = [&](uint64_t a) -> const ModuleInfo* { for (auto& m : mods) if (a >= m.base && a < m.end) return &m; return nullptr; };

    // The symbolizer (shared with the live-server): PE names from the name store / exports / an auto-found PDB,
    // content auto-match for a loader-renamed image, ELF symbols for Wine's Unix side and the driver.
    profsym::Resolver resolver;
    resolver.mods.reserve(mods.size());
    for (auto& m : mods) resolver.mods.push_back({ m.name, m.path, m.base, m.end });
    resolver.natives = profsym::NativeMods(pid);
    {
        std::map<std::string, std::string> aliasMap;
        for (auto& [loaded, known] : opt.modAlias) aliasMap[Lower(loaded)] = known;
        resolver.build(aliasMap, opt.pdbMap, [](const std::string& s) { fprintf(stderr, "profile: %s\n", s.c_str()); });
    }

    std::map<uint64_t, liveprof::FrameSym> symTab;
    std::map<uint64_t, std::pair<uint64_t, std::string>> pcInfo;   // pc -> (func start, module name)
    liveprof::SymFn sym = [&](uint64_t pc) -> liveprof::FrameSym {
        auto it = symTab.find(pc); return it != symTab.end() ? it->second : liveprof::FrameSym{};
    };
    liveprof::Profile prof(sym);
    std::vector<liveprof::Sample> rawSamples;           // collected fast; symbolized + folded after the loop
    const size_t kRawCap = 3000000;                     // ~ bound memory on very long/high-rate runs

    auto rd = [pid](uint64_t a, void* b, size_t n) { return ProfRead(pid, a, b, n); };
    auto nowNs = []() -> uint64_t { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000000000ull + t.tv_nsec; };

    std::string engine = (opt.engine == "auto") ? "ptrace" : opt.engine;
    {
      if (!liveperf::EventKnown(opt.event)) { fprintf(stderr, "profile: unknown --event '%s' (cpu-clock, cycles, instructions, cache-misses, branch-misses)\n", opt.event.c_str()); return 2; }
      if (opt.event != "cpu-clock" && engine != "perf") { fprintf(stderr, "profile: --event %s needs the perf engine; using --engine perf\n", opt.event.c_str()); engine = "perf"; }
      if (!opt.frameFn.empty() && engine != "perf") { fprintf(stderr, "profile: --frame-fn needs the perf engine (a HW breakpoint); using --engine perf\n"); engine = "perf"; } }

    // Frame marks: resolve --frame-fn to an address for a HW execute breakpoint.
    uint64_t bpAddr = 0; std::string frameFnShown;
    std::set<int> bpTids;
    if (!opt.frameFn.empty()) {
        std::vector<std::string> cands;
        if (opt.frameFn == "auto") cands = { "winevulkan.dll!vkQueuePresentKHR" };
        else cands = { opt.frameFn };
        std::string err;
        for (auto& c : cands) { if (resolver.resolveName(c, bpAddr, err)) { frameFnShown = c; break; } }
        if (!bpAddr) {
            fprintf(stderr, "profile: --frame-fn %s: %s%s\n", opt.frameFn.c_str(), err.c_str(),
                    opt.frameFn == "auto" ? " (auto = winevulkan.dll!vkQueuePresentKHR; for a non-Vulkan target pass --frame-fn MODULE!name)" : "");
            return 2;
        }
        if (!opt.frameThread.empty()) {
            bool isNum = opt.frameThread.find_first_not_of("0123456789") == std::string::npos;
            for (int t : liveoff::Tasks(pid)) if (isNum ? t == atoi(opt.frameThread.c_str()) : liveoff::ThreadName(pid, t).find(opt.frameThread) != std::string::npos) bpTids.insert(t);
            if (bpTids.empty()) { fprintf(stderr, "profile: --frame-thread %s matches no thread\n", opt.frameThread.c_str()); return 2; }
        }
        fprintf(stderr, "profile: frame marks = HW execute breakpoint at %s (0x%llx)%s\n", frameFnShown.c_str(), (unsigned long long)bpAddr,
                bpTids.empty() ? " on every thread" : (" on " + std::to_string(bpTids.size()) + " thread(s)").c_str());
    }

    // run hygiene + exact per-thread accounting: snapshots before and after the window
    auto schedA = ProfSchedSnap(pid);
    auto ticksA = ProfProcTicks();
    int wsPid = liveoff::FindWineserver(pid);
    ProfSnap wsA; if (wsPid > 0) wsA.ok = liveoff::Schedstat(wsPid, wsPid, wsA.run, wsA.runq, wsA.slices);
    uint64_t swapFreeA = ProfMeminfo("SwapFree"), memAvailA = ProfMeminfo("MemAvailable");
    const uint64_t capT0 = nowNs();

    uint64_t rounds = 0, dropped = 0;
    double sampleSec = 0;
    ProfPerfExtra ex;

    if (engine == "perf") {
        std::string perr;
        if (!ProfilePerfCollect(pid, opt, mr, bpAddr, bpTids, pcInfo, rawSamples, kRawCap, ex, rounds, dropped, sampleSec, perr)) {
            fprintf(stderr, "profile: perf engine failed: %s\n(try --engine ptrace)\n", perr.c_str());
            return 2;
        }
    } else {
        // ---- engine A: ptrace timer-sampler. Seize every task thread (no TRACECLONE: we rescan the
        // task dir each round instead, which keeps the per-sample waitpid free of clone-event noise).
        std::set<pid_t> seized;
        auto seizeAll = [&]() {
            std::string td = "/proc/" + std::to_string(pid) + "/task";
            DIR* d = opendir(td.c_str()); if (!d) return;
            dirent* e;
            while ((e = readdir(d))) {
                if (e->d_name[0] == '.') continue;
                pid_t t = (pid_t)atoi(e->d_name); if (!t) continue;
                if (!opt.onlyTids.empty() && !opt.onlyTids.count(t)) continue;
                if (seized.count(t)) continue;
                if (ptrace(PTRACE_SEIZE, t, 0, 0) == 0) seized.insert(t);
            }
            closedir(d);
        };
        seizeAll();
        if (seized.empty()) { fprintf(stderr, "profile: could not seize any thread of pid %d (another tracer attached? run `reverseme detach`, or check ptrace_scope)\n", pid); return 2; }

        g_profStop = 0;
        struct sigaction sa{}, old{}; sa.sa_handler = ProfOnSigint; sigaction(SIGINT, &sa, &old);
        const long intervalNs = 1000000000L / opt.hz;
        const uint64_t t0 = nowNs();
        liveunwind::WalkCache* wc = liveunwind::WalkCacheNew();   // .pdata once, not per sample
        fprintf(stderr, "profile: pid %d, %zu threads, %d Hz%s%s — Ctrl-C to stop\n", pid, seized.size(), opt.hz,
                opt.offCpu ? ", on+off-CPU" : ", on-CPU only", opt.durSec > 0 ? "" : " (no duration limit)");

        while (!g_profStop) {
            if (opt.durSec > 0 && (nowNs() - t0) >= (uint64_t)(opt.durSec * 1e9)) break;
            uint64_t roundStart = nowNs();
            if ((rounds % 64) == 0) seizeAll();   // pick up threads created since we started
            ++rounds;

            std::vector<pid_t> dead;
            for (pid_t tid : seized) {
                char rs = ProfRunState(pid, tid);
                if (rs == '?') { continue; }
                bool off = opt.offCpu && rs != 'R';
                std::string wait = off ? ProfWaitReason(pid, tid) : "";

                if (ptrace(PTRACE_INTERRUPT, tid, 0, 0) != 0) { dead.push_back(tid); continue; }
                int st = 0;
                if (waitpid(tid, &st, __WALL) < 0) { dead.push_back(tid); continue; }
                if (WIFEXITED(st) || WIFSIGNALED(st)) { dead.push_back(tid); continue; }
                if (!WIFSTOPPED(st)) continue;

                user_regs_struct u{};
                if (ptrace(PTRACE_GETREGS, tid, 0, &u) == 0) {
                    uint64_t regs[16]; ProfRegs(u, regs);
                    uint64_t rip = u.rip;
                    // Off-CPU in a Linux syscall: rip is Wine's Unix side, not the program. Wine keeps
                    // the program's registers in the thread's syscall frame near TEB(gs)+0x2F0 as a
                    // machine frame (cs 0x33, ss 0x2b); recover rip/rsp and unwind the program from there.
                    if (!modOf(rip) && u.gs_base) {
                        uint64_t gs = u.gs_base, sb = 0, sl = 0;
                        ProfRead(pid, gs + 8, &sb, 8); ProfRead(pid, gs + 16, &sl, 8);
                        uint64_t wrip = 0, wrsp = 0;
                        for (uint64_t off2 = 0x2F0; off2 < 0x400 && !wrip && sb > sl; off2 += 8) {
                            uint64_t pf = 0; if (ProfRead(pid, gs + off2, &pf, 8) != 8 || pf < 0x10000) continue;
                            uint64_t fr[64]; size_t got = ProfRead(pid, pf, fr, sizeof fr) / 8;
                            for (size_t k = 0; k + 4 < got; ++k)
                                if (fr[k + 1] == 0x33 && fr[k + 4] == 0x2B && (fr[k + 2] & 2) && fr[k + 3] >= sl && fr[k + 3] < sb && modOf(fr[k])) { wrip = fr[k]; wrsp = fr[k + 3]; break; }
                        }
                        if (wrip) { regs[4] = wrsp; rip = wrip; }
                    }
                    auto frames = liveunwind::Walk(regs, rip, mr, rd, opt.maxFrames, wc);
                    if (!frames.empty()) {
                        liveprof::Sample s;
                        s.tid = (int)tid; s.t_ns = nowNs();
                        s.state = off ? liveprof::State::OffCpu : liveprof::State::OnCpu;
                        s.wait = wait;
                        s.pcs.reserve(frames.size());
                        for (auto& f : frames) {
                            if (!pcInfo.count(f.pc)) pcInfo[f.pc] = { f.func, f.module };   // cheap; symbolized later
                            s.pcs.push_back(f.pc);
                        }
                        if (rawSamples.size() < kRawCap) rawSamples.push_back(std::move(s)); else ++dropped;
                    } else ++dropped;
                }
                int sig = 0;
                if (WIFSTOPPED(st) && !IsInterruptStop(st)) { int s2 = WSTOPSIG(st); if (s2 != SIGTRAP) sig = s2; }
                ptrace(PTRACE_CONT, tid, 0, (void*)(long)sig);
            }
            for (pid_t t : dead) seized.erase(t);
            if (seized.empty()) { fprintf(stderr, "profile: target exited\n"); break; }

            long elapsed = (long)(nowNs() - roundStart);
            if (elapsed < intervalNs) { struct timespec ts2{ 0, intervalNs - elapsed }; nanosleep(&ts2, nullptr); }
        }

        sampleSec = (nowNs() - t0) / 1e9;   // the sampling window (excludes the symbolize pass below)
        liveunwind::WalkCacheFree(wc);
        sigaction(SIGINT, &old, nullptr);
        for (pid_t tid : seized) ptrace(PTRACE_DETACH, tid, 0, 0);   // no int3 was set: target is pristine
    }
    const uint64_t capT1 = nowNs();
    auto schedB = ProfSchedSnap(pid);
    auto ticksB = ProfProcTicks();
    ProfSnap wsB; if (wsPid > 0) wsB.ok = liveoff::Schedstat(wsPid, wsPid, wsB.run, wsB.runq, wsB.slices);
    uint64_t swapFreeB = ProfMeminfo("SwapFree"), memAvailB = ProfMeminfo("MemAvailable");

    // Session directory.
    std::string dir = opt.out;
    if (dir.empty()) {
        char ts[32]; time_t now = time(nullptr); struct tm tmv{}; localtime_r(&now, &tmv);
        strftime(ts, sizeof ts, "%Y%m%d-%H%M%S", &tmv);
        dir = "./reverseme-profile-" + std::string(ts);
    }
    if (!ProfMkdirs(dir)) { fprintf(stderr, "profile: could not create output dir %s\n", dir.c_str()); return 2; }

    // Symbolize once (outside the sampling window), then fold every raw sample into the call tree.
    for (auto& [pc, fi] : pcInfo) symTab[pc] = resolver.label(pc, fi.first, fi.second);

    // The capture the analyses run on: symbolized samples + per-thread facts + the perf extras.
    liveprof::Capture cap;
    std::string targetMod = opt.target;
    for (auto& m : mods) if (Lower(m.name) == Lower(opt.target)) { targetMod = m.name; break; }
    cap.target = targetMod; cap.engine = engine; cap.event = engine == "perf" ? opt.event : "cpu-clock";
    cap.hz = opt.hz; cap.offHz = (engine == "perf" && opt.offCpu) ? opt.offHz : 0;
    cap.t0 = ex.t0 ? ex.t0 : capT0; cap.t1 = ex.t1 ? ex.t1 : capT1;
    cap.windowSec = sampleSec > 0 ? sampleSec : (double)(cap.t1 - cap.t0) / 1e9;
    cap.dropped = dropped;
    cap.switches = std::move(ex.switches);
    cap.marks = std::move(ex.marks);
    cap.frameFn = frameFnShown;
    { char t[256]; snprintf(t, sizeof t, "reverseme profile %s (pid %d, %d Hz, %.1f s%s)", targetMod.c_str(), pid, opt.hz, cap.windowSec,
        engine == "perf" ? (", perf:" + opt.event).c_str() : ", ptrace"); cap.title = t; }
    if (wsA.ok && wsB.ok && cap.windowSec > 0) cap.wineserverCpu = (double)(wsB.run - wsA.run) / (cap.windowSec * 1e9);

    std::set<int> tids;
    for (auto& s : rawSamples) tids.insert(s.tid);
    for (auto& [t, s] : schedB) tids.insert(t);
    for (int t : ex.seenTids) tids.insert(t);
    for (int tid : tids) {
        liveprof::ThreadInfo ti; ti.tid = tid;
        auto nm = ex.names.find(tid);
        ti.name = nm != ex.names.end() && !nm->second.empty() ? nm->second : liveoff::ThreadName(pid, tid);
        auto b = schedB.find(tid);
        if (b != schedB.end() && b->second.ok) {
            auto a = schedA.find(tid);
            ProfSnap base = (a != schedA.end() && a->second.ok) ? a->second : ProfSnap{};   // born during the window: from 0
            ti.runNs = b->second.run - std::min(b->second.run, base.run);
            ti.runqNs = b->second.runq - std::min(b->second.runq, base.runq);
            ti.slices = b->second.slices - std::min(b->second.slices, base.slices);
            ti.sched = true;
        }
        ProfNiceCpus(pid, tid, ti.nice, ti.cpus);
        cap.threads[tid] = ti;
    }
    for (auto& s : rawSamples) {
        liveprof::LSample x;
        x.tid = s.tid; x.t_ns = s.t_ns; x.off = s.state == liveprof::State::OffCpu; x.w = s.w ? s.w : 1; x.wait = s.wait;
        for (auto& [k, v] : s.ctx) {
            if (k == "obj") x.obj = v;
            else if (k == "ownerWine") {   // a holder never seen waiting has no known Linux tid: keep its Wine id (negative)
                uint32_t wt = (uint32_t)strtoul(v.c_str(), nullptr, 10);
                auto it = ex.wineToLinux.find(wt); x.owner = it != ex.wineToLinux.end() ? it->second : -(int)wt;
            }
        }
        x.stack.reserve(s.pcs.size());
        for (uint64_t pc : s.pcs) { auto it = symTab.find(pc); if (it != symTab.end()) x.stack.push_back(it->second.label); else { char b[32]; snprintf(b, sizeof b, "0x%llx", (unsigned long long)pc); x.stack.push_back(b); } }
        cap.samples.push_back(std::move(x));
        prof.add(s);
    }

    // run hygiene
    cap.env = ProfBuildTags(pid, mods);
    {
        std::vector<std::pair<double, std::string>> hogs;
        long hzTick = sysconf(_SC_CLK_TCK); if (hzTick <= 0) hzTick = 100;
        for (auto& [p, v] : ticksB) {
            if (p == pid || p == wsPid || p == (int)getpid()) continue;
            auto a = ticksA.find(p); if (a == ticksA.end()) continue;
            double core = (double)(v.first - a->second.first) / (double)hzTick / std::max(0.1, cap.windowSec);
            if (core >= 0.5) hogs.push_back({ core, v.second + "(" + std::to_string(p) + ")" });
        }
        std::sort(hogs.rbegin(), hogs.rend());
        for (size_t i = 0; i < hogs.size() && i < 4; ++i) { char b[256]; snprintf(b, sizeof b, "warn: another process used %.0f%% of a core during the window: %s", 100 * hogs[i].first, hogs[i].second.c_str()); cap.env.push_back(b); }
        if (swapFreeA > swapFreeB + 256 * 1024) { char b[160]; snprintf(b, sizeof b, "warn: swap grew %.0f MB during the window (memory pressure)", (double)(swapFreeA - swapFreeB) / 1024); cap.env.push_back(b); }
        if (memAvailB && memAvailB < 2ull * 1024 * 1024) { char b[160]; snprintf(b, sizeof b, "warn: MemAvailable %.1f GB (was %.1f GB): memory pressure may distort timing", memAvailB / 1048576.0, memAvailA / 1048576.0); cap.env.push_back(b); }
        if (engine == "perf" && ex.offUnreadable) cap.env.push_back("warn: /proc/<tid>/syscall unreadable (ptrace_scope): off-CPU waits have no stacks or objects");
        if (dropped && rounds && dropped * 10 > rounds) { char b[160]; snprintf(b, sizeof b, "warn: %llu samples dropped (%.0f%%): lower --hz or --stack-bytes", (unsigned long long)dropped, 100.0 * dropped / (double)(rounds + dropped)); cap.env.push_back(b); }
    }

    std::string serr;
    if (!liveprof::SaveCapture(cap, dir, serr)) fprintf(stderr, "profile: %s\n", serr.c_str());

    liveprof::Options o;
    o.minPercent = opt.minPercent;
    o.title = cap.title;
    auto writeFile = [&](const std::string& name, const std::string& body) {
        FILE* f = fopen((dir + "/" + name).c_str(), "w"); if (f) { fputs(body.c_str(), f); fclose(f); }
    };
    liveprof::ReportOptions ro; ro.budgetTokens = opt.budget;
    std::string sum = liveprof::Summary(cap, ro);
    writeFile("summary.txt", sum);
    writeFile("top.txt", prof.topText(o));
    writeFile("collapsed.txt", prof.collapsed(true));
    writeFile("flame.svg", prof.flameSvg(o));
    writeFile("threads.txt", liveprof::ThreadsText(cap));
    writeFile("waits.txt", liveprof::WaitsText(cap));
    if (!cap.marks.empty()) writeFile("frames.txt", liveprof::FramesText(cap));
    if (opt.trace) writeFile("trace.json", liveprof::ChromeTrace(cap));
    {
        char rj[900];
        snprintf(rj, sizeof rj, "{\"engine\":\"%s\",\"event\":\"%s\",\"hz\":%d,\"off_hz\":%d,\"pid\":%d,\"module\":\"%s\",\"off_cpu\":%s,"
                 "\"samples\":%llu,\"on_cpu\":%llu,\"off_cpu_samples\":%llu,\"rounds\":%llu,\"dropped\":%llu,\"switches\":%zu,\"frame_marks\":%zu,"
                 "\"off_polls\":%llu,\"off_walked\":%llu,\"off_reused\":%llu,\"off_raced\":%llu}\n",
                 engine.c_str(), ProfJsonEsc(cap.event).c_str(), opt.hz, cap.offHz, pid, ProfJsonEsc(targetMod).c_str(), (engine == "perf" ? opt.offCpu : opt.offCpu) ? "true" : "false",
                 (unsigned long long)prof.samples(), (unsigned long long)prof.samplesOn(),
                 (unsigned long long)prof.samplesOff(), (unsigned long long)rounds, (unsigned long long)dropped, cap.switches.size(), cap.marks.size(),
                 (unsigned long long)ex.offPasses, (unsigned long long)ex.offWalked, (unsigned long long)ex.offReused, (unsigned long long)ex.offRaced);
        writeFile("run.json", rj);
    }

    fputs(sum.c_str(), stdout);
    if (prof.samples() == 0) fprintf(stderr, "\nprofile: 0 samples captured (did the target run? try a higher --dur)\n");
    printf("\nsession: %s  (summary.txt threads.txt waits.txt%s top.txt collapsed.txt flame.svg samples.jsonl%s)\n", dir.c_str(),
           cap.marks.empty() ? "" : " frames.txt", opt.trace ? " trace.json" : "");
    if (launched) fprintf(stderr, "profile: the launched target (pid %d) is left running.\n", pid);
    return 0;
}

namespace {

bool ProfilePerfCollect(int pid, const ProfOpts& opt,
    const std::vector<liveunwind::ModuleRange>& mr, uint64_t bpAddr, const std::set<int>& bpTids,
    std::map<uint64_t, std::pair<uint64_t, std::string>>& pcInfo,
    std::vector<liveprof::Sample>& rawSamples, size_t cap, ProfPerfExtra& ex,
    uint64_t& nrecs, uint64_t& dropped, double& sampleSec, std::string& err) {

    liveperf::Options po;
    po.hz = opt.hz; po.stackBytes = opt.stackBytes; po.maxFrames = opt.maxFrames; po.event = opt.event;
    for (pid_t t : opt.onlyTids) po.onlyTids.insert((int)t);
    po.switches = opt.switches;
    po.bpAddr = bpAddr; po.bpTids = bpTids;
    int offHz = opt.offCpu ? std::max(1, std::min(opt.offHz, opt.hz)) : 0;
    uint32_t offW = offHz ? (uint32_t)std::max(1, (int)std::lround((double)opt.hz / offHz)) : 1;
    po.tickHz = offHz ? (double)opt.hz / offW : 0;   // so every off-CPU sample weighs exactly offW on-CPU periods
    auto rd = [pid](uint64_t a, void* b, size_t n) { return ProfRead(pid, a, b, n); };

    liveoff::Poller poller(pid, mr, rd, opt.maxFrames);
    std::vector<liveoff::OffSample> offBuf;

    g_profStop = 0;
    struct sigaction sa{}, old{}; sa.sa_handler = ProfOnSigint; sigaction(SIGINT, &sa, &old);
    auto nowNs = []() -> uint64_t { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000000000ull + t.tv_nsec; };
    fprintf(stderr, "profile: pid %d, %d Hz, perf engine [%s] (.pdata unwind over %d-byte stack)%s%s%s — Ctrl-C to stop\n",
            pid, opt.hz, opt.event.c_str(), opt.stackBytes > 0 ? opt.stackBytes : 16384,
            offHz ? (", off-CPU poll " + std::to_string((int)po.tickHz) + " Hz (no ptrace stop)").c_str() : ", on-CPU only",
            opt.switches ? ", context switches" : "", opt.durSec > 0 ? "" : " (no duration limit)");
    liveperf::Callbacks cb;
    cb.onStack = [&](int tid, uint64_t tm, const std::vector<liveunwind::Frame>& frames) {
        liveprof::Sample s; s.tid = tid; s.t_ns = tm; s.state = liveprof::State::OnCpu;
        s.pcs.reserve(frames.size());
        for (auto& f : frames) { if (!pcInfo.count(f.pc)) pcInfo[f.pc] = { f.func, f.module }; s.pcs.push_back(f.pc); }
        if (rawSamples.size() < cap) rawSamples.push_back(std::move(s)); else ++dropped;
    };
    if (opt.switches) cb.onSwitch = [&](int tid, uint64_t t, bool out, bool pre) {
        if (ex.switches.size() < 8000000) ex.switches.push_back({ tid, t, (uint8_t)(out ? (pre ? 2 : 1) : 0) });
    };
    if (bpAddr) cb.onMark = [&](int tid, uint64_t t) { ex.marks.push_back({ tid, t }); };
    cb.onNewThread = [&](int tid) { ex.seenTids.insert(tid); };
    if (offHz) cb.onTick = [&](uint64_t now) {
        offBuf.clear();
        poller.poll(now, offBuf);
        for (auto& o : offBuf) {
            if (!opt.onlyTids.empty() && !opt.onlyTids.count((pid_t)o.tid)) continue;
            liveprof::Sample s; s.tid = o.tid; s.t_ns = o.t_ns; s.state = liveprof::State::OffCpu; s.wait = o.wait; s.w = offW;
            if (o.state == 'D') s.wait += "(D)";
            if (!o.obj.empty()) s.ctx.push_back({ "obj", o.obj });
            if (o.ownerWine) s.ctx.push_back({ "ownerWine", std::to_string(o.ownerWine) });
            for (auto& f : o.frames) { if (!pcInfo.count(f.pc)) pcInfo[f.pc] = { f.func, f.module }; s.pcs.push_back(f.pc); }
            if (rawSamples.size() < cap) rawSamples.push_back(std::move(s)); else ++dropped;
        }
    };
    ex.t0 = nowNs();
    bool ok = liveperf::RunEx(pid, po, mr, rd, &g_profStop, opt.durSec, cb, nrecs, dropped, err);
    ex.t1 = nowNs();
    sampleSec = (ex.t1 - ex.t0) / 1e9;
    sigaction(SIGINT, &old, nullptr);
    ex.wineToLinux = poller.wineToLinux;
    ex.names = poller.names;
    ex.offPasses = poller.passes; ex.offWalked = poller.walked; ex.offReused = poller.reused; ex.offRaced = poller.raced;
    ex.offUnreadable = !poller.syscallReadable;
    return ok;
}

}  // namespace

} // namespace live

namespace live {

std::vector<ModuleInfo> Modules(int pid) {
    std::vector<ModuleInfo> out;
    for (auto& m : LiveModules(pid)) out.push_back({ m.name, m.path, m.base, m.end });
    return out;
}
bool ReadMemory(int pid, uint64_t addr, void* dst, size_t n) { return MemReadExact(pid, addr, dst, n); }
bool WriteMemory(int pid, uint64_t addr, const void* src, size_t n) {
    return MemWrite(pid, addr, (const uint8_t*)src, n) == (ssize_t)n;
}
bool CurrentSession(int& pid, std::string& exe, std::string& sock) { return ReadSession(pid, exe, sock); }
bool AgentAlive() { return AgentPid() != 0; }
int AgentPid() {
    std::string r;
    if (!AgentSend("PING", r) || r.rfind("OK", 0) != 0) return 0;
    size_t p = r.find(" agent=");
    return p == std::string::npos ? -1 : atoi(r.c_str() + p + 7);
}

int RestoreJournal(int pid, bool quiet) {
    std::string p = SessionDir() + "/patches-" + std::to_string(pid) + ".txt";
    FILE* f = fopen(p.c_str(), "r");
    if (!f) return 0;
    int restored = 0, skipped = 0; char line[128];
    while (fgets(line, sizeof line, f)) {
        unsigned long long a = 0; unsigned b = 0;
        if (sscanf(line, "%llx %x", &a, &b) != 2) continue;
        uint8_t cur = 0;
        if (!MemReadExact(pid, a, &cur, 1)) { ++skipped; continue; }
        if (cur != 0xCC) continue;                    // already restored / rewritten
        uint8_t ob = (uint8_t)b;
        if (MemWrite(pid, a, &ob, 1) == 1) ++restored; else ++skipped;
    }
    fclose(f);
    if (kill(pid, 0) != 0 || skipped == 0) unlink(p.c_str());
    if (!quiet && (restored || skipped))
        fprintf(stderr, "[live] restored %d byte(s) a previous agent left patched (journal %s)%s\n", restored, p.c_str(),
                skipped ? "; some could not be written" : "");
    return restored;
}

} // namespace live
