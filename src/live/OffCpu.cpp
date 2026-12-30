// live/OffCpu.cpp -- see OffCpu.h.
#include "live/OffCpu.h"

// Off-CPU polling is built on /proc, pidfd and perf: Linux-only. On Windows this
// TU is empty (nothing here is referenced by any Windows-built translation unit).
#ifndef _WIN32

#include <algorithm>
#include <cstdio>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_pidfd_getfd
#define SYS_pidfd_getfd 438
#endif

namespace liveoff {
namespace {

// The ntsync UAPI (linux/ntsync.h), restated so the build does not depend on new kernel headers.
struct NtWaitArgs { uint64_t timeout, objs; uint32_t count, index, flags, owner, alert, pad; };
struct NtPair { uint32_t a, b; };
constexpr unsigned long IocR(unsigned nr, unsigned sz)  { return (2ul << 30) | ((unsigned long)sz << 16) | ('N' << 8) | nr; }
constexpr unsigned long IocWR(unsigned nr, unsigned sz) { return (3ul << 30) | ((unsigned long)sz << 16) | ('N' << 8) | nr; }
constexpr unsigned long kWaitAny = IocWR(0x82, sizeof(NtWaitArgs));
constexpr unsigned long kWaitAll = IocWR(0x83, sizeof(NtWaitArgs));
constexpr unsigned long kSemRead = IocR(0x8b, 8), kMutexRead = IocR(0x8c, 8), kEventRead = IocR(0x8d, 8);

std::string ReadSmall(const std::string& path) {
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC); if (fd < 0) return "";
    char buf[512]; ssize_t n = read(fd, buf, sizeof buf - 1); close(fd);
    if (n <= 0) return "";
    return std::string(buf, (size_t)n);
}
char StateOf(int pid, int tid) {
    std::string s = ReadSmall("/proc/" + std::to_string(pid) + "/task/" + std::to_string(tid) + "/stat");
    size_t rp = s.rfind(')'); if (rp == std::string::npos || rp + 2 >= s.size()) return '?';
    return s[rp + 2];
}
bool Starts(const std::string& s, const char* p) { return s.rfind(p, 0) == 0; }

}  // namespace

std::string ClassifyWait(long nr, const std::string& t, bool inNtCall) {
    bool gpu = Starts(t, "/dev/nvidia") || Starts(t, "/dev/dri") || Starts(t, "/dev/kfd");
    bool pipe = Starts(t, "pipe:");
    switch (nr) {
        case 202: case 449: return "futex";                          // futex / futex_waitv (locks, condvars, WaitOnAddress, fsync)
        case 16:                                                      // ioctl
            if (Starts(t, "/dev/ntsync")) return "ntsync";
            if (gpu) return "gpu-ioctl";
            return "ioctl";
        case 0: case 17: case 19:                                     // read / pread / readv
            if (pipe && inNtCall) return "wineserver";
            if (Starts(t, "socket:")) return "recv";
            return pipe ? "read-pipe" : "read";
        case 45: case 47: return (inNtCall && Starts(t, "socket:")) ? "wineserver" : "recv";
        case 1: case 18: case 20: return (pipe && inNtCall) ? "wineserver" : "write";
        case 44: case 46: return "send";
        case 7: case 23: case 271:                                    // poll / select / ppoll
            if (gpu) return "gpu-wait";
            if (pipe && inNtCall) return "wineserver";
            return "poll";
        case 232: case 281: case 441: return "epoll";
        case 35: case 230: case 219: return "sleep";
        case 43: case 288: return "accept";
        case 61: case 247: return "wait";
        case 34: return "pause";
        case 24: return "yield";
        case -1: return "kernel";                                     // blocked outside a syscall (page fault, ...)
        default: { char b[32]; snprintf(b, sizeof b, "syscall:%ld", nr); return b; }
    }
}

std::vector<int> Tasks(int pid) {
    std::vector<int> out;
    std::string td = "/proc/" + std::to_string(pid) + "/task";
    DIR* d = opendir(td.c_str()); if (!d) return out;
    while (dirent* e = readdir(d)) { if (e->d_name[0] == '.') continue; int t = atoi(e->d_name); if (t) out.push_back(t); }
    closedir(d);
    std::sort(out.begin(), out.end());
    return out;
}
std::string ThreadName(int pid, int tid) {
    std::string s = ReadSmall("/proc/" + std::to_string(pid) + "/task/" + std::to_string(tid) + "/comm");
    while (!s.empty() && (s.back() == '\n' || s.back() == ' ')) s.pop_back();
    return s;
}
bool Schedstat(int pid, int tid, uint64_t& runNs, uint64_t& runqNs, uint64_t& slices) {
    std::string s = ReadSmall("/proc/" + std::to_string(pid) + "/task/" + std::to_string(tid) + "/schedstat");
    unsigned long long a = 0, b = 0, c = 0;
    if (sscanf(s.c_str(), "%llu %llu %llu", &a, &b, &c) != 3) return false;
    runNs = a; runqNs = b; slices = c; return true;
}
int FindWineserver(int pid) {
    // wineserver chdirs to <tmp>/.wine-<uid>/server-<dev>-<ino> of the prefix; match it to the target's WINEPREFIX.
    std::string want;
    {
        std::string env;
        int fd = open(("/proc/" + std::to_string(pid) + "/environ").c_str(), O_RDONLY | O_CLOEXEC);
        if (fd >= 0) { char b[65536]; ssize_t n; while ((n = read(fd, b, sizeof b)) > 0) env.append(b, (size_t)n); close(fd); }
        for (size_t p = 0; p < env.size(); ) {
            size_t e = env.find('\0', p); if (e == std::string::npos) e = env.size();
            if (env.compare(p, 11, "WINEPREFIX=") == 0) {
                struct stat st{}; std::string pfx = env.substr(p + 11, e - p - 11);
                if (::stat(pfx.c_str(), &st) == 0) { char b[96]; snprintf(b, sizeof b, "server-%llx-%llx", (unsigned long long)st.st_dev, (unsigned long long)st.st_ino); want = b; }
                break;
            }
            p = e + 1;
        }
    }
    std::vector<int> cands;
    DIR* d = opendir("/proc"); if (!d) return 0;
    while (dirent* e = readdir(d)) {
        int p = atoi(e->d_name); if (p <= 0) continue;
        std::string c = ReadSmall("/proc/" + std::to_string(p) + "/comm");
        if (!Starts(c, "wineserver")) continue;
        cands.push_back(p);
        if (!want.empty()) {
            char lnk[1024]; ssize_t n = readlink(("/proc/" + std::to_string(p) + "/cwd").c_str(), lnk, sizeof lnk - 1);
            if (n > 0) { lnk[n] = 0; std::string cwd = lnk; if (cwd.size() >= want.size() && cwd.compare(cwd.size() - want.size(), want.size(), want) == 0) { closedir(d); return p; } }
        }
    }
    closedir(d);
    return cands.size() == 1 ? cands[0] : 0;
}

Poller::Poller(int pid, std::vector<liveunwind::ModuleRange> mods, liveunwind::ReadFn read, int maxFrames)
    : pid_(pid), mods_(std::move(mods)), read_(std::move(read)), maxFrames_(maxFrames) {
    wc_ = liveunwind::WalkCacheNew();
    pidfd_ = (int)syscall(SYS_pidfd_open, pid, 0);
}
Poller::~Poller() {
    liveunwind::WalkCacheFree(wc_);
    if (pidfd_ >= 0) close(pidfd_);
}

std::string Poller::fdTarget(int fd, uint64_t now) {
    auto it = fdCache_.find(fd);
    if (it != fdCache_.end() && now - it->second.first < 2000000000ull) return it->second.second;
    char lnk[512]; ssize_t n = readlink(("/proc/" + std::to_string(pid_) + "/fd/" + std::to_string(fd)).c_str(), lnk, sizeof lnk - 1);
    std::string t = n > 0 ? std::string(lnk, (size_t)n) : std::string();
    fdCache_[fd] = { now, t };
    return t;
}

// Type + state of one of the target's ntsync object fds, read through a pidfd_getfd duplicate (read-only ioctls).
std::string Poller::ntsyncObj(int fd, uint32_t& mutexOwner) {
    char b[64];
    if (pidfd_ < 0) { snprintf(b, sizeof b, "obj#%d", fd); return b; }
    int my = (int)syscall(SYS_pidfd_getfd, pidfd_, fd, 0);
    if (my < 0) { snprintf(b, sizeof b, "obj#%d", fd); return b; }
    NtPair v{};
    std::string out;
    if (ioctl(my, kMutexRead, &v) == 0 || errno == EOWNERDEAD) { mutexOwner = v.a; snprintf(b, sizeof b, "mutex#%d", fd); out = b; }
    else if (ioctl(my, kEventRead, &v) == 0) { snprintf(b, sizeof b, "%s#%d", v.a ? "mevent" : "event", fd); out = b; }
    else if (ioctl(my, kSemRead, &v) == 0) { snprintf(b, sizeof b, "sem#%d", fd); out = b; }
    else { snprintf(b, sizeof b, "obj#%d", fd); out = b; }
    close(my);
    return out;
}

void Poller::describeNtsync(const uint64_t args[6], OffSample& s) {
    unsigned long cmd = (unsigned long)args[1];
    if (cmd != kWaitAny && cmd != kWaitAll) { s.obj = "ntsync:ioctl"; return; }
    NtWaitArgs w{};
    if (read_(args[2], &w, sizeof w) != sizeof w) { s.obj = "ntsync:?"; return; }
    s.selfWine = w.owner;
    uint32_t n = std::min<uint32_t>(w.count, 64);
    std::vector<uint32_t> fds(n);
    if (n && read_(w.objs, fds.data(), n * 4) != n * 4) n = 0;
    std::vector<std::string> parts;
    for (uint32_t i = 0; i < n && i < 4; ++i) {
        uint32_t own = 0;
        parts.push_back(ntsyncObj((int)fds[i], own));
        if (own && !s.ownerWine) s.ownerWine = own;
    }
    std::sort(parts.begin(), parts.end());
    std::string o = "ntsync:";
    if (n == 1) o += parts[0];
    else {
        o += (cmd == kWaitAll ? "all[" : "any[");
        for (size_t i = 0; i < parts.size(); ++i) { if (i) o += ','; o += parts[i]; }
        if (n > 4) o += ",+" + std::to_string(n - 4);
        o += "]";
    }
    if (cmd == kWaitAll) s.wait = "ntsync-all";
    s.obj = o;
}

void Poller::poll(uint64_t now, std::vector<OffSample>& out) {
    ++passes;
    bool refreshNames = now - lastNames_ > 2000000000ull;
    if (refreshNames) lastNames_ = now;
    for (int tid : Tasks(pid_)) {
        if (refreshNames || !names.count(tid)) names[tid] = ThreadName(pid_, tid);
        char st = StateOf(pid_, tid);
        if (st == 'R' || st == '?' || st == 'Z' || st == 'X') { last_.erase(tid); continue; }
        if (!syscallReadable) { OffSample s; s.tid = tid; s.t_ns = now; s.state = st; s.wait = "(unknown)"; out.push_back(std::move(s)); continue; }

        const std::string scPath = "/proc/" + std::to_string(pid_) + "/task/" + std::to_string(tid) + "/syscall";
        std::string line = ReadSmall(scPath);
        if (line.empty()) { if (++unreadable > 64 && passes < 4) syscallReadable = false; continue; }
        if (Starts(line, "running")) continue;
        auto& L = last_[tid];
        for (int attempt = 0;; ++attempt) {
        long nr = strtol(line.c_str(), nullptr, 0);
        uint64_t a[6] = {0}, sp = 0, pc = 0;
        if (nr != -1) {
            unsigned long long v[8] = {0};
            sscanf(line.c_str(), "%*d %llx %llx %llx %llx %llx %llx %llx %llx", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7]);
            for (int i = 0; i < 6; ++i) a[i] = v[i];
            sp = v[6]; pc = v[7];
        } else {
            unsigned long long v[2] = {0};
            sscanf(line.c_str(), "%*d %llx %llx", &v[0], &v[1]); sp = v[0]; pc = v[1];
        }

        if (!L.key.empty() && L.key == line) {          // same wait as the last pass: reuse the stack
            OffSample s = L.s; s.t_ns = now; s.state = st;
            if (s.ownerWine && s.obj.find("mutex#") != std::string::npos) {   // a mutex's owner can change: re-read
                NtWaitArgs w{}; if (read_(a[2], &w, sizeof w) == sizeof w && w.count) {
                    uint32_t fd0 = 0; if (read_(w.objs, &fd0, 4) == 4) { uint32_t own = 0; ntsyncObj((int)fd0, own); if (own) s.ownerWine = own; }
                }
            }
            ++reused;
            out.push_back(s);
            break;
        }

        OffSample s; s.tid = tid; s.t_ns = now; s.state = st;
        // the PE stack: Wine's syscall frame on the (stable, blocked) Unix stack, then a .pdata walk
        uint64_t regs[16] = {0}, rip = 0;
        bool inNt = false;
        auto fa = frameAt_.find(tid);
        if (fa != frameAt_.end() && fa->second > sp) inNt = liveunwind::WineSyscallFrameAt(read_, fa->second, mods_, regs, rip);
        if (!inNt && sp) { uint64_t at = 0; inNt = liveunwind::WineSyscallFrame(read_, sp, mods_, regs, rip, 32768, &at); if (inNt) frameAt_[tid] = at; }
        const uint64_t usedRip = rip, usedRsp = regs[4];
        liveunwind::Frame nf; nf.pc = pc; nf.sp = sp; nf.how = "native";
        if (pc) s.frames.push_back(nf);
        if (inNt) {
            auto rest = liveunwind::Walk(regs, rip, mods_, read_, maxFrames_ - 1, wc_);
            if (!rest.empty()) rest[0].how = "syscall frame";
            s.frames.insert(s.frames.end(), rest.begin(), rest.end());
        } else if (sp && pc) {
            uint64_t r0[16] = {0}; r0[4] = sp;
            auto all = liveunwind::Walk(r0, pc, mods_, read_, maxFrames_, wc_);
            if (all.size() > 1) s.frames.insert(s.frames.end(), all.begin() + 1, all.end());
        }
        ++walked;

        std::string tgt;
        bool fdCall = nr == 16 || nr == 0 || nr == 17 || nr == 19 || nr == 1 || nr == 18 || nr == 20 || nr == 45 || nr == 47;
        if (fdCall) tgt = fdTarget((int)a[0], now);
        if (nr == 7 || nr == 271) {                       // poll/ppoll: the first pollfd's fd
            int32_t pfd[2] = { -1, 0 };
            if (a[1] >= 1 && read_(a[0], pfd, 8) == 8 && pfd[0] >= 0) tgt = fdTarget(pfd[0], now);
        }
        s.wait = ClassifyWait(nr, tgt, inNt);
        if (s.wait == "ntsync") describeNtsync(a, s);
        else if (nr == 202) { char b[48]; snprintf(b, sizeof b, "futex:0x%llx", (unsigned long long)a[0]); s.obj = b; }
        else if (nr == 449) {
            uint64_t w[3] = {0};
            if (a[1] && read_(a[0], w, sizeof w) == sizeof w) { char b[48]; snprintf(b, sizeof b, "futex:0x%llx", (unsigned long long)w[1]); s.obj = b; }
        } else if (s.wait == "gpu-ioctl" || s.wait == "gpu-wait") {
            size_t sl = tgt.find_last_of('/'); s.obj = sl == std::string::npos ? tgt : tgt.substr(sl + 1);
        }
        if (s.selfWine) wineToLinux[s.selfWine] = tid;

        // The thread may have woken while we read its stack (its syscall line changed). If it is blocked again,
        // sample that wait instead (up to 3 tries); a thread that keeps racing keeps its PE stack only when it is
        // back in the same syscall at the same Unix sp (the same caller looping), else just the native frame.
        std::string again = ReadSmall(scPath);
        if (again == line) { L.key = line; L.s = s; out.push_back(std::move(s)); break; }
        ++raced; L.key.clear();
        if (attempt < 2 && !again.empty() && !Starts(again, "running")) { line = again; continue; }
        long nr2 = strtol(again.c_str(), nullptr, 0);
        unsigned long long v2[8] = {0};
        sscanf(again.c_str(), "%*d %llx %llx %llx %llx %llx %llx %llx %llx", &v2[0], &v2[1], &v2[2], &v2[3], &v2[4], &v2[5], &v2[6], &v2[7]);
        bool keep = nr2 == nr && v2[6] == sp;
        if (!keep && inNt) {   // the PE side is unchanged if the syscall frame still holds the same rip/rsp
            uint64_t r3[16]; uint64_t rip3 = 0;
            keep = liveunwind::WineSyscallFrameAt(read_, frameAt_[tid], mods_, r3, rip3) && rip3 == usedRip && r3[4] == usedRsp;
        }
        if (!keep) s.frames.resize(s.frames.empty() ? 0 : 1);
        out.push_back(std::move(s));
        break;
        }
    }
}

}  // namespace liveoff

#endif  // !_WIN32
