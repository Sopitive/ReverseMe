#pragma once
// mem/Mem.h -- how much memory is free, and when to use less of it. Work that is split between many processes asks here how many to start,
// and while it runs: one worker always goes on, the others stop as soon as little is left and come back when there is room again.
// Free means free for programs (file cache counts), and inside a container or a service with a limit, free below that limit.
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#ifndef _WIN32
#include <csignal>
#include <dirent.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif
#ifdef __GLIBC__
#include <malloc.h>
#endif

namespace mem {

struct Room { uint64_t total = 0, avail = 0; };   // bytes; total 0: not known, then nothing is held back

#ifdef _WIN32
}
extern "C" bool rmwin_memory(unsigned long long* total, unsigned long long* avail);   // compat/win/win_posix.cpp
extern "C" unsigned long long rmwin_own_memory();
namespace mem {
inline Room Read() { unsigned long long t = 0, a = 0; return rmwin_memory(&t, &a) ? Room{ t, a } : Room{}; }
inline uint64_t Own() { return rmwin_own_memory(); }
#else
// (plain read(2) into the stack: also used by a thread of its own while other threads fork)
inline size_t Slurp(const char* path, char* b, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC); if (fd < 0) { b[0] = 0; return 0; }
    size_t n = 0; for (ssize_t r; n + 1 < cap && (r = read(fd, b + n, cap - 1 - n)) > 0;) n += (size_t)r;
    close(fd); b[n] = 0; return n;
}
inline uint64_t Field(const char* b, const char* key) {   // the number behind `key` at the start of a line
    const size_t k = strlen(key);
    for (const char* p = b; p && *p; p = strchr(p, '\n'), p = p ? p + 1 : p) if (!strncmp(p, key, k)) return strtoull(p + k, nullptr, 10);
    return 0;
}
inline Room Read() {
    char b[8192]; Room r;
    if (!Slurp("/proc/meminfo", b, sizeof b)) return r;
    r.total = Field(b, "MemTotal:") * 1024; r.avail = Field(b, "MemAvailable:") * 1024;
    // limits of the control groups this process is in (v2), from its own up
    char g[1024]; if (!Slurp("/proc/self/cgroup", g, sizeof g)) return r;
    const char* at = strstr(g, "0::/"); if (!at) return r;
    char dir[1200]; const int n = snprintf(dir, sizeof dir, "/sys/fs/cgroup%.*s", (int)strcspn(at + 3, "\n"), at + 3); if (n <= 0 || (size_t)n >= sizeof dir) return r;
    const size_t root = strlen("/sys/fs/cgroup");
    for (;;) {
        const size_t len = strlen(dir); char f[1300];
        uint64_t limit = ~0ull;
        for (const char* k : { "/memory.max", "/memory.high" }) { snprintf(f, sizeof f, "%s%s", dir, k); if (Slurp(f, b, sizeof b) && b[0] >= '0' && b[0] <= '9') limit = std::min<uint64_t>(limit, strtoull(b, nullptr, 10)); }
        if (limit < r.total || (limit != ~0ull && limit <= r.avail)) {
            snprintf(f, sizeof f, "%s/memory.current", dir); Slurp(f, b, sizeof b); uint64_t used = strtoull(b, nullptr, 10);
            snprintf(f, sizeof f, "%s/memory.stat", dir); Slurp(f, b, sizeof b);
            const uint64_t cache = Field(b, "inactive_file ") + Field(b, "active_file ") + Field(b, "slab_reclaimable "); used -= std::min(used, cache);
            r.total = std::min(r.total, limit); r.avail = std::min(r.avail, limit - std::min(limit, used));
        }
        if (len <= root) break;
        char* s = strrchr(dir, '/'); if (!s || s < dir + root) break;
        *s = 0;
    }
    return r;
}
inline uint64_t Own() {   // memory of this process that is not shared with files
    char b[4096]; if (!Slurp("/proc/self/status", b, sizeof b)) return 0;
    return Field(b, "RssAnon:") * 1024;
}
#endif

// Not older than 40 ms: many workers together can fill a gigabyte in a tenth of a second. One reading takes about 30 us.
inline Room Now() {
    static std::atomic<int64_t> when{ 0 }; static std::atomic<uint64_t> total{ 0 }, avail{ 0 };
    const int64_t t = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
    if (int64_t w = when.load(); w == 0 || t - w > 40) { Room r = Read(); total = r.total; avail = r.avail; when = t; }
    return { total.load(), avail.load() };
}

// What is left free for everything else on the computer: an eighth of it, 512 MB to 4 GB. REVERSEME_KEEP_FREE sets it, in MB.
inline uint64_t Keep() {
    static const long set = [] { const char* e = getenv("REVERSEME_KEEP_FREE"); return e && *e ? atol(e) : -1L; }();
    if (set >= 0) return (uint64_t)set << 20;
    return std::clamp<uint64_t>(Now().total / 8, 512ull << 20, 4096ull << 20);
}
inline bool Tight() { const Room r = Now(); return r.total && r.avail < Keep(); }
inline bool Fits(uint64_t bytes) { const Room r = Now(); return !r.total || r.avail >= Keep() + bytes; }
// As many of `want` workers as there is memory for, at about `each` bytes; at least one.
inline int Workers(int want, uint64_t each) {
    const Room r = Now(); if (!r.total || want <= 1) return std::max(1, want);
    const uint64_t n = r.avail > Keep() ? (r.avail - Keep()) / each : 0;
    return (int)std::clamp<uint64_t>(n, 1, (uint64_t)want);
}

// Which worker this process is. Of the workers that are alive the one with the lowest number never stops for the others' sake, so the work always
// gets done. Who is alive is in memory that the workers of one pool share (Group, made by the parent before it starts them).
inline int& Worker() { static int k = 0; return k; }
#ifdef _WIN32
inline bool First() { return Worker() == 0; }
#else
constexpr int kMost = 512;
inline std::atomic<int>*& Group() { static std::atomic<int>* g = nullptr; return g; }
inline void NewGroup() {      // (never unmapped: a few KB for each pool)
    void* m = mmap(nullptr, kMost * sizeof(std::atomic<int>), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    Group() = m == MAP_FAILED ? nullptr : (std::atomic<int>*)m;
}
inline bool First() {
    if (Worker() == 0) return true;
    if (!Group()) return false;
    for (int i = 0; i < std::min(Worker(), kMost); ++i) if (const int p = Group()[i].load(); p > 0 && kill(p, 0) == 0) return false;
    return true;
}
#endif
// A worker asks before it takes the next piece: should it stop here? Only when memory stays short for a second.
inline bool Leave() {
    if (!Tight() || First()) return false;
    for (int i = 0; i < 5; ++i) { std::this_thread::sleep_for(std::chrono::milliseconds(150 + 20 * (Worker() % 8))); if (!Tight()) return false; }
    return true;
}

// The last resort, for one function that needs more than there is: when almost nothing is left and this process is what fills the memory,
// it ends, with a message, before the computer stands still. Not in a process that debugs or runs something (Spare).
inline std::atomic<bool>& Spare() { static std::atomic<bool> s{ false }; return s; }
inline void Watch() {
    static std::atomic<long> mine{ 0 };
#ifdef _WIN32
    const long me = 1;
#else
    const long me = (long)getpid();   // a forked child has no thread of its parent's
#endif
    if (mine.exchange(me) == me) return;
    std::thread([] {
        for (int low = 0;;) {
            std::this_thread::sleep_for(std::chrono::milliseconds(low ? 100 : 250));
            const Room r = Now();
            if (!r.total || r.avail >= Keep() / 4 || Spare()) { low = 0; continue; }
            const uint64_t own = Own();
            if (own < std::max<uint64_t>(r.total / (Worker() ? 8 : 4), 256ull << 20)) { low = 0; continue; }
            if (++low < 4) continue;
            char b[240]; const int n = snprintf(b, sizeof b, "[ERROR] stopped: memory is almost full (this process uses %.1f GB, %.1f GB of %.1f GB are free)\n", own / 1073741824.0, r.avail / 1073741824.0, r.total / 1073741824.0);
#ifdef _WIN32
            if (n > 0) fwrite(b, 1, (size_t)n, stderr);
#else
            if (n > 0) { ssize_t w = write(2, b, (size_t)n); (void)w; }
#endif
            _exit(Worker() ? 9 : 3);
        }
    }).detach();
}

#ifndef _WIN32
// In the middle of a piece of work: a worker that is not the first stands still while memory is short, wherever it is, and then goes on. (Should the
// first one wait for something itself, the others go on after half a minute, a minute ...)
inline std::atomic<bool>& Held() { static std::atomic<bool> h{ false }; return h; }
inline void Hold(int) { const int e = errno; while (Held()) { timespec t{ 0, 50'000'000 }; nanosleep(&t, nullptr); } errno = e; }
inline void HoldWhenShort() {
    struct sigaction a{}; a.sa_handler = Hold; a.sa_flags = SA_RESTART; sigaction(SIGUSR2, &a, nullptr);
    std::thread([] {
        const long me = syscall(SYS_gettid), pid = getpid();
        for (;;) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            if (!Tight() || First()) continue;
            Held() = true;
            if (DIR* d = opendir("/proc/self/task")) { while (dirent* e = readdir(d)) if (const long t = atol(e->d_name); t > 0 && t != me) syscall(SYS_tgkill, pid, t, SIGUSR2); closedir(d); }
            for (int i = 0; i < 300 * Worker() && !Fits(Keep() / 8) && !First(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(100));
            Held() = false;
            std::this_thread::sleep_for(std::chrono::milliseconds(Tight() ? 5000 : 50 * Worker()));
        }
    }).detach();
}
#endif

// What a worker does first. When the system itself has to end a process, it takes this one and not a program of the user's.
inline void BeWorker(int k) {
    Worker() = k;
#ifndef _WIN32
    if (Group() && k >= 0 && k < kMost) Group()[k] = (int)getpid();
    int fd = open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC); if (fd >= 0) { ssize_t w = write(fd, "600", 3); (void)w; close(fd); }
    if (k > 0) HoldWhenShort();
#endif
    Watch();
}

// After a large structure is gone: the allocator keeps what was freed unless asked.
inline void GiveBack() {
#ifdef __GLIBC__
    malloc_trim(0);
#endif
}

// Said once per process.
inline void Say(int now, int want) {
    static std::atomic<bool> said{ false };
    if (now < want && !said.exchange(true)) fprintf(stderr, "[memory] %.1f GB free: working with %d process%s instead of %d\n", Now().avail / 1073741824.0, now, now == 1 ? "" : "es", want);
}

} // namespace mem
