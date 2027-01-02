#pragma once
// mem/ForkPool.h -- n pieces of work, taken from a shared counter by forked workers that send back bytes. Fewer workers when memory gets
// short, more again when there is room (mem/Mem.h). Linux only.
#ifndef _WIN32
#include "Mem.h"
#include <cerrno>
#include <functional>
#include <new>
#include <poll.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <vector>

namespace mem {

struct Pool {
    std::vector<std::vector<uint8_t>> out;   // what each worker sent, in the order they were started
    size_t started = 0; bool died = false;   // a worker ended before it was done: what it had in hand is missing
};

// child(take, fd): `while (take(i)) ...` and write to fd. `each`: memory one worker needs, about.
inline bool ForkPool(size_t n, int want, uint64_t each, const std::function<void(const std::function<bool(uint32_t&)>&, int)>& child, Pool& r) {
    using Ctr = std::atomic<uint32_t>;
    void* m = mmap(nullptr, sizeof(Ctr), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) return false;
    Ctr* next = new (m) Ctr(0);
    struct W { pid_t pid; int fd; int k; };
    std::vector<W> ws;
    fflush(nullptr); NewGroup();
    auto start = [&](int k) -> bool {
        int p[2]; if (pipe(p) != 0) return false;
        const pid_t pid = fork();
        if (pid < 0) { close(p[0]); close(p[1]); return false; }
        if (pid == 0) {
            close(p[0]); for (auto& w : ws) if (w.fd >= 0) close(w.fd);
            BeWorker(k);
            bool left = false;
            child([&](uint32_t& i) { if ((left = Leave())) return false; i = next->fetch_add(1); return i < n; }, p[1]);
            close(p[1]); _exit(left ? 7 : 0);
        }
        close(p[1]); ws.push_back({ pid, p[0], k }); r.out.emplace_back(); ++r.started;
        return true;
    };
    const int nw = Workers(want, each); Say(nw, want);
    for (int k = 0; k < nw; ++k) if (!start(k)) break;
    size_t open = ws.size(); auto last = std::chrono::steady_clock::now();
    bool first = open > 0;   // is number 0 still at work?
    while (open) {
        std::vector<struct pollfd> pf;
        for (auto& w : ws) pf.push_back({ w.fd, POLLIN, 0 });   // (poll skips fd -1)
        if (poll(pf.data(), pf.size(), 500) < 0) { if (errno == EINTR) continue; r.died = true; break; }
        for (size_t i = 0; i < pf.size(); ++i) {   // every pipe as it fills: a worker never waits for another's reader
            if (ws[i].fd < 0 || !(pf[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
            uint8_t b[1 << 16]; const ssize_t got = read(ws[i].fd, b, sizeof b);
            if (got > 0) { r.out[i].insert(r.out[i].end(), b, b + got); continue; }
            if (got < 0 && errno == EINTR) continue;
            close(ws[i].fd); ws[i].fd = -1; --open;
            int st = 0; const bool ok = waitpid(ws[i].pid, &st, 0) == ws[i].pid && WIFEXITED(st) && (WEXITSTATUS(st) == 0 || WEXITSTATUS(st) == 7);
            if (!ok) r.died = true;
            if (ws[i].k == 0) first = false;
        }
        // one more at a time, when two would fit
        if (next->load() >= n) continue;
        if (!open) { if (r.started < (size_t)want * 2 + 8 && start(0)) { open = 1; first = true; } continue; }   // all gone with work left: on with one
        const auto now = std::chrono::steady_clock::now();
        if ((int)open >= want || now - last < std::chrono::milliseconds(700)) continue;
        last = now;
        if (!first) { if (start(0)) { ++open; first = true; } }
        else if (Fits(each * 2) && start((int)open)) ++open;
    }
    for (auto& w : ws) if (w.fd >= 0) { close(w.fd); int st = 0; waitpid(w.pid, &st, 0); }
    if (next->load() < n) r.died = true;
    munmap(m, sizeof(Ctr));
    return r.started > 0;
}

inline bool SendAll(int fd, const void* p, size_t n) {
    for (size_t o = 0; o < n;) { const ssize_t w = write(fd, (const char*)p + o, n - o); if (w < 0 && errno == EINTR) continue; if (w <= 0) return false; o += (size_t)w; }
    return true;
}

} // namespace mem
#endif
