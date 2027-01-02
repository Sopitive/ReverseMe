// win/SampleWin.cpp -- the profiler's sampler on Windows (live/PerfSampler.h) and `whowrites`' data watch
// (live/WatchWin.h).
//
// Sampling: at each tick every thread that used the processor since its last tick is suspended for as long as it takes
// to read its registers and copy the top of its stack, resumed, and unwound from the copy with .pdata. Nothing is
// attached, so a debugger can be on the program at the same time.
#include "mem/Mem.h"
#include "live/PerfSampler.h"
#include "live/WatchWin.h"
#include "live/OsWin.h"
#include <windows.h>
#include <tlhelp32.h>
#include <intrin.h>
#include <algorithm>
#include <cstring>
#include <atomic>
#include <memory>
#include <thread>
#include <map>

namespace {

uint64_t NowNs() {
    static LARGE_INTEGER f = [] { LARGE_INTEGER x; QueryPerformanceFrequency(&x); return x; }();
    LARGE_INTEGER c; QueryPerformanceCounter(&c);
    return (uint64_t)(c.QuadPart / f.QuadPart) * 1000000000ull + (uint64_t)(c.QuadPart % f.QuadPart) * 1000000000ull / (uint64_t)f.QuadPart;
}
void ToUnwind(const CONTEXT& c, uint64_t r[16]) {
    const DWORD64 v[16] = { c.Rax, c.Rcx, c.Rdx, c.Rbx, c.Rsp, c.Rbp, c.Rsi, c.Rdi, c.R8, c.R9, c.R10, c.R11, c.R12, c.R13, c.R14, c.R15 };
    for (int i = 0; i < 16; ++i) r[i] = v[i];
}

struct Th {
    HANDLE h = nullptr; uint64_t cycles = 0, tsc = 0, cpu = 0; bool seen = false;
    // Did it run for a noticeable part of the time since the last look? Cycles where the system counts them, else the
    // processor time (which moves in steps of 10-16 ms: fewer samples, in the same proportions).
    bool ran() {
        ULONG64 c = 0; uint64_t now = __rdtsc();
        if (QueryThreadCycleTime(h, &c) && c) {
            bool r = tsc && (c - cycles) * 20 > now - tsc;   // 5%: more than being suspended for the last sample costs
            cycles = c; tsc = now; return r;
        }
        FILETIME a, b, k, u; if (!GetThreadTimes(h, &a, &b, &k, &u)) return false;
        uint64_t t = (((uint64_t)k.dwHighDateTime << 32) | k.dwLowDateTime) + (((uint64_t)u.dwHighDateTime << 32) | u.dwLowDateTime);
        bool r = seen && t != cpu; cpu = t; seen = true; return r;
    }
};

// GetThreadContext waits until the thread has stopped, and a thread that is waiting for its turn on a processor only
// stops once it gets one: with every core busy that took 63 ms at the median on Windows Server 2025 (up to 220), and
// 0.02 ms with the thread's priority raised for that moment. Its own priority is back before it runs on.
struct Hurry {
    HANDLE h; int was; bool on;
    explicit Hurry(HANDLE t) : h(t), was(GetThreadPriority(t)), on(was != THREAD_PRIORITY_ERROR_RETURN && was < THREAD_PRIORITY_TIME_CRITICAL && SetThreadPriority(t, THREAD_PRIORITY_TIME_CRITICAL)) {}
    void done() { if (on) SetThreadPriority(h, was); on = false; }
    ~Hurry() { done(); }
};

}   // namespace

namespace liveperf {

bool EventKnown(const std::string& name) { return name == "cpu-clock"; }

bool RunEx(int pid, const Options& opt, const std::vector<liveunwind::ModuleRange>& mods, const liveunwind::ReadFn& read,
           const volatile sig_atomic_t* cancel, double durSec, const Callbacks& cb, uint64_t& nStacks, uint64_t& dropped, std::string& err) {
    nStacks = dropped = 0;
    liveos::EnableDebugPrivilege();
    std::map<int, Th> th; int refused = 0; DWORD why = 0;
    auto scan = [&] {
        HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0); if (s == INVALID_HANDLE_VALUE) return;
        std::set<int> live; THREADENTRY32 e{}; e.dwSize = sizeof e;
        for (BOOL ok = Thread32First(s, &e); ok; ok = Thread32Next(s, &e)) {
            int t = (int)e.th32ThreadID; if (e.th32OwnerProcessID != (DWORD)pid || (!opt.onlyTids.empty() && !opt.onlyTids.count(t))) continue;
            live.insert(t); if (th.count(t)) continue;
            const DWORD need = THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION;
            Th x; x.h = OpenThread(need | THREAD_SET_INFORMATION, FALSE, e.th32ThreadID);
            if (!x.h) x.h = OpenThread(need, FALSE, e.th32ThreadID);   // slower to stop, see Hurry
            if (!x.h) { ++refused; why = GetLastError(); continue; }
            th[t] = x; if (cb.onNewThread) cb.onNewThread(t);
        }
        CloseHandle(s);
        for (auto it = th.begin(); it != th.end();) if (!live.count(it->first)) { CloseHandle(it->second.h); it = th.erase(it); } else ++it;
    };
    scan();
    if (th.empty()) { err = refused ? "cannot open the program's threads: " + liveos::ErrText(why) + " (run this program as administrator)" : "no thread to sample in process " + std::to_string(pid); return false; }
    // a timer finer than the 15.6 ms scheduler tick (Windows 10 1803); without it Sleep(1)
    HANDLE timer = CreateWaitableTimerExW(nullptr, nullptr, 0x2 /* CREATE_WAITABLE_TIMER_HIGH_RESOLUTION */, TIMER_ALL_ACCESS);
    // Above the threads it samples: with every core busy it would otherwise get a turn only now and then.
    struct Prio { int was = GetThreadPriority(GetCurrentThread()); Prio() { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL); } ~Prio() { SetThreadPriority(GetCurrentThread(), was); } } prio;
    const uint64_t step = 1000000000ull / (uint64_t)std::clamp(opt.hz, 1, 1000), t0 = NowNs();
    uint64_t next = t0 + step, lastScan = t0;
    std::vector<uint8_t> stack((size_t)std::max(opt.stackBytes, 4096));
    liveunwind::WalkCache* wc = liveunwind::WalkCacheNew();
    bool alive = true;
    while (alive && !(cancel && *cancel)) {
        uint64_t now = NowNs();
        if (durSec > 0 && (double)(now - t0) / 1e9 >= durSec) break;
        if (now < next) {
            LARGE_INTEGER due; due.QuadPart = -(LONGLONG)((next - now) / 100 + 1);
            if (timer && SetWaitableTimer(timer, &due, 0, nullptr, nullptr, FALSE)) WaitForSingleObject(timer, 100); else Sleep(1);
            now = NowNs();
        }
        next = std::max(next + step, now);
        for (auto& [tid, x] : th) {
            if (!x.ran()) continue;
            CONTEXT c; c.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER; size_t got = 0;
            Hurry hurry(x.h);
            if (SuspendThread(x.h) == (DWORD)-1) continue;
            bool ok = GetThreadContext(x.h, &c);   // also waits until the thread has really stopped
            uint64_t at = NowNs();
            if (ok) got = liveos::Read(pid, c.Rsp, stack.data(), stack.size());
            hurry.done();
            ResumeThread(x.h);
            if (!ok) { ++dropped; continue; }
            uint64_t regs[16]; ToUnwind(c, regs);
            auto rd = [&](uint64_t a, void* b, size_t n) -> size_t {
                if (a >= c.Rsp && a - c.Rsp <= got && n <= got - (a - c.Rsp)) { memcpy(b, stack.data() + (a - c.Rsp), n); return n; }
                return read(a, b, n);
            };
            auto fr = liveunwind::Walk(regs, c.Rip, mods, rd, opt.maxFrames, wc);
            if (fr.empty()) { ++dropped; continue; }
            ++nStacks; if (cb.onStack) cb.onStack(tid, at, fr);
        }
        if (cb.onTick) cb.onTick(now);
        if (now - lastScan > 250000000ull) { lastScan = now; scan(); alive = !th.empty() || !opt.onlyTids.empty(); }
    }
    liveunwind::WalkCacheFree(wc);
    for (auto& [t, x] : th) CloseHandle(x.h);
    if (timer) CloseHandle(timer);
    return true;
}

bool Run(int pid, const Options& opt, const std::vector<liveunwind::ModuleRange>& mods, const liveunwind::ReadFn& read,
         const volatile sig_atomic_t* cancel, double durSec, const StackFn& onStack, uint64_t& nStacks, uint64_t& dropped, std::string& err) {
    Callbacks cb; cb.onStack = onStack;
    return RunEx(pid, opt, mods, read, cancel, durSec, cb, nStacks, dropped, err);
}

}   // namespace liveperf

namespace livewatch {

bool Watch(int pid, uint64_t addr, int len, bool rw, const std::set<int>& onlyTids, const volatile sig_atomic_t* stop, double durSec,
           uint64_t maxHits, const std::function<void(int)>& onStart, const std::function<void(const Hit&)>& onHit, std::string& err) {
    liveos::EnableDebugPrivilege();
    mem::Spare() = true;
    if (!DebugActiveProcess((DWORD)pid)) {
        DWORD e = GetLastError();
        err = "cannot debug process " + std::to_string(pid) + ": " + liveos::ErrText(e) + (e == ERROR_INVALID_PARAMETER ? " (another debugger may be attached)" : e == ERROR_ACCESS_DENIED ? " (run this program as administrator)" : "");
        return false;
    }
    DebugSetProcessKillOnExit(FALSE);
    std::map<int, HANDLE> th; int refused = 0; bool ending = false; std::set<int> quiet;   // (switched off)
    const DWORD64 bits = 1ull | ((uint64_t)(rw ? 3 : 1) << 16) | ((uint64_t)(len == 8 ? 2 : len - 1) << 18);
    auto arm = [addr, bits](HANDLE h, bool on) {
        CONTEXT c; c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        if (!h || !GetThreadContext(h, &c)) return false;
        if (on && (c.Dr7 & 3)) return false;   // the program uses the register itself
        c.Dr0 = on ? addr : 0; c.Dr6 = 0; c.Dr7 = (c.Dr7 & ~0xF0003ull) | (on ? bits : 0); c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        return SetThreadContext(h, &c) != 0;
    };
    // Armed only once the thread the system attaches with is gone: a hit while that one reports leaves the hitting thread stuck
    // for good under Wine. Threads made later are armed as they are reported.
    bool started = false, armed = false; int attachTid = 0;
    auto armOne = [&](int tid, HANDLE h, bool hold = false) {
        const bool held = hold && SuspendThread(h) != (DWORD)-1, on = arm(h, true);
        if (held) ResumeThread(h);
        if (on) th[tid] = h; else { ++refused; CloseHandle(h); }
    };
    std::map<int, HANDLE> waiting;
    auto add = [&](int tid) {
        if (ending || (!onlyTids.empty() && !onlyTids.count(tid))) return;
        HANDLE h = OpenThread(THREAD_ALL_ACCESS, FALSE, (DWORD)tid); if (!h) { ++refused; return; }
        if (armed) armOne(tid, h); else waiting[tid] = h;
    };
    auto armAll = [&](bool hold) {
        armed = true;
        for (auto& [t, h] : waiting) armOne(t, h, hold);
        waiting.clear();
    };
    bool gone = false; uint64_t t0 = NowNs(), n = 0;
    const uint64_t limit = t0 + 10000000000ull;
    DEBUG_EVENT e;
    auto one = [&](DWORD wait, bool count) {
        if (!WaitForDebugEvent(&e, wait)) return false;
        DWORD how = DBG_CONTINUE; int tid = (int)e.dwThreadId;
        switch (e.dwDebugEventCode) {
            case CREATE_PROCESS_DEBUG_EVENT: if (e.u.CreateProcessInfo.hFile) CloseHandle(e.u.CreateProcessInfo.hFile); add(tid); break;
            case CREATE_THREAD_DEBUG_EVENT: add(tid); break;
            case EXIT_THREAD_DEBUG_EVENT:
                if (th.count(tid)) { CloseHandle(th[tid]); th.erase(tid); }
                if (waiting.count(tid)) { CloseHandle(waiting[tid]); waiting.erase(tid); }
                if (started && !armed && tid == attachTid) armAll(false);   // (every thread is stopped while an event is open)
                break;
            case EXIT_PROCESS_DEBUG_EVENT: gone = true; break;
            case LOAD_DLL_DEBUG_EVENT: if (e.u.LoadDll.hFile) CloseHandle(e.u.LoadDll.hFile); break;
            case EXCEPTION_DEBUG_EVENT: {
                DWORD code = e.u.Exception.ExceptionRecord.ExceptionCode;
                if (code == EXCEPTION_BREAKPOINT && !started) { started = true; attachTid = tid; if (waiting.count(tid)) { CloseHandle(waiting[tid]); waiting.erase(tid); } break; }   // the attach thread's own
                how = DBG_EXCEPTION_NOT_HANDLED;
                if (code != EXCEPTION_SINGLE_STEP || !th.count(tid)) break;
                if (ending) { arm(th[tid], false); quiet.insert(tid); how = DBG_CONTINUE; break; }   // ours, whatever Dr6 says: it may be cleared by now
                CONTEXT c; c.ContextFlags = CONTEXT_FULL | CONTEXT_DEBUG_REGISTERS;
                if (!GetThreadContext(th[tid], &c) || !(c.Dr6 & 1)) break;
                how = DBG_CONTINUE;
                if (count) { Hit h; h.tid = tid; h.t = NowNs(); h.rip = c.Rip; ToUnwind(c, h.regs); onHit(h); ++n; }
                c.Dr6 = 0; c.ContextFlags = CONTEXT_DEBUG_REGISTERS; SetThreadContext(th[tid], &c);
                break;
            }
            default: break;
        }
        ContinueDebugEvent(e.dwProcessId, e.dwThreadId, how);
        return true;
    };
    while (!started && !gone && NowNs() < limit) one(100, false);
    for (uint64_t w = NowNs() + 500000000ull; !armed && !gone && NowNs() < w;) one(50, false);
    if (!armed && !gone) armAll(true);
    bool ok = !th.empty() && !gone;
    if (!ok) err = gone ? "the process ended" : "no thread accepted the breakpoint" + std::string(refused ? " (" + std::to_string(refused) + " refused)" : "");
    if (ok) {
        onStart((int)th.size()); t0 = NowNs();
        while (!gone && !(stop && *stop) && n < maxHits && (double)(NowNs() - t0) / 1e9 < durSec) one(50, true);
    }
    if (!gone) {
        // The program must not get a hit of ours: nobody handles it there, and it ends. A thread that hits now goes off while its
        // report is open. The others go off on a thread of their own while this one goes on taking reports: a thread that waits
        // to report a hit gives its registers only once it is answered (Wine). Then what is still on its way; a busy machine
        // takes its time over that.
        ending = true;
        for (uint64_t w = NowNs() + 250000000ull; !gone && quiet.size() < th.size() && NowNs() < w;) one(50, false);
        struct Off { std::vector<HANDLE> h; std::atomic<bool> done{ false }; };
        auto off = std::make_shared<Off>();
        for (auto& [t, h] : th) if (!quiet.count(t)) { HANDLE d = nullptr; if (DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &d, 0, FALSE, DUPLICATE_SAME_ACCESS)) off->h.push_back(d); }
        std::thread([off, arm] {
            for (HANDLE h : off->h) { bool held = SuspendThread(h) != (DWORD)-1; arm(h, false); if (held) ResumeThread(h); CloseHandle(h); }
            off->done = true;
        }).detach();
        const uint64_t until = NowNs() + 5000000000ull;
        while (!gone && !off->done && NowNs() < until) one(10, false);
        while (!gone && NowNs() < until && one(150, false)) {}
        if (!gone) DebugActiveProcessStop((DWORD)pid);
    }
    for (auto& [t, h] : th) CloseHandle(h);
    return ok;
}

}   // namespace livewatch
