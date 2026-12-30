// live/PerfSampler.cpp -- see PerfSampler.h.
#include "live/PerfSampler.h"

// The sampler is built on perf_event_open: Linux-only. On Windows this TU provides
// stub definitions (below) so callers link; profiling reports "not supported".
#ifndef _WIN32

#include <cstring>
#include <ctime>
#include <dirent.h>
#include <poll.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <linux/perf_event.h>
#include <linux/hw_breakpoint.h>
#include <algorithm>

namespace liveperf {
namespace {

// PERF_REG_X86: AX0 BX1 CX2 DX3 SI4 DI5 BP6 SP7 IP8 ... R8=16..R15=23.
uint64_t RegMask() {
    uint64_t m = 0;
    for (int i = 0; i <= 8; ++i) m |= (1ull << i);       // AX..IP
    for (int i = 16; i <= 23; ++i) m |= (1ull << i);     // R8..R15
    return m;
}
// perf regs[] (ascending set-bit order) -> liveunwind layout (rax rcx rdx rbx rsp rbp rsi rdi r8..r15) + rip.
void DecodeRegs(const uint64_t* r, uint64_t out[16], uint64_t& rip) {
    out[0] = r[0];  // rax     (r[] = [AX BX CX DX SI DI BP SP IP R8..R15])
    out[1] = r[2];  // rcx
    out[2] = r[3];  // rdx
    out[3] = r[1];  // rbx
    out[4] = r[7];  // rsp
    out[5] = r[6];  // rbp
    out[6] = r[4];  // rsi
    out[7] = r[5];  // rdi
    for (int i = 0; i < 8; ++i) out[8 + i] = r[9 + i];   // r8..r15
    rip = r[8];
}
bool EventCfg(const std::string& n, uint32_t& type, uint64_t& config) {
    if (n == "cpu-clock" || n == "time")     { type = PERF_TYPE_SOFTWARE; config = PERF_COUNT_SW_CPU_CLOCK;    return true; }
    if (n == "cycles")                       { type = PERF_TYPE_HARDWARE; config = PERF_COUNT_HW_CPU_CYCLES;    return true; }
    if (n == "instructions" || n == "insns") { type = PERF_TYPE_HARDWARE; config = PERF_COUNT_HW_INSTRUCTIONS;  return true; }
    if (n == "cache-misses")                 { type = PERF_TYPE_HARDWARE; config = PERF_COUNT_HW_CACHE_MISSES;  return true; }
    if (n == "branch-misses")                { type = PERF_TYPE_HARDWARE; config = PERF_COUNT_HW_BRANCH_MISSES; return true; }
    return false;
}
uint64_t NowNs() { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000000000ull + t.tv_nsec; }

}  // namespace

bool EventKnown(const std::string& name) { uint32_t t; uint64_t c; return EventCfg(name, t, c); }

bool Run(int pid, const Options& opt, const std::vector<liveunwind::ModuleRange>& mods,
         const liveunwind::ReadFn& read, const volatile sig_atomic_t* cancel, double durSec,
         const StackFn& onStack, uint64_t& nStacks, uint64_t& dropped, std::string& err) {
    Callbacks cb; cb.onStack = onStack;
    Options o = opt; o.switches = false; o.bpAddr = 0; o.tickHz = 0;
    return RunEx(pid, o, mods, read, cancel, durSec, cb, nStacks, dropped, err);
}

bool RunEx(int pid, const Options& opt, const std::vector<liveunwind::ModuleRange>& mods,
           const liveunwind::ReadFn& read, const volatile sig_atomic_t* cancel, double durSec,
           const Callbacks& cb, uint64_t& nStacks, uint64_t& dropped, std::string& err) {
    uint32_t evType; uint64_t evConfig;
    if (!EventCfg(opt.event, evType, evConfig)) { err = "unknown event " + opt.event; return false; }

    const uint32_t stackSz = (uint32_t)((opt.stackBytes > 0 ? opt.stackBytes : 16384) & ~7);
    const uint64_t regMask = RegMask();
    const int nRegs = __builtin_popcountll(regMask);
    const size_t pageSz = (size_t)sysconf(_SC_PAGESIZE);
    const int nPages = 256, nPagesBp = 8;

    auto inMod = [&](uint64_t a) { for (auto& m : mods) if (a >= m.base && a < m.end) return true; return false; };

    struct Ev { int fd; void* mm; int tid; int kind; size_t mmLen; uint64_t dataSz; };   // kind 0 = sampling, 1 = frame breakpoint
    std::vector<Ev> evs;
    std::set<int> have;
    auto mapEv = [&](int fd, int tid, int kind, int pages) -> bool {
        size_t len = (size_t)(pages + 1) * pageSz;
        void* m = mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (m == MAP_FAILED) { close(fd); return false; }
        evs.push_back({ fd, m, tid, kind, len, (uint64_t)pages * pageSz });
        ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
        return true;
    };
    auto openFor = [&](int tid) -> bool {
        struct perf_event_attr a; memset(&a, 0, sizeof a);
        a.type = evType; a.config = evConfig; a.size = sizeof a;
        a.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_TID | PERF_SAMPLE_TIME | PERF_SAMPLE_REGS_USER | PERF_SAMPLE_STACK_USER;
        a.sample_regs_user = regMask;
        a.sample_stack_user = stackSz;
        a.freq = 1; a.sample_freq = (uint64_t)opt.hz;
        a.disabled = 1; a.exclude_kernel = 1; a.exclude_hv = 1;
        a.use_clockid = 1; a.clockid = CLOCK_MONOTONIC;       // comparable with the /proc-side poller's clock
        if (opt.switches) { a.context_switch = 1; a.sample_id_all = 1; }
        int fd = (int)syscall(SYS_perf_event_open, &a, tid, -1, -1, 0);
        if (fd < 0 && opt.switches) { a.context_switch = 0; a.sample_id_all = 0; fd = (int)syscall(SYS_perf_event_open, &a, tid, -1, -1, 0); }
        if (fd < 0) return false;
        if (!mapEv(fd, tid, 0, nPages)) return false;
        if (opt.bpAddr && (opt.bpTids.empty() || opt.bpTids.count(tid))) {
            struct perf_event_attr b; memset(&b, 0, sizeof b);
            b.type = PERF_TYPE_BREAKPOINT; b.size = sizeof b;
            b.bp_type = HW_BREAKPOINT_X; b.bp_addr = opt.bpAddr; b.bp_len = sizeof(long);
            b.sample_period = 1; b.sample_type = PERF_SAMPLE_TID | PERF_SAMPLE_TIME;
            b.disabled = 1; b.exclude_kernel = 1; b.exclude_hv = 1;
            b.use_clockid = 1; b.clockid = CLOCK_MONOTONIC;
            int bfd = (int)syscall(SYS_perf_event_open, &b, tid, -1, -1, 0);
            if (bfd >= 0) mapEv(bfd, tid, 1, nPagesBp);
        }
        return true;
    };
    auto scanThreads = [&]() {
        std::string td = "/proc/" + std::to_string(pid) + "/task";
        DIR* d = opendir(td.c_str()); if (!d) return;
        dirent* e;
        while ((e = readdir(d))) {
            if (e->d_name[0] == '.') continue;
            int t = atoi(e->d_name); if (!t || have.count(t)) continue;
            if (!opt.onlyTids.empty() && !opt.onlyTids.count(t)) continue;
            have.insert(t);                                    // tried once; a thread that refuses stays refused
            if (openFor(t) && cb.onNewThread) cb.onNewThread(t);
        }
        closedir(d);
    };

    scanThreads();
    bool anySampling = false; for (auto& e : evs) if (e.kind == 0) anySampling = true;
    if (!anySampling) { err = "perf_event_open(" + opt.event + ") failed for every thread (perf_event_paranoid too high, no CAP_PERFMON, or the counter is unavailable)"; return false; }

    liveunwind::WalkCache* wc = liveunwind::WalkCacheNew();   // each module's .pdata loads once, not per sample
    std::vector<char> lin;
    const uint64_t t0 = NowNs();
    uint64_t lastScan = t0, lastTick = 0;
    const uint64_t tickNs = opt.tickHz > 0 ? (uint64_t)(1e9 / opt.tickHz) : 0;
    while (!(cancel && *cancel)) {
        uint64_t now = NowNs();
        if (durSec > 0 && (now - t0) >= (uint64_t)(durSec * 1e9)) break;
        int timeoutMs = 100;
        if (tickNs) {
            if (now - lastTick >= tickNs) { lastTick = now; if (cb.onTick) cb.onTick(now); }
            uint64_t left = tickNs - std::min<uint64_t>(tickNs, NowNs() - lastTick);
            timeoutMs = (int)std::min<uint64_t>(100, left / 1000000);
        }
        std::vector<struct pollfd> pfds; for (auto& e : evs) pfds.push_back({ e.fd, POLLIN, (short)0 });
        poll(pfds.data(), pfds.size(), timeoutMs);

        for (auto& e : evs) {
            auto* mp = (perf_event_mmap_page*)e.mm;
            uint64_t head = __atomic_load_n(&mp->data_head, __ATOMIC_ACQUIRE);
            uint64_t tail = mp->data_tail;
            char* ring = (char*)e.mm + pageSz;
            const uint64_t dataSz = e.dataSz;
            while (tail < head) {
                auto* eh = (perf_event_header*)(ring + (tail % dataSz));
                uint16_t recSz = eh->size; if (!recSz) break;
                if ((tail % dataSz) + recSz > dataSz) {
                    lin.resize(recSz);
                    size_t first = (size_t)(dataSz - (tail % dataSz));
                    memcpy(lin.data(), ring + (tail % dataSz), first);
                    memcpy(lin.data() + first, ring, recSz - first);
                    eh = (perf_event_header*)lin.data();
                }
                const char* recEnd = (const char*)eh + recSz;
                if (eh->type == PERF_RECORD_SAMPLE && e.kind == 1) {
                    const char* p = (const char*)eh + sizeof(perf_event_header);
                    if (p + 16 <= recEnd && cb.onMark) cb.onMark((int)((const uint32_t*)p)[1], *(const uint64_t*)(p + 8));
                } else if (eh->type == PERF_RECORD_SAMPLE) {
                    // Strict bounds: REGS_USER writes its registers ONLY when abi != NONE; a sample with
                    // abi==0 has zero regs, so a fixed nRegs advance would run off the record.
                    [&] {
                        const char* p = (const char*)eh + sizeof(perf_event_header);
                        auto need = [&](size_t n) { return n <= (size_t)(recEnd - p); };
                        if (!need(8)) return; p += 8;                                             // IP
                        if (!need(8)) return; int stid = (int)((const uint32_t*)p)[1]; p += 8;      // TID (pid,tid)
                        if (!need(8)) return; uint64_t tm = *(const uint64_t*)p; p += 8;            // TIME
                        if (!need(8)) return; uint64_t abi = *(const uint64_t*)p; p += 8;           // REGS_USER abi
                        int nr = abi ? nRegs : 0;
                        if (!need(8 * (size_t)nr)) return;
                        const uint64_t* regsU = (const uint64_t*)p; p += 8 * nr;
                        if (!need(8)) return; uint64_t ssize = *(const uint64_t*)p; p += 8;         // STACK_USER size
                        if (!need(ssize)) return; const char* stackData = p; p += ssize;
                        uint64_t dyn = 0;
                        if (ssize) { if (!need(8)) return; dyn = *(const uint64_t*)p; p += 8; }     // dyn_size
                        if (!abi || !dyn) return;
                        if (dyn > ssize) dyn = ssize;
                        uint64_t regs[16], rip; DecodeRegs(regsU, regs, rip);
                        const uint64_t sp = regs[4];
                        // Serve [sp, sp+dyn) from the captured bytes, everything else live. Overflow-safe: an
                        // address near 2^64 (a garbage pointer met while unwinding) must not wrap `aa + nn`.
                        auto rdS = [&](uint64_t aa, void* bb, size_t nn) -> size_t {
                            if (aa >= sp && aa - sp <= dyn && nn <= dyn - (aa - sp)) { memcpy(bb, stackData + (aa - sp), nn); return nn; }
                            return read(aa, bb, nn);               // code / .pdata / the program stack: read live
                        };
                        std::vector<liveunwind::Frame> frames;
                        if (!inMod(rip)) {
                            // In Wine's Unix side (a driver, winevulkan.so, libc): recover the PROGRAM's registers from
                            // Wine's syscall frame and unwind the PE stack from there, under a native leaf frame.
                            uint64_t r2[16]; uint64_t rip2 = 0;
                            if (liveunwind::WineSyscallFrame(rdS, sp, mods, r2, rip2, (size_t)std::max<uint64_t>(dyn, 32768))) {
                                liveunwind::Frame nf; nf.pc = rip; nf.sp = sp; nf.how = "native";
                                frames.push_back(nf);
                                auto rest = liveunwind::Walk(r2, rip2, mods, rdS, opt.maxFrames - 1, wc);
                                if (!rest.empty()) rest[0].how = "syscall frame";
                                frames.insert(frames.end(), rest.begin(), rest.end());
                            }
                        }
                        if (frames.empty()) frames = liveunwind::Walk(regs, rip, mods, rdS, opt.maxFrames, wc);
                        if (frames.empty()) { ++dropped; return; }
                        ++nStacks;
                        if (cb.onStack) cb.onStack(stid, tm, frames);
                    }();
                } else if (eh->type == PERF_RECORD_SWITCH) {
                    // sample_id_all trailer for our sample_type = { u32 pid, tid; u64 time } (TID, TIME order)
                    const char* p = (const char*)eh + sizeof(perf_event_header);
                    if (p + 16 <= recEnd && cb.onSwitch) {
                        bool out = (eh->misc & PERF_RECORD_MISC_SWITCH_OUT) != 0;
#ifdef PERF_RECORD_MISC_SWITCH_OUT_PREEMPT
                        bool pre = (eh->misc & PERF_RECORD_MISC_SWITCH_OUT_PREEMPT) != 0;
#else
                        bool pre = (eh->misc & (1 << 14)) != 0;
#endif
                        cb.onSwitch((int)((const uint32_t*)p)[1], *(const uint64_t*)(p + 8), out, pre);
                    }
                } else if (eh->type == PERF_RECORD_LOST) {
                    const char* p = (const char*)eh + sizeof(perf_event_header);
                    if (p + 16 <= recEnd) dropped += ((const uint64_t*)p)[1];
                }
                tail += recSz;
            }
            __atomic_store_n(&mp->data_tail, head, __ATOMIC_RELEASE);
        }
        if (NowNs() - lastScan > 500000000ull) { lastScan = NowNs(); scanThreads(); }
    }

    liveunwind::WalkCacheFree(wc);
    for (auto& e : evs) { ioctl(e.fd, PERF_EVENT_IOC_DISABLE, 0); munmap(e.mm, e.mmLen); close(e.fd); }
    return true;
}

}  // namespace liveperf

#else   // _WIN32: perf_event_open has no Windows equivalent -- link stubs.

namespace liveperf {

bool EventKnown(const std::string&) { return false; }

bool RunEx(int, const Options&, const std::vector<liveunwind::ModuleRange>&,
           const liveunwind::ReadFn&, const volatile sig_atomic_t*, double,
           const Callbacks&, uint64_t& nStacks, uint64_t& dropped, std::string& err) {
    nStacks = 0; dropped = 0; err = "perf sampling is only available on Linux"; return false;
}

bool Run(int, const Options&, const std::vector<liveunwind::ModuleRange>&,
         const liveunwind::ReadFn&, const volatile sig_atomic_t*, double,
         const StackFn&, uint64_t& nStacks, uint64_t& dropped, std::string& err) {
    nStacks = 0; dropped = 0; err = "perf sampling is only available on Linux"; return false;
}

}  // namespace liveperf

#endif  // !_WIN32
