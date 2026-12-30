// live/WhoWrites.cpp -- see WhoWrites.h.
#include "live/WhoWrites.h"
#include "live/LiveTarget.h"
#include "LiveLinux.h"          // live::FindWinePid

#include <capstone/capstone.h>

#include <algorithm>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <chrono>
#include <map>
#include <set>
#include <sstream>
#ifndef _WIN32
#include <dirent.h>
#include <poll.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <linux/hw_breakpoint.h>
#include <linux/perf_event.h>
#else
#include "live/OsWin.h"
#include "live/WatchWin.h"
#endif

namespace live {
namespace {

volatile sig_atomic_t g_wwStop = 0;
void WwOnSigint(int) { g_wwStop = 1; }

uint64_t NowNs() { return (uint64_t)std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch()).count(); }

std::string Hex(uint64_t v) { char b[32]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return b; }

#ifdef _WIN32
std::string ThreadName(int, int tid) { return liveos::NameOfThread(tid); }
#else
std::string ThreadName(int pid, int tid) {
    char p[96]; snprintf(p, sizeof p, "/proc/%d/task/%d/comm", pid, tid);
    FILE* f = fopen(p, "r"); if (!f) return "";
    char b[64] = {0}; if (!fgets(b, sizeof b, f)) b[0] = 0; fclose(f);
    std::string s = b; while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
    return s;
}
#endif

// capstone register -> (liveunwind index rax rcx rdx rbx rsp rbp rsi rdi r8..r15, byte width); -1 when not a GPR.
int GprIndex(const char* nm, int& width) {
    static const char* q[16] = { "rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi","r8","r9","r10","r11","r12","r13","r14","r15" };
    static const char* d[16] = { "eax","ecx","edx","ebx","esp","ebp","esi","edi","r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d" };
    static const char* w[16] = { "ax","cx","dx","bx","sp","bp","si","di","r8w","r9w","r10w","r11w","r12w","r13w","r14w","r15w" };
    static const char* b[16] = { "al","cl","dl","bl","spl","bpl","sil","dil","r8b","r9b","r10b","r11b","r12b","r13b","r14b","r15b" };
    if (!nm) return -1;
    for (int i = 0; i < 16; ++i) {
        if (!strcmp(nm, q[i])) { width = 8; return i; }
        if (!strcmp(nm, d[i])) { width = 4; return i; }
        if (!strcmp(nm, w[i])) { width = 2; return i; }
        if (!strcmp(nm, b[i])) { width = 1; return i; }
    }
    return -1;
}

// The instruction that ended at `rip` (a data breakpoint traps after the access). Decoded forward from the function
// start when .pdata gives one (exact), else back from rip (the longest single instruction ending at rip that
// touches memory: a guess, marked with '?'). `value` = what a mov-like store wrote, from the sampled registers.
struct Insn { uint64_t at = 0; std::string text; bool exact = false; bool haveValue = false; uint64_t value = 0; };
Insn WriterInsn(const livetgt::Target& t, uint64_t fn, uint64_t rip, const uint64_t regs[16]) {
    Insn r;
    csh h; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) return r;
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    auto take = [&](cs_insn* in, bool exact) {
        r.at = in->address; r.exact = exact;
        r.text = std::string(in->mnemonic) + " " + in->op_str;
        const cs_x86& x = in->detail->x86;
        std::string mn = in->mnemonic;
        bool movLike = mn == "mov" || mn == "movnti" || mn == "xchg" || mn == "movq" || mn == "movd" || mn == "movbe";
        if (movLike && x.op_count == 2 && x.operands[0].type == X86_OP_MEM) {
            const cs_x86_op& s = x.operands[1];
            if (s.type == X86_OP_IMM) { r.haveValue = true; r.value = (uint64_t)s.imm; if (x.operands[0].size < 8) r.value &= (1ull << (8 * x.operands[0].size)) - 1; }
            else if (s.type == X86_OP_REG) {
                int wd = 0; int gi = GprIndex(cs_reg_name(h, s.reg), wd);
                // xchg: the register now holds the OLD memory value; the stored one is gone
                if (gi >= 0 && mn != "xchg") {
                    r.haveValue = true; r.value = regs[gi];
                    if (wd < 8) r.value &= (1ull << (8 * wd)) - 1;
                    if (wd == 1 && (!strcmp(cs_reg_name(h, s.reg), "ah") || !strcmp(cs_reg_name(h, s.reg), "bh"))) r.haveValue = false;
                }
            }
        }
    };
    if (fn && rip > fn && rip - fn < 0x100000) {
        size_t len = (size_t)(rip - fn);
        std::vector<uint8_t> buf(len + 16);
        if (livetgt::Read(t.pid, fn, buf.data(), len) == len) {
            cs_insn* in = nullptr;
            size_t n = cs_disasm(h, buf.data(), len, fn, 0, &in);
            for (size_t i = 0; i < n; ++i) if (in[i].address + in[i].size == rip) { take(&in[i], true); break; }
            if (n) cs_free(in, n);
        }
    }
    if (r.text.empty()) {
        uint8_t buf[16] = {};
        if (livetgt::Read(t.pid, rip - 15, buf, 15) == 15) {
            for (int k = 15; k >= 1 && r.text.empty(); --k) {
                cs_insn* in = nullptr;
                size_t n = cs_disasm(h, buf + 15 - k, (size_t)k, rip - (uint64_t)k, 1, &in);
                if (n == 1 && in[0].size == (uint16_t)k) {
                    bool mem = false; for (uint8_t o = 0; o < in[0].detail->x86.op_count; ++o) mem |= in[0].detail->x86.operands[o].type == X86_OP_MEM;
                    if (mem) { take(&in[0], false); r.text += "  ?"; }
                }
                if (n) cs_free(in, n);
            }
        }
    }
    cs_close(&h);
    return r;
}

// perf REGS_USER order (AX BX CX DX SI DI BP SP IP R8..R15) -> liveunwind order + rip
void DecodeRegs(const uint64_t* r, uint64_t out[16], uint64_t& rip) {
    out[0] = r[0]; out[1] = r[2]; out[2] = r[3]; out[3] = r[1]; out[4] = r[7]; out[5] = r[6]; out[6] = r[4]; out[7] = r[5];
    for (int i = 0; i < 8; ++i) out[8 + i] = r[9 + i];
    rip = r[8];
}

struct Hit { uint64_t t = 0; int tid = 0; uint64_t rip = 0; std::vector<uint64_t> stack; uint64_t regs[16] = {0}; bool haveRegs = false; uint64_t now = 0; bool haveNow = false; };

void Usage() {
    fprintf(stderr,
        "usage: reverseme whowrites <exe|pid> <address> [len] [--dur S] [--rw] [--max-hits N] [--threads L]\n"
        "                           [--frames N] [--stack-bytes N] [--log N] [--json]\n"
        "  <address>  0xADDR | MODULE+0xRVA | MODULE!name ; len 1, 2, 4 or 8 (default 8), aligned to len\n");
}

} // namespace

int WhoWrites(const std::vector<std::string>& args) {
    std::vector<std::string> pos;
    double dur = 10; bool rw = false, json = false; uint64_t maxHits = 200000; int frames = 8, stackBytes = 8192, logN = 12;
    std::set<int> onlyTids;
    for (size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        auto val = [&](const char* what) -> std::string { if (i + 1 >= args.size()) { fprintf(stderr, "whowrites: %s needs a value\n", what); exit(2); } return args[++i]; };
        if (a == "--dur") { dur = livetgt::Seconds(val("--dur")); if (dur <= 0) { fprintf(stderr, "whowrites: bad --dur\n"); return 2; } }
        else if (a == "--rw" || a == "--access") rw = true;
        else if (a == "--json") json = true;
        else if (a == "--max-hits") maxHits = strtoull(val("--max-hits").c_str(), nullptr, 0);
        else if (a == "--frames") frames = std::max(1, atoi(val("--frames").c_str()));
        else if (a == "--stack-bytes") stackBytes = std::max(512, atoi(val("--stack-bytes").c_str()));
        else if (a == "--log") logN = std::max(0, atoi(val("--log").c_str()));
        else if (a == "--threads") { std::stringstream ss(val("--threads")); std::string x; while (std::getline(ss, x, ',')) if (!x.empty()) onlyTids.insert(atoi(x.c_str())); }
        else if (a == "-h" || a == "--help") { Usage(); return 0; }
        else if (a.size() > 2 && a[0] == '-' && a[1] == '-') { fprintf(stderr, "whowrites: unknown option %s\n", a.c_str()); Usage(); return 2; }
        else pos.push_back(a);
    }
    if (pos.size() < 2 || pos.size() > 3) { Usage(); return 2; }
    int len = pos.size() == 3 ? atoi(pos[2].c_str()) : 8;
    if (len != 1 && len != 2 && len != 4 && len != 8) { fprintf(stderr, "whowrites: len must be 1, 2, 4 or 8 (a hardware breakpoint)\n"); return 2; }

    int pid = FindWinePid(pos[0]);
    if (pid <= 0) { fprintf(stderr, "whowrites: no running process for '%s'\n", pos[0].c_str()); return 2; }
    livetgt::Target t; std::string err;
    if (!t.open(pid, json, err)) { fprintf(stderr, "whowrites: %s\n", err.c_str()); return 2; }
    uint64_t addr = 0;
    {
        std::string e = pos[1];
        bool bareHex = e.find_first_not_of("0123456789abcdefABCDEF") == std::string::npos;
        if (bareHex) e = "0x" + e;
        if (!t.res.resolveName(e, addr, err)) { fprintf(stderr, "whowrites: %s: %s\n", pos[1].c_str(), err.c_str()); return 2; }
    }
    if (addr % (uint64_t)len) { fprintf(stderr, "whowrites: %s is not aligned to %d bytes (x86 debug registers need it); watch the aligned address 0x%llx with a wider len\n", Hex(addr).c_str(), len, (unsigned long long)(addr & ~(uint64_t)(len - 1))); return 2; }
    uint64_t probe = 0;
    if (livetgt::Read(pid, addr, &probe, (size_t)len) != (size_t)len) fprintf(stderr, "whowrites: warning: %s is not readable now (unmapped?); watching anyway\n", Hex(addr).c_str());

    std::vector<Hit> hits; uint64_t lost = 0, total = 0, throttled = 0;
    std::string where = t.label(addr, true);
    g_wwStop = 0;
#ifdef _WIN32
    // ---- one HW data breakpoint per thread through the debug API: the program waits while a hit is read ----
    (void)stackBytes; signal(SIGINT, WwOnSigint);
    uint64_t t0 = NowNs();
    auto onStart = [&](int n) {
        t0 = NowNs();
        if (!json) fprintf(stderr, "whowrites: pid %d, %s (%s) len %d, %s, %d threads watched, user-mode writes only, up to %.1f s (Ctrl-C ends early)\n",
                           pid, Hex(addr).c_str(), where.c_str(), len, rw ? "read+write" : "write", n, dur);
    };
    auto onHit = [&](const livewatch::Hit& w) {
        ++total; Hit h; h.t = w.t; h.tid = w.tid; h.rip = w.rip; memcpy(h.regs, w.regs, sizeof h.regs); h.haveRegs = true;
        for (auto& f : liveunwind::Walk(w.regs, w.rip, t.ranges, t.reader(), frames, t.wc)) h.stack.push_back(f.pc);
        if (h.stack.empty()) h.stack.push_back(h.rip);
        h.haveNow = livetgt::Read(pid, addr, &h.now, (size_t)len) == (size_t)len;
        hits.push_back(std::move(h));
    };
    if (!livewatch::Watch(pid, addr, len, rw, onlyTids, &g_wwStop, dur, maxHits, onStart, onHit, err)) { fprintf(stderr, "whowrites: %s\n", err.c_str()); return 2; }
#else
    // ---- one HW data breakpoint per thread, sampled with user regs + a stack copy ----
    const size_t pageSz = (size_t)sysconf(_SC_PAGESIZE);
    const int nPages = 64;
    const uint64_t regMask = [] { uint64_t m = 0; for (int i = 0; i <= 8; ++i) m |= 1ull << i; for (int i = 16; i <= 23; ++i) m |= 1ull << i; return m; }();
    const int nRegs = __builtin_popcountll(regMask);
    struct Ev { int fd; void* mm; int tid; size_t len; };
    std::vector<Ev> evs; std::set<int> tried; int refused = 0, kernelToo = -1; int lastErrno = 0;
    auto openFor = [&](int tid) {
        struct perf_event_attr a; memset(&a, 0, sizeof a);
        a.type = PERF_TYPE_BREAKPOINT; a.size = sizeof a;
        a.bp_type = rw ? HW_BREAKPOINT_RW : HW_BREAKPOINT_W; a.bp_addr = addr; a.bp_len = (uint64_t)len;
        a.sample_period = 1;
        a.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_TID | PERF_SAMPLE_TIME | PERF_SAMPLE_REGS_USER | PERF_SAMPLE_STACK_USER;
        a.sample_regs_user = regMask; a.sample_stack_user = (uint32_t)(stackBytes & ~7);
        a.disabled = 1; a.exclude_hv = 1; a.wakeup_events = 1;
        a.use_clockid = 1; a.clockid = CLOCK_MONOTONIC;
        int fd = -1;
        if (kernelToo != 0) {   // writes the kernel makes for the thread (read() into the buffer, ...) too, when allowed
            a.exclude_kernel = 0; fd = (int)syscall(SYS_perf_event_open, &a, tid, -1, -1, 0);
            if (fd >= 0) kernelToo = 1; else if (kernelToo < 0 && (errno == EACCES || errno == EPERM)) kernelToo = 0;
        }
        if (fd < 0) { a.exclude_kernel = 1; fd = (int)syscall(SYS_perf_event_open, &a, tid, -1, -1, 0); }
        if (fd < 0) { ++refused; lastErrno = errno; return; }
        size_t mlen = (size_t)(nPages + 1) * pageSz;
        void* m = mmap(nullptr, mlen, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (m == MAP_FAILED) { close(fd); ++refused; lastErrno = errno; return; }
        evs.push_back({ fd, m, tid, mlen });
        ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
    };
    auto scan = [&]() {
        char td[64]; snprintf(td, sizeof td, "/proc/%d/task", pid);
        DIR* d = opendir(td); if (!d) return;
        while (dirent* e = readdir(d)) {
            if (e->d_name[0] == '.') continue;
            int tid = atoi(e->d_name); if (!tid || tried.count(tid)) continue;
            if (!onlyTids.empty() && !onlyTids.count(tid)) continue;
            tried.insert(tid); openFor(tid);
        }
        closedir(d);
    };
    scan();
    if (evs.empty()) {
        fprintf(stderr, "whowrites: no thread accepted the breakpoint (%s). Needs perf_event_paranoid <= 2 and ptrace access to the\n"
                        "  target; ENOSPC = all four debug registers of the thread are taken (a debugger or `bp write` is using them)\n", strerror(lastErrno));
        return 2;
    }
    if (!json)
        fprintf(stderr, "whowrites: pid %d, %s (%s) len %d, %s, %zu threads watched%s%s, up to %.1f s (Ctrl-C ends early)\n",
                pid, Hex(addr).c_str(), where.c_str(), len, rw ? "read+write" : "write", evs.size(),
                refused ? (", " + std::to_string(refused) + " refused").c_str() : "",
                kernelToo == 1 ? ", kernel writes included" : ", user-mode writes only", dur);

    struct sigaction sa{}; sa.sa_handler = WwOnSigint; sigaction(SIGINT, &sa, nullptr);
    std::vector<char> lin;
    const uint64_t t0 = NowNs(); uint64_t lastScan = t0;
    while (!g_wwStop && total < maxHits) {
        uint64_t now = NowNs();
        if ((double)(now - t0) / 1e9 >= dur) break;
        std::vector<pollfd> pf; for (auto& e : evs) pf.push_back({ e.fd, POLLIN, 0 });
        poll(pf.data(), pf.size(), 50);
        for (auto& e : evs) {
            auto* mp = (perf_event_mmap_page*)e.mm;
            uint64_t head = __atomic_load_n(&mp->data_head, __ATOMIC_ACQUIRE), tail = mp->data_tail;
            char* ring = (char*)e.mm + pageSz; const uint64_t dsz = (uint64_t)nPages * pageSz;
            while (tail < head) {
                auto* eh = (perf_event_header*)(ring + (tail % dsz));
                uint16_t sz = eh->size; if (!sz) break;
                if ((tail % dsz) + sz > dsz) {
                    lin.resize(sz); size_t first = (size_t)(dsz - (tail % dsz));
                    memcpy(lin.data(), ring + (tail % dsz), first); memcpy(lin.data() + first, ring, sz - first);
                    eh = (perf_event_header*)lin.data();
                }
                const char* p = (const char*)eh + sizeof(perf_event_header); const char* end = (const char*)eh + sz;
                auto need = [&](size_t n) { return n <= (size_t)(end - p); };
                if (eh->type == PERF_RECORD_SAMPLE) [&] {
                    if (!need(8)) return; uint64_t ip = *(const uint64_t*)p; p += 8; (void)ip;
                    if (!need(8)) return; int stid = (int)((const uint32_t*)p)[1]; p += 8;
                    if (!need(8)) return; uint64_t tm = *(const uint64_t*)p; p += 8;
                    if (!need(8)) return; uint64_t abi = *(const uint64_t*)p; p += 8;
                    int nr = abi ? nRegs : 0; if (!need(8 * (size_t)nr)) return;
                    const uint64_t* ru = (const uint64_t*)p; p += 8 * nr;
                    if (!need(8)) return; uint64_t ss = *(const uint64_t*)p; p += 8;
                    if (!need(ss)) return; const char* sd = p; p += ss;
                    uint64_t dyn = 0; if (ss) { if (!need(8)) return; dyn = *(const uint64_t*)p; p += 8; }
                    ++total;
                    Hit h; h.t = tm; h.tid = stid;
                    if (!abi) { hits.push_back(h); return; }
                    if (dyn > ss) dyn = ss;
                    uint64_t regs[16], rip; DecodeRegs(ru, regs, rip); h.rip = rip;
                    const uint64_t sp = regs[4];
                    auto rdS = [&](uint64_t aa, void* bb, size_t nn) -> size_t {
                        if (aa >= sp && aa - sp <= dyn && nn <= dyn - (aa - sp)) { memcpy(bb, sd + (aa - sp), nn); return nn; }
                        return livetgt::Read(pid, aa, bb, nn);
                    };
                    std::vector<liveunwind::Frame> fr;
                    if (!t.imageOf(rip)) {
                        uint64_t r2[16], rip2 = 0;
                        if (liveunwind::WineSyscallFrame(rdS, sp, t.ranges, r2, rip2, (size_t)std::max<uint64_t>(dyn, 32768))) {
                            liveunwind::Frame nf; nf.pc = rip; fr.push_back(nf);
                            auto rest = liveunwind::Walk(r2, rip2, t.ranges, rdS, frames, t.wc);
                            fr.insert(fr.end(), rest.begin(), rest.end());
                        }
                    }
                    if (fr.empty()) fr = liveunwind::Walk(regs, rip, t.ranges, rdS, frames, t.wc);
                    for (auto& f : fr) h.stack.push_back(f.pc);
                    if (h.stack.empty()) h.stack.push_back(rip);
                    memcpy(h.regs, regs, sizeof regs); h.haveRegs = true;
                    h.haveNow = livetgt::Read(pid, addr, &h.now, (size_t)len) == (size_t)len;
                    hits.push_back(std::move(h));
                }();
                else if (eh->type == PERF_RECORD_LOST && need(16)) lost += ((const uint64_t*)p)[1];
                else if (eh->type == PERF_RECORD_THROTTLE) ++throttled;
                tail += sz;
            }
            __atomic_store_n(&mp->data_tail, head, __ATOMIC_RELEASE);
        }
        if (NowNs() - lastScan > 250000000ull) { lastScan = NowNs(); scan(); }
    }
    for (auto& e : evs) { ioctl(e.fd, PERF_EVENT_IOC_DISABLE, 0); munmap(e.mm, e.len); close(e.fd); }
#endif
    const double secs = (double)(NowNs() - t0) / 1e9;

    // ---- group by the writing instruction (rip) and its stack ----
    struct Group { uint64_t rip = 0; uint64_t n = 0; std::set<int> tids; std::map<uint64_t, uint64_t> values; std::vector<uint64_t> stack; uint64_t first = 0, last = 0; Insn insn; uint64_t regs[16] = {0}; };
    std::map<uint64_t, Group> groups;    // key: rip ^ hash(stack)
    std::map<uint64_t, Insn> insnCache;
    std::map<int, std::string> names;
    auto nameOf = [&](int tid) -> std::string { auto it = names.find(tid); if (it != names.end()) return it->second; return names[tid] = ThreadName(pid, tid); };
    // the stored value per hit needs the hit's registers: re-derive from the cached operand form
    auto valueOf = [&](const Hit& h, const Insn& in) -> std::pair<bool, uint64_t> {
        if (!h.haveRegs || !in.haveValue) return { h.haveNow, h.now };
        Insn x = WriterInsn(t, in.exact ? t.funcStart(h.rip - 1) : 0, h.rip, h.regs);
        if (x.haveValue) return { true, x.value };
        return { false, h.now };
    };
    for (auto& h : hits) {
        size_t nfr = h.stack.size();
        uint64_t key = h.rip * 0x9E3779B97F4A7C15ull;
        for (size_t i = 1; i < nfr; ++i) key = (key ^ h.stack[i]) * 0x100000001B3ull;
        Group& g = groups[key];
        if (!g.n) {
            g.rip = h.rip; g.first = h.t; g.stack.assign(h.stack.begin(), h.stack.begin() + (long)nfr);
            memcpy(g.regs, h.regs, sizeof g.regs);
            auto it = insnCache.find(h.rip);
            if (it == insnCache.end()) it = insnCache.emplace(h.rip, h.rip ? WriterInsn(t, t.funcStart(h.rip - 1), h.rip, g.regs) : Insn{}).first;
            g.insn = it->second;
        }
        ++g.n; g.last = h.t; g.tids.insert(h.tid);
        if (g.values.size() < 64) {
            auto v = h.rip ? valueOf(h, g.insn) : std::make_pair(h.haveNow, h.now);
            if (v.first) g.values[v.second]++;
        }
    }
    std::vector<Group*> order; for (auto& [k, g] : groups) order.push_back(&g);
    std::sort(order.begin(), order.end(), [](const Group* a, const Group* b) { return a->n > b->n; });

    if (json) {
        for (auto& h : hits) {
            size_t nfr = h.stack.size();
            printf("{\"t\":%.6f,\"tid\":%d,\"thread\":\"%s\",\"rip\":\"%s\"", (double)(h.t - (hits.empty() ? 0 : hits[0].t)) / 1e9, h.tid, nameOf(h.tid).c_str(), Hex(h.rip).c_str());
            auto it = insnCache.find(h.rip);
            if (it != insnCache.end()) {
                auto v = valueOf(h, it->second);
                std::string txt = it->second.text; for (auto& c : txt) if (c == '"' || c == '\\') c = '\'';
                printf(",\"insn\":\"%s\"", txt.c_str());
                if (v.first) printf(",\"value\":\"%s\"", Hex(v.second).c_str());
            }
            printf(",\"stack\":[");
            for (size_t i = 0; i < nfr; ++i) { std::string l = t.label(h.stack[i], i == 0); for (auto& c : l) if (c == '"' || c == '\\') c = '\''; printf("%s\"%s\"", i ? "," : "", l.c_str()); }
            printf("]}\n");
        }
        return 0;
    }

    printf("whowrites %s (%s) len %d: %llu %s in %.2f s by %zu distinct writer%s",
           Hex(addr).c_str(), where.c_str(), len, (unsigned long long)total, rw ? "accesses" : "writes", secs,
           order.size(), order.size() == 1 ? "" : "s");
    if (lost) printf(", %llu lost (ring overflow)", (unsigned long long)lost);
    if (throttled) printf(", throttled %llu times by the kernel (kernel.perf_event_max_sample_rate)", (unsigned long long)throttled);
    if (total >= maxHits) printf(", stopped at --max-hits %llu", (unsigned long long)maxHits);
    printf("\n");
    uint64_t cur = 0; if (livetgt::Read(pid, addr, &cur, (size_t)len) == (size_t)len) printf("value now: %s\n", Hex(cur).c_str());
    if (order.empty()) { printf("no thread wrote it in the window%s\n", rw ? " or read it" : ""); return 0; }
    int k = 0;
    for (Group* g : order) {
        ++k;
        printf("\n#%d  %llu hit%s (%.1f/s)  threads:", k, (unsigned long long)g->n, g->n == 1 ? "" : "s", (double)g->n / std::max(secs, 1e-3));
        int shown = 0;
        for (int tid : g->tids) { if (shown++ == 4) { printf(" +%zu", g->tids.size() - 4); break; } std::string nm = nameOf(tid); printf(" %d%s%s%s", tid, nm.empty() ? "" : "(", nm.c_str(), nm.empty() ? "" : ")"); }
        printf("\n");
        if (!g->insn.text.empty()) printf("    %s  %s\n", g->rip ? t.label(g->insn.at, true).c_str() : "?", g->insn.text.c_str());
        if (!g->values.empty()) {
            std::vector<std::pair<uint64_t, uint64_t>> vs(g->values.begin(), g->values.end());
            std::sort(vs.begin(), vs.end(), [](auto& a, auto& b) { return a.second > b.second; });
            printf("    %s:", g->insn.haveValue ? "wrote" : "value after");
            for (size_t i = 0; i < vs.size() && i < 6; ++i) printf(" %s%s", Hex(vs[i].first).c_str(), vs[i].second > 1 ? (" x" + std::to_string(vs[i].second)).c_str() : "");
            if (vs.size() > 6) printf(" (+%zu more)", vs.size() - 6);
            printf("\n");
        }
        // frame 0 is where the trap left the thread (after the store): show the store itself when it decoded
        for (size_t i = 0; i < g->stack.size(); ++i)
            printf("    %s %s\n", i == 0 ? "at" : "<-", t.label(i == 0 && g->insn.at ? g->insn.at : g->stack[i], i == 0).c_str());
    }
    if (logN > 0 && hits.size() > 1) {
        printf("\nfirst %zu hits in order:\n", std::min<size_t>((size_t)logN, hits.size()));
        for (size_t i = 0; i < hits.size() && i < (size_t)logN; ++i) {
            const Hit& h = hits[i];
            auto it = insnCache.find(h.rip);
            auto v = it != insnCache.end() ? valueOf(h, it->second) : std::make_pair(h.haveNow, h.now);
            printf("  +%9.6f s  %6d %-16s %-18s %s\n", (double)(h.t - hits[0].t) / 1e9, h.tid, nameOf(h.tid).c_str(),
                   v.first ? Hex(v.second).c_str() : "?", h.rip ? t.label(it != insnCache.end() && it->second.at ? it->second.at : h.rip, true).c_str() : "(no registers)");
        }
    }
    return 0;
}

} // namespace live
