// live/DebugLinux.cpp -- the debugger's Linux backend (ptrace): attach, events, stopping and resuming threads, single
// steps, debug registers, exceptions through Wine's dispatcher. The shared part is Debug.cpp; see Debug.h.
#include "mem/Mem.h"
#include "live/Debug.h"
#ifndef _WIN32
#include "live/DebugInt.h"
#include "live/Inject.h"
#include "live/QueuedTrap.h"
#include <algorithm>
#include <utility>
#include <cstring>
#include <fstream>
#include <sstream>
#include <cerrno>
#include <ctime>
#include <sys/stat.h>
#include <csignal>
#include <cstddef>
#include <dirent.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>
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
#define DR_OFF(i) (offsetof(struct user, u_debugreg) + (i) * sizeof(long))

namespace livedbg {

// ---- registers ---------------------------------------------------------------------------------------------------
bool Debugger::getRegs(int tid, user_regs_struct& r) { return ptrace(PTRACE_GETREGS, tid, 0, &r) == 0; }
bool Debugger::setRegs(int tid, const user_regs_struct& r) { return ptrace(PTRACE_SETREGS, tid, 0, &r) == 0; }
bool Debugger::getFpRegs(int tid, user_fpregs_struct& f) { return ptrace(PTRACE_GETFPREGS, tid, 0, &f) == 0; }
uint64_t Debugger::takeDr6(int tid) {
    errno = 0; uint64_t dr6 = (uint64_t)ptrace(PTRACE_PEEKUSER, tid, (void*)DR_OFF(6), 0);
    if (dr6 & 0xF) ptrace(PTRACE_POKEUSER, tid, (void*)DR_OFF(6), 0);
    return dr6;
}
// One instruction. A thread that was asked to stop while it was reporting something else still owes that stop: it comes
// first, before the thread has moved.
static int StepWait(int tid, int sig) {
    int st = 0;
    for (int i = 0; i < 8; ++i, sig = 0) {
        ptrace(PTRACE_SINGLESTEP, tid, 0, (void*)(long)sig);
        if (waitpid(tid, &st, __WALL) != tid || !WIFSTOPPED(st) || ((unsigned)st >> 16) != PTRACE_EVENT_STOP) break;
    }
    return st;
}
void Debugger::stepPastTemp(int tid) { StepWait(tid, 0); }
// While a launched program is not mapped yet its main thread stops at every system call (findImage).
__ptrace_request Debugger::goHow(int tid) const { return tid == pid_ && !startExe_.empty() ? PTRACE_SYSCALL : PTRACE_CONT; }
void Debugger::passTrap(int tid) { contThread(tid, SIGTRAP); }

// ---- attach / detach ---------------------------------------------------------------------------------------------
std::string Debugger::attach(int pid) {
    mem::Spare() = true;   // ending here could take the other program along
    return post([this, pid] {
        if (pid_ == pid && state_ != State::Exited) return std::string("\"ok\":true,\"already\":true");
        if (pid_) detach();
        std::vector<int> tids;
        if (DIR* d = opendir(("/proc/" + std::to_string(pid) + "/task").c_str())) {
            while (dirent* e = readdir(d)) if (isdigit((unsigned char)e->d_name[0])) tids.push_back(atoi(e->d_name));
            closedir(d);
        }
        if (tids.empty()) return Fail("process " + std::to_string(pid) + " has no threads (gone?)");
        th_.clear();
        // a new debugging session: the last one's breakpoints were for that process (removed at its detach); the
        // ones in module files come back from the saved session (the server restores them after this)
        { std::lock_guard<std::mutex> g(bpMu_); bps_.clear(); }
        exc_ = Exc{}; passOnce_.clear(); threadNames_.clear(); pendingLoads_.clear(); suspended_.clear();
        for (int t : tids) {
            if (ptrace(PTRACE_SEIZE, t, 0, (void*)(long)(PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC | PTRACE_O_TRACESYSGOOD)) != 0) {
                int e = errno;
                for (auto& [x, _] : th_) {   // only a stopped thread can be let go; one that is ending may never stop
                    int st = 0; ptrace(PTRACE_INTERRUPT, x, 0, 0);
                    for (int i = 0; i < 50 && waitpid(x, &st, __WALL | WNOHANG) == 0; ++i) usleep(1000);
                    ptrace(PTRACE_DETACH, x, 0, 0);
                }
                th_.clear();
                return Fail(std::string("cannot debug process ") + std::to_string(pid) + ": " + strerror(e) +
                            (e == EPERM ? " (Linux allows it for programs started from this app -- Launch -- or with ptrace permission:"
                                          " sudo setcap cap_sys_ptrace=eip <reverseme>)" : ""));
            }
            th_[t] = Th{ t };
        }
        pid_ = pid; mainTid_ = pid; startExe_.clear(); oldSw_.clear(); sysInsn_ = 0; state_ = State::Running; cur_ = pid; reason_.clear();
        pushLog("attached the debugger to process " + std::to_string(pid) + " (" + std::to_string(th_.size()) + " thread(s))");
        return std::string("\"ok\":true,\"threads\":") + std::to_string(th_.size());
    });
}

std::string Debugger::detach() {
    return post([this] {
        if (!pid_) return std::string("\"ok\":true");
        if (state_ == State::Running) stopAll(0);
        recordReset();
        rewindQueued();
        {
            std::lock_guard<std::mutex> g(bpMu_);
            for (auto& [id, b] : bps_) if (b.inserted) remove(b);
            if (tempInserted_) { wr_(tempAddr_, &tempOrig_, 1); tempInserted_ = false; }
        }
        for (auto& [t, x] : th_) {
            for (int i = 0; i < 4; ++i) ptrace(PTRACE_POKEUSER, t, (void*)DR_OFF(i), 0);
            ptrace(PTRACE_POKEUSER, t, (void*)DR_OFF(7), 0);
            int sig = x.resumeSig;
            if (x.pending > 0 && WIFSTOPPED(x.pending) && (x.pending >> 16) == 0 && WSTOPSIG(x.pending) != SIGTRAP) sig = WSTOPSIG(x.pending);
            ptrace(PTRACE_DETACH, t, 0, (void*)(long)sig);
        }
        th_.clear(); deferred_.clear(); suspended_.clear();
        { std::lock_guard<std::mutex> g(bpMu_); for (auto& [id, b] : bps_) { b.inserted = false; b.slot = -1; } }
        pushLog("detached; breakpoints removed, the program runs on");
        pid_ = 0; state_ = State::Detached; outTid_ = 0; tempAddr_ = 0;
        return std::string("\"ok\":true");
    });
}

std::string Debugger::threadName(int tid) {
    if (auto it = threadNames_.find(tid); it != threadNames_.end()) return it->second;
    std::ifstream f("/proc/" + std::to_string(pid_) + "/task/" + std::to_string(tid) + "/comm"); std::string n; std::getline(f, n); return n;
}

// ---- events ------------------------------------------------------------------------------------------------------
void Debugger::pump() {
    while (!deferred_.empty() && state_ == State::Running) { auto [t, st] = deferred_.front(); deferred_.pop_front(); onEvent(t, st); }
    for (int n = 0; n < 64 && state_ == State::Running; ++n) {
        int st = 0;
        int t = waitpid(-1, &st, __WALL | WNOHANG);
        if (t <= 0) break;
        onEvent(t, st);
    }
}

void Debugger::contThread(int tid, int sig) {
    auto it = th_.find(tid); if (it == th_.end()) return;
    if (ptrace(goHow(tid), tid, 0, (void*)(long)sig) == 0) { it->second.stopped = false; it->second.pending = -1; it->second.resumeSig = 0; }
}

void Debugger::onEvent(int tid, int st) {
    auto it = th_.find(tid);
    if (WIFEXITED(st) || WIFSIGNALED(st)) {
        if (it != th_.end()) th_.erase(it);
        if (tid == pid_) {
            state_ = State::Exited; reason_ = WIFEXITED(st) ? "the process exited (code " + std::to_string(WEXITSTATUS(st)) + ")" : "the process was killed";
            pushLog(reason_);
        }
        return;
    }
    if (!WIFSTOPPED(st)) return;
    int ev = (unsigned)st >> 16, sig = WSTOPSIG(st);
    if (it == th_.end()) {   // a new thread reported before its parent's clone event
        th_[tid] = Th{ tid, true };
        for (auto& [id, b] : bps_) if (b.inserted && b.kind != Kind::Sw) setDr(tid, b, true);
        contThread(tid, 0);
        return;
    }
    it->second.stopped = true;
    if (ev == PTRACE_EVENT_CLONE) {
        unsigned long nt = 0; ptrace(PTRACE_GETEVENTMSG, tid, 0, &nt);
        if (nt && !th_.count((int)nt)) th_[(int)nt] = Th{ (int)nt, false };   // its own first stop arrives as an event stop
        contThread(tid, 0);
        return;
    }
    if (ev == PTRACE_EVENT_EXEC) {
        // a new program image in the same process (wine -> wine-preloader): the other threads are gone, the address
        // space is new (software breakpoints went with it), the debug registers were cleared: re-arm the hardware ones
        th_.clear(); th_[pid_] = Th{ pid_, true };
        sysInsn_ = 0; recOff_ = -1; pendingLoads_.clear(); oldSw_.clear();
        { std::lock_guard<std::mutex> g(bpMu_); for (auto& [id, b] : bps_) if (b.kind == Kind::Sw) b.inserted = false; }
        for (auto& [id, b] : bps_) if (b.inserted && b.kind != Kind::Sw) setDr(pid_, b, true);
        char exe[512] = {}; ssize_t n = readlink(("/proc/" + std::to_string(pid_) + "/exe").c_str(), exe, sizeof exe - 1); (void)n;
        pushLog(std::string("the process ran a new program: ") + exe);
        contThread(pid_, 0);
        return;
    }
    if (ev == PTRACE_EVENT_STOP) {
        // a new thread's first stop (or a group stop): the hardware breakpoints go to it, then it runs
        for (auto& [id, b] : bps_) if (b.inserted && b.kind != Kind::Sw) setDr(tid, b, true);
        contThread(tid, 0);
        return;
    }
    if (sig == (SIGTRAP | 0x80)) { findImage(tid); contThread(tid, 0); return; }   // a system call, while the program is being mapped
    if (sig == SIGTRAP) { onTrap(tid); return; }
    // a signal of the program's own (Wine raises exceptions this way, and uses signals between its threads): pass it
    if (sig == SIGSEGV || sig == SIGILL || sig == SIGFPE || sig == SIGBUS) {
        user_regs_struct r{}; getRegs(tid, r);
        pushLog("thread " + std::to_string(tid) + ": signal " + std::to_string(sig) + " at " + Hex(r.rip) + " (passed to the program: Wine turns it into an exception)");
    }
    contThread(tid, sig);
}

// Stop every running thread except `except` (already stopped). A thread that had another stop queued keeps it as
// `pending`: it is handled (a breakpoint hit) or delivered (a signal) when the program continues.
void Debugger::stopAll(int except) {
    // stops taken off the queue's threads but not handled yet: they belong to their threads again, or those would run on past them
    for (auto& [t, st] : deferred_) if (auto it = th_.find(t); it != th_.end() && it->second.pending < 0) it->second.pending = st;
    deferred_.clear();
    std::vector<int> ask;
    for (auto& [t, x] : th_) if (!x.stopped && t != except) { if (ptrace(PTRACE_INTERRUPT, t, 0, 0) == 0) ask.push_back(t); }
    for (int t : ask) {
        int st = 0;
        if (waitpid(t, &st, __WALL) < 0) { th_.erase(t); continue; }
        st = TakeQueuedTrap(t, st);
        if (WIFEXITED(st) || WIFSIGNALED(st)) { onEvent(t, st); continue; }
        auto& x = th_[t]; x.stopped = true;
        bool interrupt = WIFSTOPPED(st) && ((unsigned)st >> 16) == PTRACE_EVENT_STOP;
        if (!interrupt) { x.pending = st; x.order = ++queued_; }
    }
    if (except && th_.count(except)) th_[except].stopped = true;
}

// A thread whose int3 hit is still queued has rip one byte into the instruction. Whoever looks at it, or steps it, needs
// the instruction itself; the hit is queued again when the program continues.
void Debugger::rewindQueued() {
    for (auto& [t, x] : th_) {
        if (!x.stopped || x.pending < 0 || !WIFSTOPPED(x.pending) || ((unsigned)x.pending >> 16) || WSTOPSIG(x.pending) != SIGTRAP) continue;
        user_regs_struct r{}; if (!getRegs(t, r)) continue;
        bool ours = (tempInserted_ && tempAddr_ == r.rip - 1) || wasOurs(r.rip - 1);
        for (auto& [id, b] : bps_) if (b.inserted && b.kind == Kind::Sw && b.addr == r.rip - 1) ours = true;
        if (!ours) continue;
        r.rip -= 1; setRegs(t, r); x.pending = -1; x.backAt = r.rip;
    }
}

void Debugger::requeue(int tid) {
    auto it = th_.find(tid); if (it == th_.end() || !it->second.backAt) return;
    uint64_t at = std::exchange(it->second.backAt, 0);
    user_regs_struct r{}; if (it->second.pending >= 0 || !getRegs(tid, r) || r.rip != at) return;   // moved meanwhile
    bool there = tempInserted_ && tempAddr_ == at;
    for (auto& [id, b] : bps_) if (b.inserted && b.kind == Kind::Sw && b.addr == at) there = true;
    if (!there) return;   // the breakpoint was removed: it just runs on
    r.rip += 1; setRegs(tid, r); it->second.pending = (SIGTRAP << 8) | 0x7F;
}

// Continue every thread: a thread sitting on one of our int3s steps past it first (everyone else still stopped, so no
// thread can run through the address while the byte is out), a thread at a hardware execute breakpoint gets RF.
void Debugger::resumeAll() {
    exc_.valid = false; ran_ = Ran::Free;
    for (auto& [t, x] : th_) if (x.stopped && !suspended_.count(t)) requeue(t);
    for (auto& [t, x] : th_) if (x.stopped && x.pending < 0 && !suspended_.count(t)) stepOverBpAt(t);
    state_ = State::Running;
    std::vector<std::pair<int, int>> later;
    for (auto& [t, x] : th_) {
        if (!x.stopped || suspended_.count(t)) continue;   // a suspended thread stays put (with anything pending)
        if (x.pending >= 0) { later.push_back({ t, x.pending }); x.pending = -1; continue; }   // handled as if it had just happened
        int sig = x.resumeSig;
        if (ptrace(goHow(t), t, 0, (void*)(long)sig) == 0) { x.stopped = false; x.resumeSig = 0; }
    }
    std::stable_sort(later.begin(), later.end(), [&](auto& a, auto& b) { return th_[a.first].order < th_[b.first].order; });   // oldest first, so that no thread waits for ever
    for (auto& p : later) deferred_.push_back(p);
}

void Debugger::stepOverBpAt(int tid) {
    user_regs_struct r{}; if (!getRegs(tid, r)) return;
    std::lock_guard<std::mutex> g(bpMu_);
    for (auto& [id, b] : bps_) {
        if (!b.inserted) continue;
        if (b.kind == Kind::HwExec && b.addr == r.rip) { r.eflags |= 0x10000; setRegs(tid, r); }   // RF: do not re-trigger
        if (b.kind == Kind::Sw && b.addr == r.rip) {
            wr_(b.addr, &b.orig, 1);
            int st = StepWait(tid, 0);
            uint8_t cc = 0xCC; wr_(b.addr, &cc, 1);
            if (WIFSTOPPED(st) && WSTOPSIG(st) != SIGTRAP) th_[tid].resumeSig = WSTOPSIG(st);
            if (WIFEXITED(st) || WIFSIGNALED(st)) onEvent(tid, st);
            return;
        }
    }
}

std::string Debugger::setExceptionHooks(uint64_t dispatcher, uint64_t unhandled, uint64_t raise) {
    return post([this, dispatcher, unhandled, raise]() -> std::string {
        if (!pid_) return Fail("the debugger is not attached");
        for (auto it = bps_.begin(); it != bps_.end();) {
            if (it->second.role) { std::lock_guard<std::mutex> g(bpMu_); if (it->second.inserted) remove(it->second); it = bps_.erase(it); } else ++it;
        }
        std::string note;
        for (auto [a, role] : { std::pair<uint64_t, int>{ dispatcher, 1 }, std::pair<uint64_t, int>{ unhandled, 2 }, std::pair<uint64_t, int>{ raise, 3 } }) {
            if (!a) continue;
            Bp b; b.id = nextId_++; b.kind = Kind::Sw; b.addr = a; b.role = role; b.action = Action::Break;
            bool ok; { std::lock_guard<std::mutex> g(bpMu_); ok = insert(b); }
            if (!ok) note += (note.empty() ? "" : "; ") + b.note;
            bps_[b.id] = b;
        }
        return std::string("\"ok\":true") + (note.empty() ? "" : ",\"note\":\"" + Esc(note) + "\"");
    });
}

// The thread is at one of the hidden exception breakpoints (rip already on the int3's address).
void Debugger::onException(int tid, int role) {
    user_regs_struct r{}; getRegs(tid, r);
    auto passOn = [&] { stopAll(tid); stepOverBpAt(tid); resumeAll(); };
    auto rd64 = [&](uint64_t a) { uint64_t v = 0; rd_(a, &v, 8); return v; };
    uint64_t ctx = 0, rec = 0;
    if (role == 1) {
        ctx = r.rsp;
        uint64_t crip = rd64(ctx + 0xF8);
        auto plausible = [&](int off) {
            uint32_t code = 0, n = 0; rd_(ctx + off, &code, 4); rd_(ctx + off + 0x18, &n, 4);
            return code != 0 && n <= 15 && rd64(ctx + off + 0x10) == crip;
        };
        if (recOff_ < 0 || !plausible(recOff_)) { recOff_ = -1; for (int off = 0x4D0; off <= 0x600; off += 8) if (plausible(off)) { recOff_ = off; break; } }
        if (recOff_ >= 0) rec = ctx + recOff_;
    } else if (role == 2) {
        rec = rd64(r.rcx); ctx = rd64(r.rcx + 8);   // EXCEPTION_POINTERS
    } else rec = r.rcx;                              // RtlRaiseException(EXCEPTION_RECORD*): no CONTEXT yet, the thread is where it was raised
    if (!rec || (!ctx && role != 3)) {
        pushLog("thread " + std::to_string(tid) + ": an exception at the dispatcher, but its record was not found (this Wine's layout): passed on");
        passOn(); return;
    }
    Exc e; e.tid = tid; e.unhandled = role == 2;
    rd_(rec, &e.code, 4); e.addr = rd64(rec + 0x10);
    uint32_t n = 0; rd_(rec + 0x18, &n, 4); n = std::min<uint32_t>(n, 15);
    for (uint32_t i = 0; i < n; ++i) e.params.push_back(rd64(rec + 0x20 + 8 * i));
    if (ctx) { e.ctx.resize(0x4D0); rd_(ctx, e.ctx.data(), e.ctx.size()); memcpy(e.ctxRegs, e.ctx.data() + 0x78, sizeof e.ctxRegs); memcpy(&e.ctxRip, e.ctx.data() + 0xF8, 8); }
    else e.hasCtx = false;
    e.hardware = IsHardware(e.code) && e.hasCtx;
    char code[16]; snprintf(code, sizeof code, "%08X", e.code);
    if (e.code == 0xC0000005 && e.params.size() >= 2) e.desc = std::string(e.params[0] == 1 ? "writing " : e.params[0] == 8 ? "executing " : "reading ") + Hex(e.params[1]);
    // the ones that are messages, not errors
    if (!e.unhandled && (e.code == 0x40010006 || e.code == 0x4001000A)) {
        std::string text;
        uint64_t len = e.params.size() >= 1 ? e.params[0] : 0, ptr = e.params.size() >= 2 ? e.params[1] : 0;
        if (e.code == 0x4001000A && e.params.size() >= 4) { len = e.params[2]; ptr = e.params[3]; }   // the ANSI copy of a wide string
        if (ptr && len) { text.resize((size_t)std::min<uint64_t>(len, 4000)); text.resize(rd_(ptr, &text[0], text.size())); }
        while (!text.empty() && (text.back() == '\n' || text.back() == '\r' || text.back() == 0)) text.pop_back();
        pushLog("debug output (thread " + std::to_string(tid) + "): " + text);
        passOn(); return;
    }
    if (!e.unhandled && e.code == 0x406D1388 && e.params.size() >= 3 && e.params[0] == 0x1000) {
        char nm[64] = {}; rd_(e.params[1], nm, sizeof nm - 1);
        int who = (int)(uint32_t)e.params[2] == -1 ? tid : (int)(uint32_t)e.params[2];
        if (who == -1 || (uint32_t)e.params[2] == 0xFFFFFFFF) who = tid;
        threadNames_[th_.count(who) ? who : tid] = nm;
        passOn(); return;
    }
    // a fault shown at its instruction comes back when the program continues: this time it is the program's
    if (!e.unhandled) {
        auto po = passOnce_.find(tid);
        if (po != passOnce_.end() && po->second.first == e.code && po->second.second == e.addr) {
            passOnce_.erase(po);
            pushLog("exception " + std::string(code) + " passed to the program");
            passOn(); return;
        }
    }
    std::string act;
    if (e.unhandled) act = breakUnhandled_ ? "break" : "log";
    else if (auto it = excRules_.find(e.code); it != excRules_.end()) act = it->second;
    else act = DefaultAction(e.code);
    std::string what = std::string(e.unhandled ? "unhandled exception " : "exception ") + code + (ExcName(e.code)[0] ? std::string(" (") + ExcName(e.code) + ")" : "")
                     + (e.desc.empty() ? "" : " " + e.desc) + " at " + Hex(e.addr) + ", thread " + std::to_string(tid);
    if (act == "ignore") { passOn(); return; }
    if (act != "break") { pushLog(what + ": passed to the program"); passOn(); return; }
    // break. A fault (or the program's int3): back to the instruction, with its registers, as Windows debuggers show
    // it; continuing re-runs it and the exception goes to the program then. Others stay at the dispatcher.
    if (e.hardware && !e.unhandled) {
        user_regs_struct u = r;
        const uint64_t* c = e.ctxRegs;
        u.rax = c[0]; u.rcx = c[1]; u.rdx = c[2]; u.rbx = c[3]; u.rsp = c[4]; u.rbp = c[5]; u.rsi = c[6]; u.rdi = c[7];
        u.r8 = c[8]; u.r9 = c[9]; u.r10 = c[10]; u.r11 = c[11]; u.r12 = c[12]; u.r13 = c[13]; u.r14 = c[14]; u.r15 = c[15];
        uint32_t ef = 0; memcpy(&ef, e.ctx.data() + 0x44, 4);
        u.rip = e.ctxRip; u.eflags = (ef & ~0x10100u) | 2;
        if (setRegs(tid, u)) {
            user_fpregs_struct f{}; memcpy(&f, e.ctx.data() + 0x100, std::min(sizeof f, (size_t)512));
            ptrace(PTRACE_SETFPREGS, tid, 0, &f);
            e.rewound = true;
            passOnce_[tid] = { e.code, e.addr };
        }
    }
    e.valid = true;
    exc_ = e;
    stopHere(tid, what);
}

std::string Debugger::setStartup(const std::string& exe, uint32_t entryRva, bool brk) {
    return post([this, exe, entryRva, brk]() -> std::string {
        if (!pid_) return Fail("the debugger is not attached");
        for (auto it = bps_.begin(); it != bps_.end();) { if (it->second.role == 6) { std::lock_guard<std::mutex> g(bpMu_); remove(it->second); it = bps_.erase(it); } else ++it; }
        struct stat st{}; if (stat(exe.c_str(), &st) != 0) return Fail("cannot find " + exe);
        startExe_ = exe; startInode_ = st.st_ino; startRva_ = entryRva; startUntil_ = time(nullptr) + 60;
        breakAtEntry_ = brk;
        return std::string("\"ok\":true");
    });
}

// A system call of the main thread ended: was it the mmap that brought the program in? Wine loads it wherever it likes
// (a program with ASLR moves), so its address is known only now; a hardware breakpoint waits at its entry point.
void Debugger::findImage(int tid) {
    if (startExe_.empty()) return;
    user_regs_struct r{}; if (!getRegs(tid, r)) return;
    bool mapped = r.orig_rax == 9 /* mmap */ && r.rax < (uint64_t)-4096 && (int)r.r8 >= 0;   // of a file, and it worked
    if (!mapped) {
        if (time(nullptr) > startUntil_) { pushLog("the program " + startExe_ + " was not loaded in this process: no stop at its entry point"); startExe_.clear(); }
        return;
    }
    std::ifstream f("/proc/" + std::to_string(pid_) + "/maps"); std::string line; uint64_t base = 0;
    while (!base && std::getline(f, line)) {
        unsigned long long lo = 0, inode = 0;
        if (sscanf(line.c_str(), "%llx-%*x %*s %*s %*s %llu", &lo, &inode) != 2 || inode != startInode_) continue;
        uint16_t mz = 0; if (rd_(lo, &mz, 2) == 2 && mz == 0x5A4D) base = lo;
    }
    if (!base) return;
    startExe_.clear();
    Bp b; b.id = nextId_++; b.kind = Kind::HwExec; b.addr = base + startRva_; b.role = 6; b.oneshot = true;
    bool ok; { std::lock_guard<std::mutex> g(bpMu_); ok = insert(b); if (ok) bps_[b.id] = b; }
    if (ok) for (auto& [t, x] : th_) if (x.stopped) setDr(t, b, true);
    if (!ok || !setDr(tid, b, true)) pushLog("cannot set the entry-point breakpoint at " + Hex(b.addr) + ": " + b.note);
}

std::string Debugger::setLoadHook(uint64_t a) {
    return post([this, a]() -> std::string {
        if (!pid_) return Fail("the debugger is not attached");
        for (auto& [id, b] : bps_) if (b.role == 4) return std::string("\"ok\":true");
        Bp b; b.id = nextId_++; b.kind = Kind::Sw; b.addr = a; b.role = 4;
        bool ok; { std::lock_guard<std::mutex> g(bpMu_); ok = insert(b); }
        if (!ok) return Fail("cannot hook LdrLoadDll: " + b.note);
        bps_[b.id] = b;
        return std::string("\"ok\":true");
    });
}

// The thread is at a hidden loader breakpoint: LdrLoadDll's entry (4), its return (5), the entry point (6).
void Debugger::onLoader(int tid, int role) {
    user_regs_struct r{}; getRegs(tid, r);
    auto passOn = [&] { stopAll(tid); stepOverBpAt(tid); resumeAll(); };
    auto rd64 = [&](uint64_t a) { uint64_t v = 0; rd_(a, &v, 8); return v; };
    if (role == 6) {
        for (auto it = bps_.begin(); it != bps_.end();) { if (it->second.role == 6) { std::lock_guard<std::mutex> g(bpMu_); remove(it->second); it = bps_.erase(it); } else ++it; }
        stopAll(tid); state_ = State::Stopped; cur_ = tid;
        pushLog("the program reached its entry point at " + Hex(r.rip));
        if (onLoad_) onLoad_("");
        if (breakAtEntry_) stopHere(tid, "entry point");
        else resumeAll();
        return;
    }
    if (role == 4) {   // LdrLoadDll(path, flags, UNICODE_STRING* name, HANDLE*): remember the name, catch its return
        std::string name;
        uint16_t len = 0; rd_(r.r8, &len, 2); uint64_t buf = rd64(r.r8 + 8);
        if (buf && len) { std::vector<uint16_t> w(std::min<uint16_t>(len, 1024) / 2); rd_(buf, w.data(), w.size() * 2); for (uint16_t c : w) name += c < 128 ? (char)c : '?'; }
        uint64_t ret = rd64(r.rsp);
        bool have = false;
        for (auto& [id, b] : bps_) if (b.role == 5 && b.addr == ret) have = true;
        if (!have && ret) { Bp b; b.id = nextId_++; b.kind = Kind::Sw; b.addr = ret; b.role = 5; bool ok; { std::lock_guard<std::mutex> g(bpMu_); ok = insert(b); } if (ok) bps_[b.id] = b; }
        pendingLoads_[tid].push_back(name);
        passOn();
        return;
    }
    // role 5: a LdrLoadDll returned (if this thread called it)
    auto it = pendingLoads_.find(tid);
    if (it == pendingLoads_.end() || it->second.empty()) { passOn(); return; }
    std::string name = it->second.back(); it->second.pop_back();
    bool loaded = (uint32_t)r.rax == 0;   // STATUS_SUCCESS
    stopAll(tid); state_ = State::Stopped; cur_ = tid;
    if (loaded && onLoad_) onLoad_(name);
    std::string base = name.substr(name.find_last_of("\\/") + 1), lo = base, f = breakOnLoad_;
    for (char& c : lo) c = (char)tolower((unsigned char)c);
    for (char& c : f) c = (char)tolower((unsigned char)c);
    if (loaded && !f.empty() && (f == "*" || lo.find(f) != std::string::npos)) { stopHere(tid, "module loaded: " + base); return; }
    if (!loaded) pushLog("LoadLibrary of " + base + " failed (status " + Hex((uint32_t)r.rax) + ")");
    resumeAll();
}

std::string Debugger::skipException() {
    return post([this]() -> std::string {
        if (state_ != State::Stopped || !exc_.valid) return Fail("not stopped on an exception");
        if (inPast()) return Fail("a recorded moment is shown: go back to now first");
        if (!exc_.hardware) return Fail("only a fault can be skipped (this one was raised by the program: continue to let it handle it)");
        int tid = exc_.tid;
        user_regs_struct u{}; if (!getRegs(tid, u)) return Fail("cannot read the registers");
        if (!exc_.rewound) {   // shown from the unhandled-exception hook: back to the faulting state first
            const uint64_t* c = exc_.ctxRegs;
            u.rax = c[0]; u.rcx = c[1]; u.rdx = c[2]; u.rbx = c[3]; u.rsp = c[4]; u.rbp = c[5]; u.rsi = c[6]; u.rdi = c[7];
            u.r8 = c[8]; u.r9 = c[9]; u.r10 = c[10]; u.r11 = c[11]; u.r12 = c[12]; u.r13 = c[13]; u.r14 = c[14]; u.r15 = c[15];
            uint32_t ef = 0; memcpy(&ef, exc_.ctx.data() + 0x44, 4); u.eflags = (ef & ~0x10100u) | 2; u.rip = exc_.ctxRip;
            user_fpregs_struct f{}; memcpy(&f, exc_.ctx.data() + 0x100, std::min(sizeof f, (size_t)512)); ptrace(PTRACE_SETFPREGS, tid, 0, &f);
        }
        std::string mnem; int size = 0; bool isCall = false, isRet = false;
        if (!decode(u.rip, mnem, size, isCall, isRet) || size <= 0) return Fail("cannot decode the faulting instruction");
        u.rip += (uint64_t)size;
        if (!setRegs(tid, u)) return Fail("cannot set the registers");
        passOnce_.erase(tid);
        pushLog("skipped the faulting " + mnem + " at " + Hex(u.rip - size) + " (the program does not see the exception)");
        exc_.valid = false; cur_ = tid; reason_ = "skipped a faulting instruction";
        return std::string("\"ok\":true,\"rip\":\"") + Hex(u.rip) + "\"";
    });
}

bool Debugger::setDr(int tid, const Bp& b, bool on) {
    errno = 0; uint64_t d = (uint64_t)ptrace(PTRACE_PEEKUSER, tid, (void*)DR_OFF(7), 0);
    int s = b.slot;
    if (!on) { d &= ~(3ull << (2 * s)); return ptrace(PTRACE_POKEUSER, tid, (void*)DR_OFF(7), (void*)d) == 0; }
    uint64_t rw = b.kind == Kind::HwWrite ? 1 : b.kind == Kind::HwAccess ? 3 : 0;
    uint64_t len = b.kind == Kind::HwExec ? 0 : b.size == 2 ? 1 : b.size == 4 ? 3 : b.size == 8 ? 2 : 0;
    if (ptrace(PTRACE_POKEUSER, tid, (void*)DR_OFF(s), (void*)b.addr) != 0) return false;
    d &= ~(0xFull << (16 + 4 * s));
    d |= (rw << (16 + 4 * s)) | (len << (18 + 4 * s)) | (1ull << (2 * s));
    return ptrace(PTRACE_POKEUSER, tid, (void*)DR_OFF(7), (void*)d) == 0;
}

bool Debugger::remoteSyscall(long nr, const std::vector<uint64_t>& args, uint64_t& ret, std::string& err) {
    std::string r = post([&]() -> std::string {
        if (!pid_ || state_ == State::Detached || state_ == State::Exited || th_.empty()) { err = "the debugger is not attached"; return "x"; }
        bool wasRunning = state_ == State::Running;
        if (wasRunning) stopAll(0);
        int tid = cur_ && th_.count(cur_) ? cur_ : th_.count(pid_) ? pid_ : th_.begin()->first;
        if (!sysInsn_) sysInsn_ = liveinj::FindSyscallInsn(pid_);
        int other = -1;
        bool ok = liveinj::Syscall(tid, sysInsn_, nr, args, ret, other, err);
        if (other >= 0 && th_.count(tid) && th_[tid].pending < 0) th_[tid].pending = other;   // delivered when it runs
        if (wasRunning) resumeAll();
        return ok ? "ok" : "x";
    });
    return r == "ok";
}

std::string Debugger::suspend(int tid, bool on) {
    return post([this, tid, on]() -> std::string {
        auto it = th_.find(tid);
        if (it == th_.end()) return Fail("no thread " + std::to_string(tid));
        auto& x = it->second;
        if (on) {
            if (suspended_.count(tid)) return std::string("\"ok\":true");
            suspended_.insert(tid);
            if (state_ == State::Running && !x.stopped) {
                if (ptrace(PTRACE_INTERRUPT, tid, 0, 0) == 0) {
                    int st = 0;
                    if (waitpid(tid, &st, __WALL) == tid) {
                        st = TakeQueuedTrap(tid, st);
                        if (WIFEXITED(st) || WIFSIGNALED(st)) { onEvent(tid, st); return Fail("the thread ended"); }
                        x.stopped = true;
                        if (!(WIFSTOPPED(st) && ((unsigned)st >> 16) == PTRACE_EVENT_STOP)) { x.pending = st; x.order = ++queued_; rewindQueued(); }
                    }
                }
            }
            pushLog("thread " + std::to_string(tid) + " suspended");
        } else {
            if (!suspended_.erase(tid)) return std::string("\"ok\":true");
            if (state_ == State::Running && x.stopped) {
                requeue(tid);
                if (x.pending >= 0) { deferred_.push_back({ tid, x.pending }); x.pending = -1; }
                else { stepOverBpAt(tid); int sig = x.resumeSig; if (ptrace(goHow(tid), tid, 0, (void*)(long)sig) == 0) { x.stopped = false; x.resumeSig = 0; } }
            }
            pushLog("thread " + std::to_string(tid) + " resumed");
        }
        return std::string("\"ok\":true");
    });
}

// One instruction on one thread, everyone else stopped. False with why on a problem.
bool Debugger::stepOne(int tid, std::string& why) {
    user_regs_struct r{}; if (!getRegs(tid, r)) { why = "cannot read the registers"; return false; }
    Bp* at = nullptr;
    {
        std::lock_guard<std::mutex> g(bpMu_);
        for (auto& [id, b] : bps_) if (b.inserted && b.kind == Kind::Sw && b.addr == r.rip) at = &b;
        if (at) wr_(at->addr, &at->orig, 1);
        for (auto& [id, b] : bps_) if (b.inserted && b.kind == Kind::HwExec && b.addr == r.rip) { r.eflags |= 0x10000; setRegs(tid, r); }
    }
    auto& me = th_[tid]; me.backAt = 0;   // this step is what passes the breakpoint
    if (me.pending >= 0 && WIFSTOPPED(me.pending) && !((unsigned)me.pending >> 16)) {   // a queued stop belongs to the instruction being left
        int s = WSTOPSIG(me.pending); me.pending = -1;
        if (s != SIGTRAP || !(takeDr6(tid) & 0xF)) me.resumeSig = s;   // the program's own; a hardware hit is ours
    }
    int sig = me.resumeSig; me.resumeSig = 0;
    int st = StepWait(tid, sig);
    if (at) { std::lock_guard<std::mutex> g(bpMu_); uint8_t cc = 0xCC; wr_(at->addr, &cc, 1); }
    ptrace(PTRACE_POKEUSER, tid, (void*)DR_OFF(6), 0);
    if (WIFEXITED(st) || WIFSIGNALED(st)) { onEvent(tid, st); why = "the thread ended"; return false; }
    if (WIFSTOPPED(st) && WSTOPSIG(st) != SIGTRAP) { th_[tid].resumeSig = WSTOPSIG(st); why = "signal " + std::to_string(WSTOPSIG(st)) + " (an exception; delivered when you continue)"; }
    return true;
}

} // namespace livedbg
#endif
