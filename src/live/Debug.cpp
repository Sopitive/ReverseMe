// live/Debug.cpp -- see Debug.h. Linux ptrace; on Windows every call answers "not yet" (the agent-DLL backend is
// phase 7 of docs/plans/LIVE_APP.md).
#include "live/Debug.h"
#include "live/Inject.h"
#include "live/Expr.h"
#include <capstone/capstone.h>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <future>
#include <sstream>
#ifndef _WIN32
#include <cerrno>
#include <csignal>
#include <cstddef>
#include <dirent.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/user.h>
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
#endif

namespace livedbg {

namespace {
std::string Esc(const std::string& s) {
    std::string o;
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { o += '\\'; o += (char)c; }
        else if (c == '\n') o += "\\n";
        else if (c < 0x20) { char b[8]; snprintf(b, sizeof b, "\\u%04x", c); o += b; }
        else o += (char)c;
    }
    return o;
}
std::string Hex(uint64_t v) { char b[24]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return b; }
std::string Fail(const std::string& e) { return "\"ok\":false,\"error\":\"" + Esc(e) + "\""; }
const char* KindName(Kind k) { switch (k) { case Kind::Sw: return "sw"; case Kind::HwExec: return "hw"; case Kind::HwWrite: return "write"; default: return "access"; } }
const char* ActionName(Action a) { switch (a) { case Action::Break: return "break"; case Action::Log: return "log"; default: return "count"; } }
}

#ifndef _WIN32
// The registers of one stopped thread, for expressions and the register view.
struct RegsBox { user_regs_struct r{}; bool ok = false; };

static bool RegOf(const user_regs_struct& r, const std::string& n, uint64_t& v) {
    struct G { const char* n64; const char* n32; const char* n16; const char* n8; unsigned long long user_regs_struct::* f; };
    static const G gs[] = {
        {"rax","eax","ax","al",&user_regs_struct::rax}, {"rbx","ebx","bx","bl",&user_regs_struct::rbx}, {"rcx","ecx","cx","cl",&user_regs_struct::rcx},
        {"rdx","edx","dx","dl",&user_regs_struct::rdx}, {"rsi","esi","si","sil",&user_regs_struct::rsi}, {"rdi","edi","di","dil",&user_regs_struct::rdi},
        {"rbp","ebp","bp","bpl",&user_regs_struct::rbp}, {"rsp","esp","sp","spl",&user_regs_struct::rsp},
        {"r8","r8d","r8w","r8b",&user_regs_struct::r8}, {"r9","r9d","r9w","r9b",&user_regs_struct::r9}, {"r10","r10d","r10w","r10b",&user_regs_struct::r10},
        {"r11","r11d","r11w","r11b",&user_regs_struct::r11}, {"r12","r12d","r12w","r12b",&user_regs_struct::r12}, {"r13","r13d","r13w","r13b",&user_regs_struct::r13},
        {"r14","r14d","r14w","r14b",&user_regs_struct::r14}, {"r15","r15d","r15w","r15b",&user_regs_struct::r15} };
    for (auto& g : gs) {
        uint64_t x = r.*(g.f);
        if (n == g.n64) { v = x; return true; }
        if (n == g.n32) { v = x & 0xFFFFFFFFu; return true; }
        if (n == g.n16) { v = x & 0xFFFF; return true; }
        if (n == g.n8) { v = x & 0xFF; return true; }
    }
    if (n == "ah") { v = (r.rax >> 8) & 0xFF; return true; }
    if (n == "rip" || n == "cip") { v = r.rip; return true; }
    if (n == "rflags" || n == "eflags") { v = r.eflags; return true; }
    static const std::pair<const char*, int> fl[] = { {"cf", 0}, {"pf", 2}, {"af", 4}, {"zf", 6}, {"sf", 7}, {"tf", 8}, {"if", 9}, {"df", 10}, {"of", 11} };
    for (auto& [fn, bit] : fl) if (n == fn) { v = (r.eflags >> bit) & 1; return true; }
    if (n == "fs_base") { v = r.fs_base; return true; }
    if (n == "gs_base" || n == "teb") { v = r.gs_base; return true; }
    return false;
}

static bool SetRegOf(user_regs_struct& r, const std::string& n, uint64_t v) {
    uint64_t cur = 0; if (!RegOf(r, n, cur)) return false;
    struct G { const char* n64; unsigned long long user_regs_struct::* f; };
    static const G gs[] = { {"rax",&user_regs_struct::rax}, {"rbx",&user_regs_struct::rbx}, {"rcx",&user_regs_struct::rcx}, {"rdx",&user_regs_struct::rdx},
        {"rsi",&user_regs_struct::rsi}, {"rdi",&user_regs_struct::rdi}, {"rbp",&user_regs_struct::rbp}, {"rsp",&user_regs_struct::rsp}, {"r8",&user_regs_struct::r8},
        {"r9",&user_regs_struct::r9}, {"r10",&user_regs_struct::r10}, {"r11",&user_regs_struct::r11}, {"r12",&user_regs_struct::r12}, {"r13",&user_regs_struct::r13},
        {"r14",&user_regs_struct::r14}, {"r15",&user_regs_struct::r15}, {"rip",&user_regs_struct::rip}, {"rflags",&user_regs_struct::eflags} };
    for (auto& g : gs) if (n == g.n64) { r.*(g.f) = v; return true; }
    static const std::pair<const char*, int> fl[] = { {"cf", 0}, {"pf", 2}, {"af", 4}, {"zf", 6}, {"sf", 7}, {"tf", 8}, {"df", 10}, {"of", 11} };
    for (auto& [fn, bit] : fl) if (n == fn) { r.eflags = (r.eflags & ~(1ull << bit)) | ((v & 1) << bit); return true; }
    return false;   // the 32/16/8-bit names: edit the 64-bit register
}
#else
struct RegsBox { bool ok = false; };
#endif

Debugger::Debugger(ReadFn rd, WriteFn wr, NameFn names) : rd_(std::move(rd)), wr_(std::move(wr)), names_(std::move(names)) {
    th = std::thread([this] { loop(); });
}
Debugger::~Debugger() {
    if (pid_) post([this] { return detach(); });
    quit_ = true; qCv_.notify_all();
    if (th.joinable()) th.join();
}

std::string Debugger::post(std::function<std::string()> f) {
    if (std::this_thread::get_id() == th.get_id()) return f();
    auto p = std::make_shared<std::promise<std::string>>();
    auto fut = p->get_future();
    { std::lock_guard<std::mutex> g(qMu_); q_.push_back([p, f] { p->set_value(f()); }); }
    qCv_.notify_all();
    return fut.get();
}

void Debugger::loop() {
    while (!quit_) {
        std::deque<std::function<void()>> work;
        {
            std::unique_lock<std::mutex> g(qMu_);
            qCv_.wait_for(g, std::chrono::milliseconds(state_ == State::Running ? 1 : 20), [this] { return !q_.empty() || quit_; });
            work.swap(q_);
        }
        for (auto& w : work) w();
        if (state_ == State::Running) pump();
    }
}

void Debugger::pushLog(const std::string& s) {
    std::lock_guard<std::mutex> g(logMu_);
    log_.push_back(s);
    if (log_.size() > 5000) { log_.erase(log_.begin(), log_.begin() + 1000); logBase_ += 1000; }
}

std::string Debugger::logSince(uint64_t seq) {
    std::lock_guard<std::mutex> g(logMu_);
    std::ostringstream o; o << "\"ok\":true,\"next\":" << (logBase_ + log_.size()) << ",\"lines\":[";
    uint64_t from = std::max(seq, logBase_); bool first = true;
    for (uint64_t i = from; i < logBase_ + log_.size(); ++i) { o << (first ? "" : ",") << "\"" << Esc(log_[(size_t)(i - logBase_)]) << "\""; first = false; }
    o << "]"; return o.str();
}

bool Debugger::swBpIn(uint64_t addr, size_t n) {
    std::lock_guard<std::mutex> g(bpMu_);
    for (auto& [id, b] : bps_) if (b.inserted && b.kind == Kind::Sw && b.addr >= addr && b.addr < addr + n) return true;
    return tempInserted_ && tempAddr_ >= addr && tempAddr_ < addr + n;
}

void Debugger::overlay(uint64_t addr, uint8_t* buf, size_t n) {
    std::lock_guard<std::mutex> g(bpMu_);
    for (auto& [id, b] : bps_) if (b.inserted && b.kind == Kind::Sw && b.addr >= addr && b.addr < addr + n) buf[b.addr - addr] = b.orig;
    if (tempInserted_ && tempAddr_ >= addr && tempAddr_ < addr + n) buf[tempAddr_ - addr] = tempOrig_;
}

#ifdef _WIN32
std::string Debugger::attach(int) { return Fail("the debugger is not on Windows yet"); }
std::string Debugger::detach() { return "\"ok\":true"; }
std::string Debugger::status() { return "\"ok\":true,\"state\":\"detached\""; }
bool Debugger::remoteSyscall(long, const std::vector<uint64_t>&, uint64_t&, std::string& err) { err = "not on Windows yet"; return false; }
std::string Debugger::pause() { return Fail("not attached"); }
std::string Debugger::cont() { return Fail("not attached"); }
std::string Debugger::step(const std::string&, int) { return Fail("not attached"); }
std::string Debugger::runTo(uint64_t) { return Fail("not attached"); }
std::string Debugger::regs(int) { return Fail("not attached"); }
std::string Debugger::setReg(int, const std::string&, const std::string&) { return Fail("not attached"); }
std::string Debugger::addBp(Bp) { return Fail("not attached"); }
std::string Debugger::updateBp(int, Bp) { return Fail("not attached"); }
std::string Debugger::removeBp(int) { return Fail("not attached"); }
std::string Debugger::enableBp(int, bool) { return Fail("not attached"); }
std::string Debugger::listBps() { return "\"ok\":true,\"bps\":[]"; }
std::string Debugger::accessors(int) { return Fail("not attached"); }
std::string Debugger::eval(int, const std::string&) { return Fail("not attached"); }
std::string Debugger::suspend(int, bool) { return Fail("not attached"); }
std::string Debugger::select(int) { return Fail("not attached"); }
bool Debugger::rawRegs(int, uint64_t*, uint64_t&, uint64_t&, int&, std::string& err) { err = "not attached"; return false; }
std::string Debugger::setExceptionHooks(uint64_t, uint64_t, uint64_t) { return Fail("not attached"); }
std::string Debugger::setExceptionRules(const std::map<uint32_t, std::string>&, bool) { return Fail("not attached"); }
std::string Debugger::exceptionRules() { return Fail("not attached"); }
std::string Debugger::skipException() { return Fail("not attached"); }
bool Debugger::excContext(int, uint64_t*, uint64_t&) { return false; }
void Debugger::setLoadCallback(std::function<void(const std::string&)>) {}
std::string Debugger::setStartup(uint64_t, bool) { return Fail("not on Windows yet"); }
std::string Debugger::setLoadHook(uint64_t) { return Fail("not on Windows yet"); }
std::string Debugger::setBreakOnLoad(const std::string&) { return Fail("not on Windows yet"); }
void Debugger::pump() {}
#else

// ---- attach / detach ---------------------------------------------------------------------------------------------
std::string Debugger::attach(int pid) {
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
            if (ptrace(PTRACE_SEIZE, t, 0, (void*)(long)(PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC)) != 0) {
                int e = errno;
                for (auto& [x, _] : th_) ptrace(PTRACE_DETACH, x, 0, 0);
                th_.clear();
                return Fail(std::string("cannot debug process ") + std::to_string(pid) + ": " + strerror(e) +
                            (e == EPERM ? " (Linux allows it for programs started from this app -- Launch -- or with ptrace permission:"
                                          " sudo setcap cap_sys_ptrace=eip <reverseme>)" : ""));
            }
            th_[t] = Th{ t };
        }
        pid_ = pid; sysInsn_ = 0; state_ = State::Running; cur_ = pid; reason_.clear();
        pushLog("attached the debugger to process " + std::to_string(pid) + " (" + std::to_string(th_.size()) + " thread(s))");
        return std::string("\"ok\":true,\"threads\":") + std::to_string(th_.size());
    });
}

std::string Debugger::detach() {
    return post([this] {
        if (!pid_) return std::string("\"ok\":true");
        if (state_ == State::Running) stopAll(0);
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

std::string Debugger::status() {
    return post([this] {
        static const char* st[] = { "detached", "running", "stopped", "exited" };
        std::ostringstream o;
        o << "\"ok\":true,\"state\":\"" << st[(int)state_] << "\",\"pid\":" << pid_ << ",\"tid\":" << cur_ << ",\"reason\":\"" << Esc(reason_) << "\"";
        uint64_t rip = 0;
        if (state_ == State::Stopped && th_.count(cur_)) { user_regs_struct r{}; if (ptrace(PTRACE_GETREGS, cur_, 0, &r) == 0) rip = r.rip; }
        o << ",\"rip\":\"" << Hex(rip) << "\",\"threads\":[";
        bool first = true;
        for (auto& [t, x] : th_) {
            uint64_t trip = 0;
            if (x.stopped) { user_regs_struct r{}; if (ptrace(PTRACE_GETREGS, t, 0, &r) == 0) trip = r.rip; }
            o << (first ? "" : ",") << "{\"tid\":" << t << ",\"name\":\"" << Esc(threadName(t)) << "\",\"stopped\":" << (x.stopped ? "true" : "false") << ",\"rip\":\"" << Hex(trip)
              << "\",\"suspended\":" << (suspended_.count(t) ? "true" : "false") << "}";
            first = false;
        }
        { std::lock_guard<std::mutex> g(logMu_); o << "],\"log_next\":" << (logBase_ + log_.size()); }
        if (exc_.valid && state_ == State::Stopped) o << ",\"exception\":" << excJson();
        return o.str();
    });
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
    if (ptrace(PTRACE_CONT, tid, 0, (void*)(long)sig) == 0) { it->second.stopped = false; it->second.pending = -1; it->second.resumeSig = 0; }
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
        sysInsn_ = 0; recOff_ = -1; pendingLoads_.clear();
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
    if (sig == SIGTRAP) { onTrap(tid); return; }
    // a signal of the program's own (Wine raises exceptions this way, and uses signals between its threads): pass it
    if (sig == SIGSEGV || sig == SIGILL || sig == SIGFPE || sig == SIGBUS) {
        user_regs_struct r{}; ptrace(PTRACE_GETREGS, tid, 0, &r);
        pushLog("thread " + std::to_string(tid) + ": signal " + std::to_string(sig) + " at " + Hex(r.rip) + " (passed to the program: Wine turns it into an exception)");
    }
    contThread(tid, sig);
}

void Debugger::stopHere(int tid, const std::string& reason) {
    stopAll(tid);
    state_ = State::Stopped; cur_ = tid; reason_ = reason;
    user_regs_struct r{}; ptrace(PTRACE_GETREGS, tid, 0, &r);
    pushLog("stopped: " + reason + " at " + Hex(r.rip) + " (thread " + std::to_string(tid) + ")");
}

// Stop every running thread except `except` (already stopped). A thread that had another stop queued keeps it as
// `pending`: it is handled (a breakpoint hit) or delivered (a signal) when the program continues.
void Debugger::stopAll(int except) {
    std::vector<int> ask;
    for (auto& [t, x] : th_) if (!x.stopped && t != except) { if (ptrace(PTRACE_INTERRUPT, t, 0, 0) == 0) ask.push_back(t); }
    for (int t : ask) {
        int st = 0;
        if (waitpid(t, &st, __WALL) < 0) { th_.erase(t); continue; }
        if (WIFEXITED(st) || WIFSIGNALED(st)) { onEvent(t, st); continue; }
        auto& x = th_[t]; x.stopped = true;
        bool interrupt = WIFSTOPPED(st) && ((unsigned)st >> 16) == PTRACE_EVENT_STOP;
        if (!interrupt) x.pending = st;
    }
    if (except && th_.count(except)) th_[except].stopped = true;
}

// Continue every thread: a thread sitting on one of our int3s steps past it first (everyone else still stopped, so no
// thread can run through the address while the byte is out), a thread at a hardware execute breakpoint gets RF.
void Debugger::resumeAll() {
    exc_.valid = false;
    for (auto& [t, x] : th_) if (x.stopped && x.pending < 0 && !suspended_.count(t)) stepOverBpAt(t);
    state_ = State::Running;
    std::vector<std::pair<int, int>> later;
    for (auto& [t, x] : th_) {
        if (!x.stopped || suspended_.count(t)) continue;   // a suspended thread stays put (with anything pending)
        if (x.pending >= 0) { later.push_back({ t, x.pending }); x.pending = -1; continue; }   // handled as if it had just happened
        int sig = x.resumeSig;
        if (ptrace(PTRACE_CONT, t, 0, (void*)(long)sig) == 0) { x.stopped = false; x.resumeSig = 0; }
    }
    for (auto& p : later) deferred_.push_back(p);
}

void Debugger::stepOverBpAt(int tid) {
    user_regs_struct r{}; if (ptrace(PTRACE_GETREGS, tid, 0, &r) != 0) return;
    std::lock_guard<std::mutex> g(bpMu_);
    for (auto& [id, b] : bps_) {
        if (!b.inserted) continue;
        if (b.kind == Kind::HwExec && b.addr == r.rip) { r.eflags |= 0x10000; ptrace(PTRACE_SETREGS, tid, 0, &r); }   // RF: do not re-trigger
        if (b.kind == Kind::Sw && b.addr == r.rip) {
            wr_(b.addr, &b.orig, 1);
            ptrace(PTRACE_SINGLESTEP, tid, 0, 0);
            int st = 0; waitpid(tid, &st, __WALL);
            uint8_t cc = 0xCC; wr_(b.addr, &cc, 1);
            if (WIFSTOPPED(st) && WSTOPSIG(st) != SIGTRAP) th_[tid].resumeSig = WSTOPSIG(st);
            if (WIFEXITED(st) || WIFSIGNALED(st)) onEvent(tid, st);
            return;
        }
    }
}

uint64_t Debugger::prevInsn(uint64_t rip, std::string& text) {
    // The instruction that just ran ends at rip: try each start 1..15 bytes back; prefer the longest that decodes to
    // exactly one instruction ending at rip and touches memory (data breakpoints fire after a memory access).
    uint8_t buf[16] = {}; size_t got = rd_(rip - 15, buf, 15); overlay(rip - 15, buf, 15);
    if (got < 15) return rip;
    csh h; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) return rip;
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    uint64_t best = rip; bool bestMem = false;
    for (int k = 15; k >= 1; --k) {
        cs_insn* in = nullptr;
        size_t n = cs_disasm(h, buf + 15 - k, (size_t)k, rip - (uint64_t)k, 1, &in);
        if (n == 1 && in[0].size == (uint16_t)k) {
            bool mem = false; for (uint8_t o = 0; o < in[0].detail->x86.op_count; ++o) mem |= in[0].detail->x86.operands[o].type == X86_OP_MEM;
            if (best == rip || (mem && !bestMem)) { best = rip - k; bestMem = mem; text = std::string(in[0].mnemonic) + " " + in[0].op_str; }
        }
        if (n) cs_free(in, n);
    }
    cs_close(&h);
    return best;
}

void Debugger::onTrap(int tid) {
    user_regs_struct r{}; ptrace(PTRACE_GETREGS, tid, 0, &r);
    errno = 0; uint64_t dr6 = (uint64_t)ptrace(PTRACE_PEEKUSER, tid, (void*)DR_OFF(6), 0);
    if (dr6 & 0xF) ptrace(PTRACE_POKEUSER, tid, (void*)DR_OFF(6), 0);
    // the internal "run to here" breakpoint
    if (tempInserted_ && r.rip - 1 == tempAddr_) {
        r.rip -= 1; ptrace(PTRACE_SETREGS, tid, 0, &r);
        if (tempTid_ == 0 || tempTid_ == tid) {
            { std::lock_guard<std::mutex> g(bpMu_); wr_(tempAddr_, &tempOrig_, 1); tempInserted_ = false; }
            if (outTid_ && outTid_ == tid) {   // a call inside a step-out returned: go on stepping out
                stopAll(tid); state_ = State::Stopped; cur_ = tid;
                std::string res = outLoop(tid);
                if (res.find("\"ok\":false") != std::string::npos) { reason_ = "step out stopped"; pushLog("step out stopped at " + Hex(r.rip)); }
                return;
            }
            std::string why = tempTid_ ? "step over" : "run to cursor";
            stopHere(tid, why);
            return;
        }
        // another thread reached it: let it pass
        { std::lock_guard<std::mutex> g(bpMu_); wr_(tempAddr_, &tempOrig_, 1); }
        ptrace(PTRACE_SINGLESTEP, tid, 0, 0); int st = 0; waitpid(tid, &st, __WALL);
        { std::lock_guard<std::mutex> g(bpMu_); uint8_t cc = 0xCC; wr_(tempAddr_, &cc, 1); }
        contThread(tid, 0);
        return;
    }
    Bp* hit = nullptr;
    for (auto& [id, b] : bps_) {
        if (!b.inserted || !b.enabled) continue;
        if (b.kind == Kind::Sw && b.addr == r.rip - 1) { hit = &b; r.rip -= 1; ptrace(PTRACE_SETREGS, tid, 0, &r); break; }
        if (b.kind != Kind::Sw && b.slot >= 0 && (dr6 & (1ull << b.slot))) { hit = &b; break; }
    }
    if (!hit) { contThread(tid, SIGTRAP); return; }   // the program's own int3 (or a debugger check): it is the program's
    Bp& b = *hit;
    if (b.role >= 4) { onLoader(tid, b.role); return; }
    if (b.role) { onException(tid, b.role); return; }
    // the condition, with this thread's registers
    liveexpr::Env env;
    env.reg = [&](const std::string& n, uint64_t& v) { return RegOf(r, n, v); };
    env.mem = [&](uint64_t a, int sz, uint64_t& v) { v = 0; uint8_t buf[8]; if (rd_(a, buf, (size_t)sz) != (size_t)sz) return false; overlay(a, buf, (size_t)sz); memcpy(&v, buf, (size_t)sz); return true; };
    env.name = names_;
    bool pass = true;
    if (!b.cond.empty()) {
        uint64_t v = 0; std::string err;
        if (!liveexpr::Eval(b.cond, env, v, err)) { b.note = "condition: " + err; pass = true; pushLog("breakpoint " + std::to_string(b.id) + ": condition error (" + err + "), breaking"); }
        else pass = v != 0;
    }
    auto passOn = [&] {
        if (b.kind == Kind::Sw) {   // step past the int3 with everyone else stopped, then let this thread go
            stopAll(tid);
            stepOverBpAt(tid);
            resumeAll();
        } else if (b.kind == Kind::HwExec) { r.eflags |= 0x10000; ptrace(PTRACE_SETREGS, tid, 0, &r); contThread(tid, 0); }
        else contThread(tid, 0);
    };
    if (!pass) { passOn(); return; }
    b.hits++;
    if (b.kind == Kind::HwWrite || b.kind == Kind::HwAccess) {
        std::string text; uint64_t insn = prevInsn(r.rip, text);
        auto& a = b.accessors[insn]; a.insn = insn; a.count++; a.text = text;
        char rb[256]; snprintf(rb, sizeof rb, "rax=%llX rbx=%llX rcx=%llX rdx=%llX rsi=%llX rdi=%llX rsp=%llX rbp=%llX", (unsigned long long)r.rax, (unsigned long long)r.rbx,
                               (unsigned long long)r.rcx, (unsigned long long)r.rdx, (unsigned long long)r.rsi, (unsigned long long)r.rdi, (unsigned long long)r.rsp, (unsigned long long)r.rbp);
        a.regs = rb;
    }
    if (!b.log.empty()) pushLog(liveexpr::Format(b.log, env));
    bool brk = b.action == Action::Break;
    if (b.oneshot) { std::lock_guard<std::mutex> g(bpMu_); remove(b); b.enabled = false; }
    if (brk) { stopHere(tid, "breakpoint " + std::to_string(b.id) + (b.kind == Kind::Sw ? "" : std::string(" (") + KindName(b.kind) + ")")); return; }
    passOn();
}

// ---- exceptions ----------------------------------------------------------------------------------------------------
namespace {
const char* ExcName(uint32_t c) {
    switch (c) {
        case 0xC0000005: return "access violation"; case 0xC0000006: return "in-page error"; case 0xC000001D: return "illegal instruction";
        case 0xC0000094: return "integer divide by zero"; case 0xC0000095: return "integer overflow"; case 0xC0000096: return "privileged instruction";
        case 0xC00000FD: return "stack overflow"; case 0x80000003: return "breakpoint (int3 in the program)"; case 0x80000004: return "single step";
        case 0x80000002: return "datatype misalignment"; case 0xC000008C: return "array bounds exceeded"; case 0xC000008D: return "float denormal operand";
        case 0xC000008E: return "float divide by zero"; case 0xC000008F: return "float inexact result"; case 0xC0000090: return "float invalid operation";
        case 0xC0000091: return "float overflow"; case 0xC0000092: return "float stack check"; case 0xC0000093: return "float underflow";
        case 0xC0000374: return "heap corruption"; case 0xC0000409: return "stack buffer overrun (fast fail)"; case 0xC0000420: return "assertion failure";
        case 0xE06D7363: return "C++ exception (MSVC throw)"; case 0x40010006: return "debug output (OutputDebugStringA)"; case 0x4001000A: return "debug output (OutputDebugStringW)";
        case 0x406D1388: return "thread name (SetThreadName)"; case 0x40010005: return "control-C"; case 0xC0000008: return "invalid handle";
        default: return "";
    }
}
bool IsHardware(uint32_t c) {
    switch (c) {
        case 0xC0000005: case 0xC0000006: case 0xC000001D: case 0xC0000094: case 0xC0000095: case 0xC0000096: case 0xC00000FD:
        case 0x80000003: case 0x80000004: case 0x80000002: case 0xC000008C: case 0xC000008D: case 0xC000008E: case 0xC000008F:
        case 0xC0000090: case 0xC0000091: case 0xC0000092: case 0xC0000093: return true;
        default: return false;
    }
}
// Without a rule: faults and the program's own int3 / single step break (whatever their severity bits say), errors
// break, C++ exceptions and informational codes are logged, thread naming is ignored.
const char* DefaultAction(uint32_t c) {
    if (c == 0x406D1388) return "ignore";
    if (c == 0xE06D7363 || c == 0x40010006 || c == 0x4001000A) return "log";
    if (IsHardware(c)) return "break";
    return (c >> 30) == 3 ? "break" : "log";
}
}   // namespace

std::string Debugger::excJson() {
    char code[16]; snprintf(code, sizeof code, "0x%08X", exc_.code);
    std::ostringstream o;
    o << "{\"tid\":" << exc_.tid << ",\"code\":\"" << code << "\",\"name\":\"" << Esc(ExcName(exc_.code)) << "\",\"desc\":\"" << Esc(exc_.desc) << "\",\"addr\":\"" << Hex(exc_.addr)
      << "\",\"chance\":\"" << (exc_.unhandled ? "unhandled" : "first") << "\",\"mode\":\"" << (exc_.rewound ? "at the instruction" : exc_.hasCtx ? "dispatcher" : "raised")
      << "\",\"hardware\":" << (exc_.hardware ? "true" : "false") << "}";
    return o.str();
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

std::string Debugger::setExceptionRules(const std::map<uint32_t, std::string>& rules, bool breakUnhandled) {
    return post([this, rules, breakUnhandled]() -> std::string { excRules_ = rules; breakUnhandled_ = breakUnhandled; return "\"ok\":true"; });
}

std::string Debugger::exceptionRules() {
    return post([this]() -> std::string {
        static const uint32_t known[] = { 0xC0000005, 0xC000001D, 0xC0000094, 0xC0000095, 0xC0000096, 0xC00000FD, 0x80000003, 0x80000004, 0xC0000006, 0x80000002,
            0xC000008E, 0xC0000090, 0xC0000091, 0xC0000093, 0xC0000374, 0xC0000409, 0xC0000420, 0xE06D7363, 0x40010006, 0x406D1388, 0xC0000008 };
        std::ostringstream o; o << "\"ok\":true,\"unhandled\":" << (breakUnhandled_ ? "true" : "false") << ",\"rules\":[";
        bool first = true;
        auto one = [&](uint32_t c) {
            auto it = excRules_.find(c);
            std::string act = it != excRules_.end() ? it->second : DefaultAction(c);
            char b[16]; snprintf(b, sizeof b, "0x%08X", c);
            o << (first ? "" : ",") << "{\"code\":\"" << b << "\",\"name\":\"" << Esc(ExcName(c)) << "\",\"action\":\"" << act << "\",\"set\":" << (it != excRules_.end() ? "true" : "false") << "}";
            first = false;
        };
        std::set<uint32_t> done;
        for (uint32_t c : known) { one(c); done.insert(c); }
        for (auto& [c, a] : excRules_) if (!done.count(c)) one(c);
        o << "]"; return o.str();
    });
}

// The thread is at one of the hidden exception breakpoints (rip already on the int3's address).
void Debugger::onException(int tid, int role) {
    user_regs_struct r{}; ptrace(PTRACE_GETREGS, tid, 0, &r);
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
        if (ptrace(PTRACE_SETREGS, tid, 0, &u) == 0) {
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

// ---- startup and modules -------------------------------------------------------------------------------------------
void Debugger::setLoadCallback(std::function<void(const std::string&)> f) { post([this, f]() { onLoad_ = f; return std::string(); }); }

std::string Debugger::setStartup(uint64_t entry, bool brk) {
    return post([this, entry, brk]() -> std::string {
        if (!pid_) return Fail("the debugger is not attached");
        for (auto it = bps_.begin(); it != bps_.end();) { if (it->second.role == 6) { std::lock_guard<std::mutex> g(bpMu_); remove(it->second); it = bps_.erase(it); } else ++it; }
        Bp b; b.id = nextId_++; b.kind = Kind::HwExec; b.addr = entry; b.role = 6; b.oneshot = true;
        bool ok; { std::lock_guard<std::mutex> g(bpMu_); ok = insert(b); }
        if (!ok) return Fail("cannot set the entry-point breakpoint: " + b.note);
        bps_[b.id] = b; breakAtEntry_ = brk;
        return std::string("\"ok\":true");
    });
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

std::string Debugger::setBreakOnLoad(const std::string& f) {
    return post([this, f]() -> std::string { breakOnLoad_ = f; return "\"ok\":true"; });
}

// The thread is at a hidden loader breakpoint: LdrLoadDll's entry (4), its return (5), the entry point (6).
void Debugger::onLoader(int tid, int role) {
    user_regs_struct r{}; ptrace(PTRACE_GETREGS, tid, 0, &r);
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
        if (!exc_.hardware) return Fail("only a fault can be skipped (this one was raised by the program: continue to let it handle it)");
        int tid = exc_.tid;
        user_regs_struct u{}; if (ptrace(PTRACE_GETREGS, tid, 0, &u) != 0) return Fail("cannot read the registers");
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
        if (ptrace(PTRACE_SETREGS, tid, 0, &u) != 0) return Fail("cannot set the registers");
        passOnce_.erase(tid);
        pushLog("skipped the faulting " + mnem + " at " + Hex(u.rip - size) + " (the program does not see the exception)");
        exc_.valid = false; cur_ = tid; reason_ = "skipped a faulting instruction";
        return std::string("\"ok\":true,\"rip\":\"") + Hex(u.rip) + "\"";
    });
}

bool Debugger::excContext(int tid, uint64_t regs[16], uint64_t& rip) {
    std::string r = post([&]() -> std::string {
        if (!exc_.valid || exc_.rewound || !exc_.hasCtx || (tid && exc_.tid != tid) || state_ != State::Stopped) return "x";
        memcpy(regs, exc_.ctxRegs, sizeof exc_.ctxRegs); rip = exc_.ctxRip; return "ok";
    });
    return r == "ok";
}

// ---- breakpoints -------------------------------------------------------------------------------------------------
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

// Debug registers can only be written while a thread is stopped: stop everyone that runs, write, let them go.
void Debugger::armHwAll(const Bp& b, bool on) {
    bool wasRunning = state_ == State::Running;
    if (wasRunning) stopAll(0);
    for (auto& [t, x] : th_) setDr(t, b, on);
    if (wasRunning) resumeAll();
}

bool Debugger::insert(Bp& b) {
    if (b.inserted) return true;
    if (b.kind == Kind::Sw) {
        uint8_t o = 0; if (rd_(b.addr, &o, 1) != 1) { b.note = "cannot read " + Hex(b.addr); return false; }
        uint8_t cc = 0xCC;
        if (!wr_(b.addr, &cc, 1)) { b.note = "cannot write " + Hex(b.addr); return false; }
        b.orig = o; b.inserted = true; b.note.clear(); return true;
    }
    bool used[4] = {}; for (auto& [id, x] : bps_) if (x.inserted && x.slot >= 0) used[x.slot] = true;
    int s = -1; for (int i = 0; i < 4; ++i) if (!used[i]) { s = i; break; }
    if (s < 0) { b.note = "all four hardware breakpoint slots are in use"; return false; }
    b.slot = s; b.inserted = true; b.note.clear();
    return true;
}

void Debugger::remove(Bp& b) {
    if (!b.inserted) return;
    if (b.kind == Kind::Sw) wr_(b.addr, &b.orig, 1);
    b.inserted = false;
}

std::string Debugger::checkExprs(const Bp& b) {
    // a syntax check before arming: every register and memory read answers 0 here
    liveexpr::Env env;
    env.reg = [](const std::string& n, uint64_t& v) { user_regs_struct r{}; return RegOf(r, n, v); };
    env.mem = [](uint64_t, int, uint64_t& v) { v = 0; return true; };
    env.name = names_;
    uint64_t v; std::string err;
    if (!b.cond.empty() && !liveexpr::Eval(b.cond, env, v, err)) return "condition: " + err;
    std::string f = liveexpr::Format(b.log, env);
    size_t q = f.find("{?"); if (q != std::string::npos) return "log text: " + f.substr(q + 2, f.find('}', q) - q - 2);
    return "";
}

std::string Debugger::bpJson(const Bp& b) {
    std::ostringstream o;
    o << "{\"id\":" << b.id << ",\"kind\":\"" << KindName(b.kind) << "\",\"addr\":\"" << Hex(b.addr) << "\",\"expr\":\"" << Esc(b.addrExpr) << "\",\"size\":" << b.size
      << ",\"cond\":\"" << Esc(b.cond) << "\",\"log\":\"" << Esc(b.log) << "\",\"action\":\"" << ActionName(b.action) << "\",\"enabled\":" << (b.enabled ? "true" : "false")
      << ",\"oneshot\":" << (b.oneshot ? "true" : "false") << ",\"hits\":" << b.hits << ",\"armed\":" << (b.inserted ? "true" : "false") << ",\"note\":\"" << Esc(b.note) << "\"}";
    return o.str();
}

std::string Debugger::addBp(Bp b) {
    return post([this, b]() mutable {
        if (!pid_ || state_ == State::Exited) return Fail("the debugger is not attached");
        std::string bad = checkExprs(b);
        if (!bad.empty()) return Fail(bad + " -- the breakpoint was not set");
        if (b.kind != Kind::Sw && b.kind != Kind::HwExec && b.size != 1 && b.size != 2 && b.size != 4 && b.size != 8) return Fail("size: 1, 2, 4 or 8");
        if ((b.kind == Kind::HwWrite || b.kind == Kind::HwAccess) && (b.addr % (uint64_t)b.size)) return Fail("a hardware data breakpoint must be aligned to its size");
        for (auto& [id, x] : bps_) if (x.addr == b.addr && x.kind == b.kind) return Fail("there is already a breakpoint of that kind there (#" + std::to_string(id) + ")");
        b.id = nextId_++;
        bool ok = true;
        if (b.enabled) {
            if (b.kind == Kind::Sw) { std::lock_guard<std::mutex> g(bpMu_); ok = insert(b); }
            else { ok = insert(b); if (ok) { bps_[b.id] = b; armHwAll(bps_[b.id], true); } }
        }
        if (!ok) return Fail(b.note);
        bps_[b.id] = b;
        return "\"ok\":true,\"bp\":" + bpJson(bps_[b.id]);
    });
}

std::string Debugger::updateBp(int id, Bp nb) {
    return post([this, id, nb]() mutable {
        auto it = bps_.find(id); if (it == bps_.end()) return Fail("no breakpoint #" + std::to_string(id));
        std::string bad = checkExprs(nb); if (!bad.empty()) return Fail(bad + " -- the breakpoint is unchanged");
        Bp& b = it->second;
        if (nb.kind != b.kind || nb.addr != b.addr || nb.size != b.size) {   // moved: disarm, re-arm (one step, never half-updated)
            Bp keep = b; std::string r = removeBp(id); (void)r;
            nb.hits = 0; nb.id = 0; std::string a = addBp(nb);
            if (a.find("\"ok\":true") == std::string::npos) { bps_[id] = keep; return a; }
            return a;
        }
        b.cond = nb.cond; b.log = nb.log; b.action = nb.action; b.oneshot = nb.oneshot; b.addrExpr = nb.addrExpr;
        if (nb.enabled != b.enabled) enableBp(id, nb.enabled);
        return "\"ok\":true,\"bp\":" + bpJson(b);
    });
}

std::string Debugger::removeBp(int id) {
    return post([this, id] {
        auto it = bps_.find(id); if (it == bps_.end()) return Fail("no breakpoint #" + std::to_string(id));
        Bp& b = it->second;
        if (b.inserted) {
            if (b.kind == Kind::Sw) { std::lock_guard<std::mutex> g(bpMu_); remove(b); }
            else { armHwAll(b, false); b.inserted = false; }
        }
        { std::lock_guard<std::mutex> g(bpMu_); bps_.erase(it); }
        return std::string("\"ok\":true");
    });
}

std::string Debugger::enableBp(int id, bool on) {
    return post([this, id, on] {
        auto it = bps_.find(id); if (it == bps_.end()) return Fail("no breakpoint #" + std::to_string(id));
        Bp& b = it->second;
        if (on && !b.inserted) {
            bool ok;
            if (b.kind == Kind::Sw) { std::lock_guard<std::mutex> g(bpMu_); ok = insert(b); } else { ok = insert(b); if (ok) armHwAll(b, true); }
            if (!ok) return Fail(b.note);
        }
        if (!on && b.inserted) {
            if (b.kind == Kind::Sw) { std::lock_guard<std::mutex> g(bpMu_); remove(b); } else { armHwAll(b, false); b.inserted = false; }
        }
        b.enabled = on;
        return "\"ok\":true,\"bp\":" + bpJson(b);
    });
}

std::string Debugger::listBps() {
    return post([this] {
        std::ostringstream o; o << "\"ok\":true,\"bps\":["; bool first = true;
        for (auto& [id, b] : bps_) { if (b.role) continue; o << (first ? "" : ",") << bpJson(b); first = false; }
        o << "]"; return o.str();
    });
}

std::string Debugger::accessors(int id) {
    return post([this, id] {
        auto it = bps_.find(id); if (it == bps_.end()) return Fail("no breakpoint #" + std::to_string(id));
        std::ostringstream o; o << "\"ok\":true,\"accessors\":["; bool first = true;
        for (auto& [a, x] : it->second.accessors) { o << (first ? "" : ",") << "{\"insn\":\"" << Hex(a) << "\",\"count\":" << x.count << ",\"text\":\"" << Esc(x.text) << "\",\"regs\":\"" << Esc(x.regs) << "\"}"; first = false; }
        o << "]"; return o.str();
    });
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

bool Debugger::rawRegs(int tid, uint64_t regs[16], uint64_t& rip, uint64_t& gsBase, int& usedTid, std::string& err) {
    std::string r = post([&]() -> std::string {
        int t = tid ? tid : cur_;
        if (!th_.count(t) || !th_[t].stopped) { err = "the thread is running: pause the program (F12) to see its call stack"; return "x"; }
        user_regs_struct u{}; if (ptrace(PTRACE_GETREGS, t, 0, &u) != 0) { err = "cannot read the registers"; return "x"; }
        uint64_t v[16] = { u.rax, u.rcx, u.rdx, u.rbx, u.rsp, u.rbp, u.rsi, u.rdi, u.r8, u.r9, u.r10, u.r11, u.r12, u.r13, u.r14, u.r15 };
        memcpy(regs, v, sizeof v); rip = u.rip; gsBase = u.gs_base; usedTid = t;
        return "ok";
    });
    return r == "ok";
}

std::string Debugger::select(int tid) {
    return post([this, tid]() -> std::string {
        auto it = th_.find(tid);
        if (it == th_.end()) return Fail("no thread " + std::to_string(tid));
        if (state_ != State::Stopped || !it->second.stopped) return Fail("the program is running: pause it to see a thread's registers");
        cur_ = tid;
        return std::string("\"ok\":true");
    });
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
                        if (WIFEXITED(st) || WIFSIGNALED(st)) { onEvent(tid, st); return Fail("the thread ended"); }
                        x.stopped = true;
                        if (!(WIFSTOPPED(st) && ((unsigned)st >> 16) == PTRACE_EVENT_STOP)) x.pending = st;
                    }
                }
            }
            pushLog("thread " + std::to_string(tid) + " suspended");
        } else {
            if (!suspended_.erase(tid)) return std::string("\"ok\":true");
            if (state_ == State::Running && x.stopped) {
                if (x.pending >= 0) { deferred_.push_back({ tid, x.pending }); x.pending = -1; }
                else { stepOverBpAt(tid); int sig = x.resumeSig; if (ptrace(PTRACE_CONT, tid, 0, (void*)(long)sig) == 0) { x.stopped = false; x.resumeSig = 0; } }
            }
            pushLog("thread " + std::to_string(tid) + " resumed");
        }
        return std::string("\"ok\":true");
    });
}

// ---- run control -------------------------------------------------------------------------------------------------
std::string Debugger::pause() {
    return post([this] {
        if (state_ != State::Running) return Fail(state_ == State::Stopped ? "already stopped" : "not running");
        stopAll(0);
        state_ = State::Stopped; reason_ = "paused";
        cur_ = th_.count(pid_) ? pid_ : (th_.empty() ? 0 : th_.begin()->first);
        pushLog("paused (all threads stopped)");
        return std::string("\"ok\":true");
    });
}

std::string Debugger::cont() {
    return post([this] {
        if (state_ != State::Stopped) return Fail("not stopped");
        outTid_ = 0; reason_.clear();
        resumeAll();
        return std::string("\"ok\":true");
    });
}

bool Debugger::decode(uint64_t addr, std::string& mnem, int& size, bool& isCall, bool& isRet) {
    uint8_t buf[16] = {}; size_t got = rd_(addr, buf, 16); overlay(addr, buf, 16);
    if (!got) return false;
    csh h; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) return false;
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    cs_insn* in = nullptr; size_t n = cs_disasm(h, buf, got, addr, 1, &in);
    bool ok = n == 1;
    if (ok) {
        mnem = in[0].mnemonic; size = in[0].size;
        isCall = cs_insn_group(h, &in[0], CS_GRP_CALL);
        isRet = cs_insn_group(h, &in[0], CS_GRP_RET);
        // rep-prefixed string instructions and loops: stepping over them as a unit, like x64dbg
        if (in[0].detail->x86.prefix[0] == X86_PREFIX_REP || in[0].detail->x86.prefix[0] == X86_PREFIX_REPNE) isCall = true;
        cs_free(in, n);
    }
    cs_close(&h);
    return ok;
}

// One instruction on one thread, everyone else stopped. False with why on a problem.
bool Debugger::stepOne(int tid, std::string& why) {
    user_regs_struct r{}; if (ptrace(PTRACE_GETREGS, tid, 0, &r) != 0) { why = "cannot read the registers"; return false; }
    Bp* at = nullptr;
    {
        std::lock_guard<std::mutex> g(bpMu_);
        for (auto& [id, b] : bps_) if (b.inserted && b.kind == Kind::Sw && b.addr == r.rip) at = &b;
        if (at) wr_(at->addr, &at->orig, 1);
        for (auto& [id, b] : bps_) if (b.inserted && b.kind == Kind::HwExec && b.addr == r.rip) { r.eflags |= 0x10000; ptrace(PTRACE_SETREGS, tid, 0, &r); }
    }
    int sig = th_[tid].resumeSig; th_[tid].resumeSig = 0;
    ptrace(PTRACE_SINGLESTEP, tid, 0, (void*)(long)sig);
    int st = 0; waitpid(tid, &st, __WALL);
    if (at) { std::lock_guard<std::mutex> g(bpMu_); uint8_t cc = 0xCC; wr_(at->addr, &cc, 1); }
    ptrace(PTRACE_POKEUSER, tid, (void*)DR_OFF(6), 0);
    if (WIFEXITED(st) || WIFSIGNALED(st)) { onEvent(tid, st); why = "the thread ended"; return false; }
    if (WIFSTOPPED(st) && WSTOPSIG(st) != SIGTRAP) { th_[tid].resumeSig = WSTOPSIG(st); why = "signal " + std::to_string(WSTOPSIG(st)) + " (an exception; delivered when you continue)"; }
    return true;
}

std::string Debugger::step(const std::string& kind, int tid) {
    return post([this, kind, tid] {
        exc_.valid = false;
        if (state_ != State::Stopped) return Fail("stop the program first (pause or a breakpoint)");
        int t = tid ? tid : cur_;
        if (!th_.count(t)) return Fail("no thread " + std::to_string(t));
        user_regs_struct r{}; ptrace(PTRACE_GETREGS, t, 0, &r);
        std::string mnem; int size = 0; bool isCall = false, isRet = false;
        if (!decode(r.rip, mnem, size, isCall, isRet)) return Fail("cannot decode the instruction at " + Hex(r.rip));
        if (kind == "over" && isCall) {
            if (!placeTemp(r.rip + (uint64_t)size, t)) return Fail("cannot place the step-over breakpoint");
            outTid_ = 0; resumeAll();
            return std::string("\"ok\":true,\"running\":true");
        }
        if (kind == "out") return outLoop(t);
        std::string why;
        if (!stepOne(t, why)) return Fail(why);
        cur_ = t; reason_ = why.empty() ? "step" : "step: " + why;
        return std::string("\"ok\":true");
    });
}

std::string Debugger::runTo(uint64_t addr) {
    return post([this, addr] {
        if (state_ != State::Stopped) return Fail("stop the program first");
        {
            std::lock_guard<std::mutex> g(bpMu_);
            if (rd_(addr, &tempOrig_, 1) != 1) return Fail("cannot read " + Hex(addr));
            uint8_t cc = 0xCC; if (!wr_(addr, &cc, 1)) return Fail("cannot write " + Hex(addr));
            tempAddr_ = addr; tempTid_ = 0; tempInserted_ = true;
        }
        outTid_ = 0; reason_.clear();
        resumeAll();
        return std::string("\"ok\":true,\"running\":true");
    });
}

bool Debugger::placeTemp(uint64_t at, int forTid) {
    std::lock_guard<std::mutex> g(bpMu_);
    if (rd_(at, &tempOrig_, 1) != 1) return false;
    uint8_t cc = 0xCC; if (!wr_(at, &cc, 1)) return false;
    tempAddr_ = at; tempTid_ = forTid; tempInserted_ = true; return true;
}

// Execute till return (x64dbg): step instructions on thread t (everyone else stopped) until a ret has run. A call is
// run freely to its return address (an internal breakpoint), then the loop goes on from there (onTrap calls back in).
// Bounded, so a loop in the function never hangs the debugger.
std::string Debugger::outLoop(int t) {
    user_regs_struct r{};
    std::string mnem; int size = 0; bool isCall = false, isRet = false;
    for (int n = 0; n < 200000; ++n) {
        ptrace(PTRACE_GETREGS, t, 0, &r);
        if (!decode(r.rip, mnem, size, isCall, isRet)) break;
        if (isCall) {
            if (!placeTemp(r.rip + (uint64_t)size, t)) break;
            outTid_ = t; resumeAll();
            return std::string("\"ok\":true,\"running\":true");
        }
        std::string why;
        if (!stepOne(t, why)) { outTid_ = 0; return Fail(why); }
        if (isRet) {
            outTid_ = 0; cur_ = t; reason_ = "step out";
            ptrace(PTRACE_GETREGS, t, 0, &r);
            pushLog("step out: returned to " + Hex(r.rip));
            return std::string("\"ok\":true");
        }
        if (!why.empty()) { outTid_ = 0; cur_ = t; reason_ = "step: " + why; return std::string("\"ok\":true"); }
    }
    outTid_ = 0; cur_ = t; reason_ = "step out: gave up after 200000 instructions";
    return std::string("\"ok\":true");
}

std::string Debugger::regs(int tid) {
    return post([this, tid] {
        int t = tid ? tid : cur_;
        if (!th_.count(t) || !th_[t].stopped) return Fail("thread " + std::to_string(t) + " is not stopped");
        user_regs_struct r{}; if (ptrace(PTRACE_GETREGS, t, 0, &r) != 0) return Fail("cannot read the registers");
        std::ostringstream o; o << "\"ok\":true,\"tid\":" << t << ",\"regs\":{";
        const char* names[] = { "rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp","r8","r9","r10","r11","r12","r13","r14","r15","rip","rflags","gs_base","fs_base" };
        bool first = true;
        for (auto n : names) { uint64_t v = 0; RegOf(r, n, v); o << (first ? "" : ",") << "\"" << n << "\":\"" << Hex(v) << "\""; first = false; }
        o << "},\"flags\":{";
        const char* fl[] = { "cf","pf","af","zf","sf","tf","if","df","of" }; first = true;
        for (auto n : fl) { uint64_t v = 0; RegOf(r, n, v); o << (first ? "" : ",") << "\"" << n << "\":" << v; first = false; }
        o << "},\"xmm\":[";
        user_fpregs_struct fp{};
        if (ptrace(PTRACE_GETFPREGS, t, 0, &fp) == 0) for (int i = 0; i < 16; ++i) {
            char b[40]; snprintf(b, sizeof b, "%08X%08X%08X%08X", fp.xmm_space[i * 4 + 3], fp.xmm_space[i * 4 + 2], fp.xmm_space[i * 4 + 1], fp.xmm_space[i * 4]);
            o << (i ? "," : "") << "\"" << b << "\"";
        }
        o << "]"; return o.str();
    });
}

std::string Debugger::setReg(int tid, const std::string& name, const std::string& expr) {
    return post([this, tid, name, expr] {
        int t = tid ? tid : cur_;
        if (state_ != State::Stopped || !th_.count(t)) return Fail("stop the program first");
        user_regs_struct r{}; ptrace(PTRACE_GETREGS, t, 0, &r);
        liveexpr::Env env;
        env.reg = [&](const std::string& n, uint64_t& v) { return RegOf(r, n, v); };
        env.mem = [&](uint64_t a, int sz, uint64_t& v) { v = 0; return rd_(a, &v, (size_t)sz) == (size_t)sz; };
        env.name = names_;
        uint64_t v = 0; std::string err;
        if (!liveexpr::Eval(expr, env, v, err)) return Fail(err);
        std::string low = name; for (char& c : low) c = (char)tolower((unsigned char)c);
        if (!SetRegOf(r, low, v)) return Fail("cannot set '" + name + "' (64-bit registers, rip, rflags and the flags can be set)");
        if (ptrace(PTRACE_SETREGS, t, 0, &r) != 0) return Fail("the kernel refused the new registers");
        return std::string("\"ok\":true");
    });
}

std::string Debugger::eval(int tid, const std::string& expr) {
    return post([this, tid, expr] {
        int t = tid ? tid : cur_;
        user_regs_struct r{}; bool haveRegs = th_.count(t) && th_[t].stopped && ptrace(PTRACE_GETREGS, t, 0, &r) == 0;
        liveexpr::Env env;
        env.reg = [&](const std::string& n, uint64_t& v) { return haveRegs && RegOf(r, n, v); };
        env.mem = [&](uint64_t a, int sz, uint64_t& v) { v = 0; uint8_t b[8]; if (rd_(a, b, (size_t)sz) != (size_t)sz) return false; overlay(a, b, (size_t)sz); memcpy(&v, b, (size_t)sz); return true; };
        env.name = names_;
        uint64_t v = 0; std::string err;
        if (!liveexpr::Eval(expr, env, v, err)) return Fail(err);
        return "\"ok\":true,\"value\":\"" + Hex(v) + "\",\"signed\":" + std::to_string((long long)v);
    });
}
#endif

} // namespace livedbg
