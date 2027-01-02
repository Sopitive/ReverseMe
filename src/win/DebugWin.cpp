// win/DebugWin.cpp -- the debugger's Windows backend (WaitForDebugEvent / ContinueDebugEvent). The shared part is
// live/Debug.cpp; see live/Debug.h.
//
// Windows reports one event at a time and keeps the whole process frozen until ContinueDebugEvent answers it. The
// all-stop model on top of that: when the program is to stay stopped every thread is suspended too, so an event can be
// answered whenever one thread has to run (a single step) without the others moving.
//
// Exceptions need no hooks here: the kernel reports each one before the program sees it (first chance), and again when
// nothing handled it (second chance: the program is about to die).
#include "mem/Mem.h"
#include "live/Debug.h"
#include "live/DebugInt.h"
#include "live/OsWin.h"
#include <windows.h>
#include <algorithm>
#include <chrono>
#include <cstring>
#ifndef DBG_REPLY_LATER
#define DBG_REPLY_LATER ((DWORD)0x40010001L)
#endif

namespace livedbg {

struct Debugger::Win {
    HANDLE proc = nullptr;
    bool open = false;             // ev waits for ContinueDebugEvent
    DEBUG_EVENT ev{};
    // the open event is an exception the program has not been given yet
    bool exc = false, second = false, edited = false;
    int bias = 0;                  // an int3 of the program: the saved rip is past it by this much
    bool loaderBp = false;         // the system's own int3 (loader / attach thread) is still to come
    bool started = false;          // past the entry point (or attached): module loads are reported
    bool attaching = false;
    std::map<int, HANDLE> h;
    std::set<int> susp;            // suspended by us
    std::set<int> standing;        // stopped on an instruction the user (or a counted hit) has dealt with: a breakpoint there is
                                   // stepped over. Any other thread at a breakpoint's address has yet to hit it.
    std::set<int> stray;           // a single step given up on (the thread sat in a system call) still ends in a trap
    // Where a thread stood when its debug registers were last changed. A hit that was on its way then is reported later,
    // at this address, and the status bit that says which breakpoint it was may be gone.
    std::map<int, uint64_t> drAt;
    std::string image;
    int again = 0;

    void hold(int t) { if (!susp.count(t) && h.count(t) && SuspendThread(h[t]) != (DWORD)-1) susp.insert(t); }
    void let(int t) { if (susp.erase(t) && h.count(t)) ResumeThread(h[t]); }
    bool owns(int t) const { return open && exc && (int)ev.dwThreadId == t; }
    void answer(DWORD how) { if (open) { open = false; exc = false; ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, how); } }
};

namespace {
bool Ctx(HANDLE h, CONTEXT& c, DWORD flags) { c.ContextFlags = flags; return h && GetThreadContext(h, &c); }
constexpr DWORD kRegs = CONTEXT_CONTROL | CONTEXT_INTEGER;
}

// ---- registers -----------------------------------------------------------------------------------------------------
bool Debugger::getRegs(int tid, user_regs_struct& r) {
    if (!win_ || !win_->h.count(tid)) return false;
    CONTEXT c; if (!Ctx(win_->h[tid], c, kRegs)) return false;
    r.rax = c.Rax; r.rbx = c.Rbx; r.rcx = c.Rcx; r.rdx = c.Rdx; r.rsi = c.Rsi; r.rdi = c.Rdi; r.rbp = c.Rbp; r.rsp = c.Rsp;
    r.r8 = c.R8; r.r9 = c.R9; r.r10 = c.R10; r.r11 = c.R11; r.r12 = c.R12; r.r13 = c.R13; r.r14 = c.R14; r.r15 = c.R15;
    r.rip = c.Rip; r.eflags = c.EFlags; r.fs_base = 0; r.gs_base = liveos::ThreadTeb(win_->h[tid]);
    if (win_->owns(tid)) r.rip -= (unsigned)win_->bias;   // shown at the program's int3, not after it
    return true;
}
bool Debugger::setRegs(int tid, const user_regs_struct& r) {
    if (!win_ || !win_->h.count(tid)) return false;
    CONTEXT c; if (!Ctx(win_->h[tid], c, kRegs)) return false;
    uint64_t rip = r.rip;
    if (win_->owns(tid)) {
        // Registers changed at a fault: the instruction runs again with them, and faults again only if they did not
        // help. Moved elsewhere: the exception is over.
        if (r.rip == c.Rip - (unsigned)win_->bias) { rip = c.Rip; win_->edited = true; } else win_->exc = false;
    }
    c.Rax = r.rax; c.Rbx = r.rbx; c.Rcx = r.rcx; c.Rdx = r.rdx; c.Rsi = r.rsi; c.Rdi = r.rdi; c.Rbp = r.rbp; c.Rsp = r.rsp;
    c.R8 = r.r8; c.R9 = r.r9; c.R10 = r.r10; c.R11 = r.r11; c.R12 = r.r12; c.R13 = r.r13; c.R14 = r.r14; c.R15 = r.r15;
    if (state_ == State::Stopped) win_->standing.insert(tid);
    c.Rip = rip; c.EFlags = (DWORD)r.eflags;
    return SetThreadContext(win_->h[tid], &c);
}
bool Debugger::getFpRegs(int tid, user_fpregs_struct& f) {
    CONTEXT c; if (!win_ || !win_->h.count(tid) || !Ctx(win_->h[tid], c, CONTEXT_FLOATING_POINT)) return false;
    memcpy(f.xmm_space, &c.Xmm0, sizeof f.xmm_space); return true;
}
uint64_t Debugger::takeDr6(int tid) {
    CONTEXT c; if (!win_ || !win_->h.count(tid) || !Ctx(win_->h[tid], c, CONTEXT_DEBUG_REGISTERS)) return 0;
    uint64_t d = c.Dr6; if (d & 0xF) { c.Dr6 = 0; SetThreadContext(win_->h[tid], &c); }
    return d;
}
bool Debugger::setDr(int tid, const Bp& b, bool on) {
    CONTEXT c; if (!win_ || !win_->h.count(tid) || !Ctx(win_->h[tid], c, CONTEXT_DEBUG_REGISTERS | CONTEXT_CONTROL)) return false;
    win_->drAt[tid] = c.Rip;
    int s = b.slot; uint64_t d = c.Dr7 & ~(3ull << (2 * s)) & ~(0xFull << (16 + 4 * s));
    DWORD64* dr[4] = { &c.Dr0, &c.Dr1, &c.Dr2, &c.Dr3 };
    if (on) {
        uint64_t rw = b.kind == Kind::HwWrite ? 1 : b.kind == Kind::HwAccess ? 3 : 0;
        uint64_t len = b.kind == Kind::HwExec ? 0 : b.size == 2 ? 1 : b.size == 4 ? 3 : b.size == 8 ? 2 : 0;
        d |= (rw << (16 + 4 * s)) | (len << (18 + 4 * s)) | (1ull << (2 * s));
        *dr[s] = b.addr;
    } else *dr[s] = 0;
    // Only a new breakpoint starts with a clean status bit: taking one away keeps it, a hit may still be on its way.
    c.Dr7 = d; if (on) c.Dr6 &= ~(1ull << s); c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    return SetThreadContext(win_->h[tid], &c);
}

// ---- attach / detach / launch --------------------------------------------------------------------------------------
void Debugger::addThread(int tid, void* handle) {
    HANDLE h = OpenThread(THREAD_ALL_ACCESS, FALSE, (DWORD)tid);   // our own: the event's handle belongs to the system
    if (!h) DuplicateHandle(GetCurrentProcess(), (HANDLE)handle, GetCurrentProcess(), &h, 0, FALSE, DUPLICATE_SAME_ACCESS);
    if (win_->h.count(tid)) CloseHandle(win_->h[tid]);
    win_->h[tid] = h;
    th_[tid] = Th{ tid };
    for (auto& [id, b] : bps_) if (b.inserted && b.kind != Kind::Sw) setDr(tid, b, true);
}

std::string Debugger::attach(int pid) {
    return post([this, pid]() -> std::string {
        if (pid_ == pid && state_ != State::Exited) return "\"ok\":true,\"already\":true";
        if (pid_) detach();
        liveos::EnableDebugPrivilege();
        HANDLE q = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)pid);
        BOOL wow = FALSE; if (q) { IsWow64Process(q, &wow); CloseHandle(q); }
        if (wow) return Fail("process " + std::to_string(pid) + " is a 32-bit program: the debugger handles 64-bit ones (memory scanning and editing work)");
        th_.clear();
        { std::lock_guard<std::mutex> g(bpMu_); bps_.clear(); }
        exc_ = Exc{}; passOnce_.clear(); threadNames_.clear(); suspended_.clear(); deferred_.clear();
        win_ = std::make_shared<Win>(); oldSw_.clear();
        mem::Spare() = true;
        if (!DebugActiveProcess((DWORD)pid)) {
            DWORD e = GetLastError(); win_.reset();
            return Fail("cannot debug process " + std::to_string(pid) + ": " + liveos::ErrText(e) +
                        (e == ERROR_ACCESS_DENIED ? " (run this program as administrator; a protected process stays closed even then)"
                         : e == ERROR_INVALID_PARAMETER ? " (gone, or another debugger is attached to it)" : ""));
        }
        DebugSetProcessKillOnExit(FALSE);   // the program outlives us
        pid_ = pid; state_ = State::Running; reason_.clear();
        win_->attaching = win_->loaderBp = true;
        // the process, its threads and modules are reported first, then an int3 in a thread the system adds
        auto end = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (win_->loaderBp && state_ == State::Running && std::chrono::steady_clock::now() < end) pump();
        win_->attaching = false; win_->started = true;
        if (state_ == State::Exited) return Fail("the process ended while attaching");
        cur_ = th_.count(mainTid_) ? mainTid_ : th_.empty() ? 0 : th_.begin()->first;
        pushLog("attached the debugger to process " + std::to_string(pid) + " (" + std::to_string(th_.size()) + " thread(s))");
        return "\"ok\":true,\"threads\":" + std::to_string(th_.size());
    });
}

std::string Debugger::launch(const liveos::SpawnArgs& a, int& pid) {
    return post([this, &a, &pid]() -> std::string {
        if (pid_) detach();
        th_.clear();
        { std::lock_guard<std::mutex> g(bpMu_); bps_.clear(); }
        exc_ = Exc{}; passOnce_.clear(); threadNames_.clear(); suspended_.clear(); deferred_.clear(); reason_.clear();
        win_ = std::make_shared<Win>(); oldSw_.clear();
        std::string err;
        mem::Spare() = true;
        liveos::SpawnArgs b = a; b.env.push_back({ "_NO_DEBUG_HEAP", "1" });   // the same heap as without a debugger
        if (!liveos::Spawn(b, DEBUG_ONLY_THIS_PROCESS, pid, err)) { win_.reset(); return Fail(err); }
        DebugSetProcessKillOnExit(FALSE);
        pid_ = pid; cur_ = 0; win_->loaderBp = true; state_ = State::Stopped; reason_ = "starting";
        return "\"ok\":true";
    });
}

std::string Debugger::setStartup(const std::string&, uint32_t, bool brk) {
    // the entry point is known when the process is reported (CREATE_PROCESS_DEBUG_EVENT), wherever it was loaded
    return post([this, brk]() -> std::string {
        if (!pid_ || !win_ || win_->started) return Fail("the program is already running");
        breakAtEntry_ = brk; state_ = State::Running; reason_.clear();
        return "\"ok\":true";
    });
}

std::string Debugger::detach() {
    return post([this]() -> std::string {
        if (!pid_) return "\"ok\":true";
        recordReset();
        if (state_ != State::Exited && win_) {
            stopAll(0);
            {
                std::lock_guard<std::mutex> g(bpMu_);
                for (auto& [id, b] : bps_) if (b.inserted) remove(b);
                if (tempInserted_) { wr_(tempAddr_, &tempOrig_, 1); oldSw_.insert(tempAddr_); tempInserted_ = false; }
            }
            for (auto& [t, h] : win_->h) {
                CONTEXT c; if (Ctx(h, c, CONTEXT_DEBUG_REGISTERS)) { c.Dr0 = c.Dr1 = c.Dr2 = c.Dr3 = c.Dr6 = c.Dr7 = 0; SetThreadContext(h, &c); }
            }
            closeEvent();
            // Events already on their way: an int3 of ours that a thread ran just before it was taken out would reach
            // the program as an exception it cannot handle.
            // Every thread runs meanwhile: events put off while they were held come only then.
            win_->attaching = true;
            for (auto& [t, h] : win_->h) win_->let(t);
            for (int n = 0; n < 500 && state_ != State::Exited; ++n) {
                if (!WaitForDebugEvent(&win_->ev, 100)) break;   // (a busy machine takes its time over a report)
                win_->open = true; win_->exc = false;
                int t = (int)win_->ev.dwThreadId;
                if (win_->ev.dwDebugEventCode != EXCEPTION_DEBUG_EVENT) { infoEvent(); win_->answer(DBG_CONTINUE); continue; }
                auto& r = win_->ev.u.Exception.ExceptionRecord; uint64_t at = (uint64_t)r.ExceptionAddress;
                if (r.ExceptionCode == EXCEPTION_BREAKPOINT && wasOurs(at)) {
                    CONTEXT c; if (Ctx(win_->h[t], c, CONTEXT_CONTROL)) { c.Rip = at; SetThreadContext(win_->h[t], &c); }
                    win_->answer(DBG_CONTINUE);
                } else win_->answer(r.ExceptionCode == EXCEPTION_SINGLE_STEP || (win_->loaderBp && r.ExceptionCode == EXCEPTION_BREAKPOINT) ? DBG_CONTINUE : DBG_EXCEPTION_NOT_HANDLED);
            }
            DebugActiveProcessStop((DWORD)pid_);
        }
        if (win_) for (auto& [t, h] : win_->h) CloseHandle(h);
        win_.reset();
        th_.clear(); deferred_.clear(); suspended_.clear();
        { std::lock_guard<std::mutex> g(bpMu_); for (auto& [id, b] : bps_) { b.inserted = false; b.slot = -1; } }
        pushLog("detached; breakpoints removed, the program runs on");
        pid_ = 0; mainTid_ = 0; state_ = State::Detached; outTid_ = 0; tempAddr_ = 0;
        return "\"ok\":true";
    });
}

std::string Debugger::threadName(int tid) {
    if (auto it = threadNames_.find(tid); it != threadNames_.end()) return it->second;
    return win_ && win_->h.count(tid) ? liveos::ThreadName(win_->h[tid]) : "";
}

// ---- events --------------------------------------------------------------------------------------------------------
void Debugger::pump() {
    for (int n = 0; n < 64 && state_ == State::Running && win_; ++n) {
        if (win_->open) return;
        if (!WaitForDebugEvent(&win_->ev, n ? 0 : 5)) return;
        win_->open = true; win_->exc = win_->second = win_->edited = false; win_->bias = 0;
        handleEvent();
    }
}

// Answer the open event. An exception nobody asked to swallow goes to the program.
void Debugger::closeEvent() {
    if (!win_ || !win_->open) return;
    int t = (int)win_->ev.dwThreadId;
    if (win_->exc && win_->edited && !win_->second && IsHardware(win_->ev.u.Exception.ExceptionRecord.ExceptionCode)) {
        // its registers were edited: run the instruction again; if it still faults, that one is the program's
        auto& r = win_->ev.u.Exception.ExceptionRecord;
        if (win_->bias) { CONTEXT c; if (Ctx(win_->h[t], c, CONTEXT_CONTROL)) { c.Rip -= (unsigned)win_->bias; SetThreadContext(win_->h[t], &c); } }
        passOnce_[t] = { r.ExceptionCode, (uint64_t)r.ExceptionAddress };
        win_->answer(DBG_CONTINUE); return;
    }
    win_->answer(win_->exc ? DBG_EXCEPTION_NOT_HANDLED : DBG_CONTINUE);
}

// Everything that is not an exception: bookkeeping, no stop. The caller answers the event.
void Debugger::infoEvent() {
    DEBUG_EVENT& e = win_->ev; int tid = (int)e.dwThreadId;
    switch (e.dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT: {
            auto& i = e.u.CreateProcessInfo;
            win_->proc = i.hProcess; mainTid_ = cur_ = tid; addThread(tid, i.hThread);
            if (i.hFile) { win_->image = liveos::FilePath(i.hFile); CloseHandle(i.hFile); }
            if (!win_->attaching && i.lpStartAddress) {   // launched: wait at the entry point
                Bp b; b.id = nextId_++; b.kind = Kind::Sw; b.addr = (uint64_t)i.lpStartAddress; b.role = 6; b.oneshot = true;
                bool ok; { std::lock_guard<std::mutex> g(bpMu_); ok = insert(b); if (ok) bps_[b.id] = b; }
                if (!ok) { pushLog("no breakpoint at the entry point: " + b.note); win_->started = true; }
            }
            break;
        }
        case CREATE_THREAD_DEBUG_EVENT: addThread(tid, e.u.CreateThread.hThread); break;
        case EXIT_THREAD_DEBUG_EVENT:
            if (win_->h.count(tid)) CloseHandle(win_->h[tid]);
            win_->h.erase(tid); win_->susp.erase(tid); win_->stray.erase(tid); win_->standing.erase(tid); win_->drAt.erase(tid); th_.erase(tid); suspended_.erase(tid); passOnce_.erase(tid); threadNames_.erase(tid);
            break;
        case EXIT_PROCESS_DEBUG_EVENT: {
            uint32_t c = e.u.ExitProcess.dwExitCode; char b[24]; snprintf(b, sizeof b, c > 0xFFFF ? "0x%08X" : "%u", c);
            { std::lock_guard<std::mutex> g(bpMu_); for (auto& [id, x] : bps_) x.inserted = false; tempInserted_ = false; }
            for (auto& [t, h] : win_->h) CloseHandle(h);
            win_->h.clear(); win_->susp.clear(); th_.clear(); exc_.valid = false; outTid_ = 0;
            state_ = State::Exited; reason_ = std::string("the process exited (code ") + b + ")";
            pushLog(reason_);
            break;
        }
        case OUTPUT_DEBUG_STRING_EVENT: {
            auto& d = e.u.DebugString; std::string s;
            size_t n = std::min<size_t>(d.nDebugStringLength, 4000);
            if (d.fUnicode) {
                std::wstring w(n, L'\0'); w.resize(rd_((uint64_t)d.lpDebugStringData, w.data(), n * 2) / 2);
                int k = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
                s.resize((size_t)std::max(k, 0)); WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), s.data(), k, nullptr, nullptr);
            } else { s.resize(n); s.resize(rd_((uint64_t)d.lpDebugStringData, s.data(), n)); }
            while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == 0)) s.pop_back();
            pushLog("debug output (thread " + std::to_string(tid) + "): " + s);
            break;
        }
        case LOAD_DLL_DEBUG_EVENT: {
            std::string path = e.u.LoadDll.hFile ? liveos::FilePath(e.u.LoadDll.hFile) : "";
            if (e.u.LoadDll.hFile) CloseHandle(e.u.LoadDll.hFile);
            if (win_->started) pendingLoads_[tid].push_back(path);
            break;
        }
        default: break;   // UNLOAD_DLL, RIP
    }
}

// A module was mapped while the program runs. Its code is there, its initializer has not run: saved breakpoints are
// restored in time for it. Everything is stopped on return when the user asked for that, else running.
void Debugger::moduleLoaded(int tid, const std::string& path) {
    std::string base = path.substr(path.find_last_of("\\/") + 1), lo = base, f = breakOnLoad_;
    for (char& c : lo) c = (char)tolower((unsigned char)c);
    for (char& c : f) c = (char)tolower((unsigned char)c);
    stopAll(tid); state_ = State::Stopped; cur_ = tid;
    if (onLoad_) onLoad_(base);
    if (!f.empty() && (f == "*" || lo.find(f) != std::string::npos)) { stopHere(tid, "module loaded: " + base); return; }
    resumeAll();
}

void Debugger::handleEvent() {
    int tid = (int)win_->ev.dwThreadId;
    if (win_->ev.dwDebugEventCode != EXCEPTION_DEBUG_EVENT) {
        infoEvent();
        if (state_ == State::Exited) { win_->answer(DBG_CONTINUE); return; }
        if (auto it = pendingLoads_.find(tid); it != pendingLoads_.end()) {
            auto v = it->second; pendingLoads_.erase(it);
            if (th_.count(tid)) th_[tid].stopped = true;
            for (auto& p : v) moduleLoaded(tid, p);
            return;
        }
        win_->answer(DBG_CONTINUE); return;
    }
    if (!th_.count(tid)) addThread(tid, nullptr);
    th_[tid].stopped = true;
    auto& r = win_->ev.u.Exception.ExceptionRecord; uint64_t at = (uint64_t)r.ExceptionAddress;
    bool first = win_->ev.u.Exception.dwFirstChance != 0;
    if (r.ExceptionCode == EXCEPTION_BREAKPOINT) {
        bool ours = isOurInt3(at) && !wasOurs(at);
        CONTEXT c;
        if (ours && first) {   // the shared handler expects rip after the int3, as the processor leaves it
            if (Ctx(win_->h[tid], c, CONTEXT_CONTROL) && c.Rip != at + 1) { c.Rip = at + 1; SetThreadContext(win_->h[tid], &c); }
            onTrap(tid); return;
        }
        if (first && wasOurs(at)) {   // hit just before it was removed
            if (Ctx(win_->h[tid], c, CONTEXT_CONTROL)) { c.Rip = at; SetThreadContext(win_->h[tid], &c); }
            contThread(tid, 0); return;
        }
        if (first && win_->loaderBp) { win_->loaderBp = false; contThread(tid, 0); return; }
        if (Ctx(win_->h[tid], c, CONTEXT_CONTROL)) win_->bias = c.Rip == at + 1 ? 1 : 0;
    }
    if (r.ExceptionCode == EXCEPTION_SINGLE_STEP && first) {
        CONTEXT c; uint64_t dr6 = Ctx(win_->h[tid], c, CONTEXT_DEBUG_REGISTERS) ? c.Dr6 : 0;
        if (dr6 & 0xF) {
            bool ours = false; for (auto& [id, b] : bps_) if (b.inserted && b.enabled && b.slot >= 0 && b.kind != Kind::Sw && (dr6 & (1ull << b.slot))) ours = true;
            if (ours) { onTrap(tid); return; }
            takeDr6(tid); contThread(tid, 0); return;   // from a hardware breakpoint removed a moment ago
        }
        if (win_->stray.erase(tid)) { contThread(tid, 0); return; }
        if (auto d = win_->drAt.find(tid); d != win_->drAt.end() && d->second == at) { win_->drAt.erase(d); contThread(tid, 0); return; }
    }
    onWinException(first);
}

void Debugger::onWinException(bool first) {
    int tid = (int)win_->ev.dwThreadId;
    auto& r = win_->ev.u.Exception.ExceptionRecord;
    win_->exc = true; win_->second = !first;
    Exc e; e.tid = tid; e.unhandled = !first; e.code = r.ExceptionCode; e.addr = (uint64_t)r.ExceptionAddress;
    for (DWORD i = 0; i < std::min<DWORD>(r.NumberParameters, 15); ++i) e.params.push_back(r.ExceptionInformation[i]);
    e.hardware = e.rewound = IsHardware(e.code); e.hasCtx = e.hardware;
    char code[16]; snprintf(code, sizeof code, "%08X", e.code);
    if (e.code == 0xC0000005 && e.params.size() >= 2) e.desc = std::string(e.params[0] == 1 ? "writing " : e.params[0] == 8 ? "executing " : "reading ") + Hex(e.params[1]);
    if (first && e.code == 0x406D1388 && e.params.size() >= 3 && e.params[0] == 0x1000) {   // SetThreadName, the old way
        char nm[64] = {}; rd_(e.params[1], nm, sizeof nm - 1);
        int who = (int)(uint32_t)e.params[2]; threadNames_[th_.count(who) ? who : tid] = nm;
        contThread(tid, 0); return;
    }
    if (first) if (auto po = passOnce_.find(tid); po != passOnce_.end()) {
        bool same = po->second.first == e.code && po->second.second == e.addr; passOnce_.erase(po);
        if (same) { pushLog("exception " + std::string(code) + " passed to the program"); passTrap(tid); return; }
    }
    std::string act;
    if (e.unhandled) act = breakUnhandled_ ? "break" : "log";
    else if (auto it = excRules_.find(e.code); it != excRules_.end()) act = it->second;
    else act = DefaultAction(e.code);
    std::string what = std::string(e.unhandled ? "unhandled exception " : "exception ") + code + (ExcName(e.code)[0] ? std::string(" (") + ExcName(e.code) + ")" : "")
                     + (e.desc.empty() ? "" : " " + e.desc) + " at " + Hex(e.addr) + ", thread " + std::to_string(tid);
    if (act == "ignore") { passTrap(tid); return; }
    if (act != "break") { pushLog(what + ": passed to the program"); passTrap(tid); return; }
    e.valid = true; exc_ = e;
    stopHere(tid, what);
}

// ---- stopping and resuming -----------------------------------------------------------------------------------------
// sig 0: what is open is dealt with; else the exception goes to the program.
void Debugger::contThread(int tid, int sig) {
    auto it = th_.find(tid); if (it == th_.end()) { if (win_->open && (int)win_->ev.dwThreadId == tid) win_->answer(DBG_CONTINUE); return; }
    it->second.stopped = false;
    if (!suspended_.count(tid)) win_->let(tid); else it->second.stopped = true;
    if (win_->open && (int)win_->ev.dwThreadId == tid) win_->answer(sig ? DBG_EXCEPTION_NOT_HANDLED : DBG_CONTINUE);
}
void Debugger::passTrap(int tid) { contThread(tid, 1); }

// tid: the thread whose event this is (0: none).
void Debugger::stopAll(int tid) {
    for (auto& [t, x] : th_) { win_->hold(t); x.stopped = true; }
    if (tid) win_->standing.insert(tid);
    settle();
}

// Every thread is held; take the events that were already on their way, so that nothing is in flight while registers
// are read and written. (Under Wine a thread that waits to report an event has no readable registers: asking for them
// would wait for ever.) The exception a stop is about stays open: the program gets it on continue.
void Debugger::settle() {
    if (win_->open && win_->exc) return;
    if (win_->open) win_->answer(DBG_CONTINUE);
    while (state_ != State::Exited && WaitForDebugEvent(&win_->ev, 0)) aside();
}

// An event of a thread that has to wait: threads and modules are noted, an exception is put back.
void Debugger::aside() {
    win_->open = true; win_->exc = win_->second = win_->edited = false; win_->bias = 0;
    int t = (int)win_->ev.dwThreadId; bool isExc = win_->ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT;
    if (!isExc) infoEvent();
    if (win_->h.count(t)) { win_->hold(t); th_[t].stopped = true; }
    if (!isExc) { win_->answer(DBG_CONTINUE); return; }
    DWORD code = win_->ev.u.Exception.ExceptionRecord.ExceptionCode;
    if (code == EXCEPTION_SINGLE_STEP && win_->stray.erase(t)) { win_->answer(DBG_CONTINUE); return; }
    putBack();
}

// Modules that were mapped while events were put aside.
void Debugger::flushLoads() {
    auto loads = std::move(pendingLoads_); pendingLoads_.clear();
    if (onLoad_) for (auto& [t, v] : loads) for (auto& p : v) onLoad_(p.substr(p.find_last_of("\\/") + 1));
}

// putBack did it for the events that had arrived. A thread can also be held between running into an int3 and the report of
// it: nothing is waiting then, and rip is one byte into the instruction. handleEvent and rawStep take the report as it comes.
void Debugger::rewindQueued() {
    std::vector<int> ids; for (auto& [t, x] : th_) if (win_->h.count(t) && !win_->owns(t) && !win_->standing.count(t)) ids.push_back(t);
    for (int t : ids) {
        CONTEXT c; if (!th_.count(t) || !Ctx(win_->h[t], c, CONTEXT_CONTROL) || !isOurInt3(c.Rip - 1)) continue;
        std::string mnem; int size = 0; bool call = false, ret = false;
        if (!decode(c.Rip - 1, mnem, size, call, ret)) continue;
        if (size > 1) { c.Rip -= 1; SetThreadContext(win_->h[t], &c); }
        // after a one-byte instruction it may just as well have gone past it: one step tells (and puts it back if not)
        else if (!win_->open) rawStep(t);
        if (state_ == State::Exited) return;
    }
}
void Debugger::requeue(int) {}

void Debugger::resumeAll() {
    exc_.valid = false; ran_ = Ran::Free;
    if (!pendingLoads_.empty()) flushLoads();
    std::vector<int> ids; for (int t : win_->standing) if (!suspended_.count(t)) ids.push_back(t);
    for (int t : ids) if (th_.count(t) && !win_->owns(t)) stepOverBpAt(t);
    if (state_ == State::Exited) return;
    state_ = State::Running;
    for (auto& [t, x] : th_) if (!suspended_.count(t)) { x.stopped = false; win_->let(t); }
    closeEvent();
}

bool Debugger::isOurInt3(uint64_t at) {
    if (tempInserted_ && tempAddr_ == at) return true;
    for (auto& [id, b] : bps_) if (b.inserted && b.kind == Kind::Sw && b.addr == at) return true;
    return wasOurs(at);
}

// The open event is an exception of a thread that is held while another one steps. Put the thread back onto its
// instruction: when it runs again it stops there again. What cannot be repeated (an exception the program raised, an
// access a data breakpoint saw) is asked for again instead; that is left for those, Wine's server does not survive much of it.
void Debugger::putBack() {
    int t = (int)win_->ev.dwThreadId; auto& r = win_->ev.u.Exception.ExceptionRecord; uint64_t at = (uint64_t)r.ExceptionAddress;
    CONTEXT c; bool again = false;
    if (win_->ev.u.Exception.dwFirstChance && win_->h.count(t) && Ctx(win_->h[t], c, CONTEXT_CONTROL)) {
        if (r.ExceptionCode == EXCEPTION_BREAKPOINT) { again = true; c.Rip = at; SetThreadContext(win_->h[t], &c); }
        else if (r.ExceptionCode == EXCEPTION_SINGLE_STEP) {
            CONTEXT d; uint64_t dr6 = Ctx(win_->h[t], d, CONTEXT_DEBUG_REGISTERS) ? d.Dr6 : 0;
            for (auto& [id, b] : bps_) if (b.kind == Kind::HwExec && b.addr == c.Rip && b.slot >= 0 && (dr6 & (1ull << b.slot))) again = true;
            if (again) takeDr6(t);
        }
        else again = IsHardware(r.ExceptionCode);
    }
    win_->answer(again ? DBG_CONTINUE : DBG_REPLY_LATER);
}

// Run one instruction of tid with every other thread held (the caller stopped them). The event it ends in stays open.
Debugger::Stepped Debugger::rawStep(int tid) {
    if (!win_->h.count(tid)) return Stepped::Gone;
    if (win_->open && win_->exc && (int)win_->ev.dwThreadId != tid && !win_->second) {
        // another thread's exception has not been given to the program: it comes again when that thread runs
        auto& r = win_->ev.u.Exception.ExceptionRecord;
        passOnce_[(int)win_->ev.dwThreadId] = { r.ExceptionCode, (uint64_t)r.ExceptionAddress };
        putBack();
    } else if (win_->open && !win_->owns(tid)) win_->answer(DBG_CONTINUE);
    CONTEXT c; if (!Ctx(win_->h[tid], c, CONTEXT_CONTROL)) return Stepped::Gone;
    const uint64_t from = c.Rip;
    c.EFlags |= 0x100; SetThreadContext(win_->h[tid], &c);
    win_->let(tid);
    if (win_->open) closeEvent();
    auto end = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    for (;;) {
        bool late = std::chrono::steady_clock::now() >= end;
        if (late || !WaitForDebugEvent(&win_->ev, 50)) {
            if (!late) continue;
            win_->hold(tid); win_->stray.insert(tid);   // inside a system call that waits (for a thread we hold, or for long)
            return Stepped::Blocked;
        }
        int t = (int)win_->ev.dwThreadId;
        if (t == tid && win_->ev.dwDebugEventCode != EXCEPTION_DEBUG_EVENT) {   // a thread started, a module loaded: the step goes on
            win_->open = true; win_->exc = false; infoEvent(); win_->answer(DBG_CONTINUE);
            if (state_ == State::Exited || !win_->h.count(tid)) return Stepped::Gone;
            continue;
        }
        if (t != tid) { aside(); if (state_ == State::Exited) return Stepped::Gone; continue; }
        win_->open = true; win_->exc = win_->second = win_->edited = false; win_->bias = 0;
        win_->hold(tid); th_[tid].stopped = true;
        if (Ctx(win_->h[tid], c, CONTEXT_CONTROL) && (c.EFlags & 0x100)) { c.EFlags &= ~0x100u; SetThreadContext(win_->h[tid], &c); }
        auto& r = win_->ev.u.Exception.ExceptionRecord; uint64_t at = (uint64_t)r.ExceptionAddress;
        if (r.ExceptionCode == EXCEPTION_SINGLE_STEP) {
            // a hardware breakpoint it had already run into, reported now: no step was made either
            bool hit = (takeDr6(tid) & 0xF) && c.Rip == from;
            if (hit) win_->answer(DBG_CONTINUE);
            return hit ? Stepped::OurTrap : Stepped::Done;
        }
        if (r.ExceptionCode == EXCEPTION_BREAKPOINT && isOurInt3(at)) {
            // It had run into one of our int3s before it was held, and that is what was reported: no step was made.
            // Back onto the instruction: running on, it hits the breakpoint again and is handled as a hit.
            if (Ctx(win_->h[tid], c, CONTEXT_CONTROL)) { c.Rip = at; c.EFlags &= ~0x100u; SetThreadContext(win_->h[tid], &c); }
            win_->answer(DBG_CONTINUE); return Stepped::OurTrap;
        }
        win_->exc = true; win_->second = !win_->ev.u.Exception.dwFirstChance;
        if (r.ExceptionCode == EXCEPTION_BREAKPOINT && c.Rip == (uint64_t)r.ExceptionAddress + 1) win_->bias = 1;
        return Stepped::Exception;
    }
}

void Debugger::stepPastTemp(int tid) { stopAll(tid); win_->standing.erase(tid); rawStep(tid); for (auto& [t, x] : th_) if (t != tid && !suspended_.count(t)) { x.stopped = false; win_->let(t); } }

void Debugger::stepOverBpAt(int tid) {
    win_->standing.erase(tid);
    user_regs_struct r{}; if (!getRegs(tid, r)) return;
    uint64_t at = 0; uint8_t orig = 0; int slot = -1; Bp hw;
    {
        std::lock_guard<std::mutex> g(bpMu_);
        for (auto& [id, b] : bps_) {
            if (!b.inserted || b.addr != r.rip) continue;
            if (b.kind == Kind::HwExec) { slot = b.slot; hw = b; }
            if (b.kind == Kind::Sw) { at = b.addr; orig = b.orig; }
        }
        if (at) wr_(at, &orig, 1);
    }
    if (!at && slot < 0) return;
    if (slot >= 0) setDr(tid, hw, false);
    rawStep(tid);
    if (slot >= 0 && th_.count(tid)) setDr(tid, hw, true);
    if (at && state_ != State::Exited) { std::lock_guard<std::mutex> g(bpMu_); uint8_t cc = 0xCC; for (auto& [id, b] : bps_) if (b.inserted && b.kind == Kind::Sw && b.addr == at) wr_(at, &cc, 1); }
}

bool Debugger::stepOne(int tid, std::string& why) {
    user_regs_struct r{}; if (!getRegs(tid, r)) { why = "cannot read the registers"; return false; }
    if (win_->owns(tid)) {
        uint32_t code = win_->ev.u.Exception.ExceptionRecord.ExceptionCode;
        if (win_->second) { why = "nothing handled this exception: continuing ends the program (skip the instruction, or move rip)"; return false; }
        if (!IsHardware(code)) { why = "the program raised this exception: continue to let it handle it"; return false; }
        win_->edited = true;   // step the faulting instruction itself again
    }
    uint64_t at = 0; uint8_t orig = 0; std::vector<Bp> hw;
    {
        std::lock_guard<std::mutex> g(bpMu_);
        for (auto& [id, b] : bps_) if (b.inserted && b.addr == r.rip) { if (b.kind == Kind::Sw) { at = b.addr; orig = b.orig; } else if (b.kind == Kind::HwExec) hw.push_back(b); }
        if (at) wr_(at, &orig, 1);
    }
    for (auto& b : hw) setDr(tid, b, false);
    Stepped s = rawStep(tid);
    if (s == Stepped::OurTrap) {   // now it stands on the breakpoint: start again from there
        if (at) { std::lock_guard<std::mutex> g(bpMu_); uint8_t cc = 0xCC; wr_(at, &cc, 1); }
        for (auto& b : hw) setDr(tid, b, true);
        return ++win_->again < 4 ? stepOne(tid, why) : (why = "the thread keeps hitting a breakpoint", false);
    }
    win_->again = 0;
    passOnce_.erase(tid);
    if (th_.count(tid)) for (auto& b : hw) setDr(tid, b, true);
    if (at && state_ != State::Exited) { std::lock_guard<std::mutex> g(bpMu_); uint8_t cc = 0xCC; wr_(at, &cc, 1); }
    if (s == Stepped::Gone) { why = "the thread ended"; return false; }
    takeDr6(tid); win_->standing.insert(tid);
    if (!pendingLoads_.empty()) flushLoads();
    if (s == Stepped::Blocked) why = "still inside a system call (it may wait for a thread that is stopped: continue)";
    if (s == Stepped::Exception) { char b[16]; snprintf(b, sizeof b, "%08X", (unsigned)win_->ev.u.Exception.ExceptionRecord.ExceptionCode); why = std::string("exception ") + b + " (delivered when you continue)"; }
    return true;
}

std::string Debugger::suspend(int tid, bool on) {
    return post([this, tid, on]() -> std::string {
        auto it = th_.find(tid);
        if (it == th_.end()) return Fail("no thread " + std::to_string(tid));
        if (on == (suspended_.count(tid) != 0)) return "\"ok\":true";
        if (on) { suspended_.insert(tid); if (state_ == State::Running) { win_->hold(tid); it->second.stopped = true; } }
        else {
            suspended_.erase(tid);
            if (state_ == State::Running) {
                if (win_->standing.count(tid)) { stopAll(tid); resumeAll(); } else { it->second.stopped = false; win_->let(tid); }
            }
        }
        pushLog("thread " + std::to_string(tid) + (on ? " suspended" : " resumed"));
        return "\"ok\":true";
    });
}

// ---- exceptions and startup ----------------------------------------------------------------------------------------
std::string Debugger::setExceptionHooks(uint64_t, uint64_t, uint64_t) { return "\"ok\":true"; }   // the kernel reports them
std::string Debugger::setLoadHook(uint64_t) { return "\"ok\":true"; }                               // ... and module loads

void Debugger::onException(int tid, int) { contThread(tid, 0); }   // the hidden breakpoints exist on Linux only

void Debugger::onLoader(int tid, int role) {
    if (role != 6) { contThread(tid, 0); return; }
    user_regs_struct r{}; getRegs(tid, r);
    stopAll(tid); state_ = State::Stopped; cur_ = tid;
    for (auto it = bps_.begin(); it != bps_.end();) { if (it->second.role == 6) { std::lock_guard<std::mutex> g(bpMu_); remove(it->second); it = bps_.erase(it); } else ++it; }
    win_->started = true; win_->loaderBp = false;
    pushLog("the program reached its entry point at " + Hex(r.rip));
    if (onLoad_) onLoad_("");
    if (breakAtEntry_) stopHere(tid, "entry point"); else resumeAll();
}

std::string Debugger::skipException() {
    return post([this]() -> std::string {
        if (state_ != State::Stopped || !exc_.valid) return Fail("not stopped on an exception");
        if (inPast()) return Fail("a recorded moment is shown: go back to now first");
        if (!exc_.hardware) return Fail("only a fault can be skipped (this one was raised by the program: continue to let it handle it)");
        int tid = exc_.tid; user_regs_struct u{};
        if (!getRegs(tid, u)) return Fail("cannot read the registers");
        std::string mnem; int size = 0; bool isCall = false, isRet = false;
        if (!decode(u.rip, mnem, size, isCall, isRet) || size <= 0) return Fail("cannot decode the faulting instruction");
        u.rip += (uint64_t)size;
        if (!setRegs(tid, u)) return Fail("cannot set the registers");
        win_->exc = false; passOnce_.erase(tid);
        pushLog("skipped the faulting " + mnem + " at " + Hex(u.rip - (unsigned)size) + " (the program does not see the exception)");
        exc_.valid = false; cur_ = tid; reason_ = "skipped a faulting instruction";
        return "\"ok\":true,\"rip\":\"" + Hex(u.rip) + "\"";
    });
}

// Memory inside the target needs no system call there: liveos::Alloc / Free / Protect.
bool Debugger::remoteSyscall(long, const std::vector<uint64_t>&, uint64_t&, std::string& err) { err = "not needed on Windows"; return false; }

} // namespace livedbg
