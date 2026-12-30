// LiveSessionLinux.cpp — live::Session (LiveSession.h) over the ptrace agent's INSTR channel
// (protocol: src/LiveInstr.h). The session connects to the agent socket of an `attach`
// session (starting one when there is none for the pid) and keeps that connection open:
// commands go out as lines, replies come back as lines, and breakpoint hits arrive as EV lines
// that must be answered with CONT. An EV that arrives while a reply is awaited is queued and
// dispatched by the next poll().

#include "LiveSession.h"
#include "LiveLinux.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <map>
#include <string>
#include <vector>

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>

namespace live {
namespace {

std::string Hx(uint64_t v) { char b[24]; snprintf(b, sizeof b, "%llx", (unsigned long long)v); return b; }

std::vector<std::string> Split(const std::string& s) {
    std::vector<std::string> t; std::string cur;
    for (char c : s) { if (c == ' ' || c == '\t' || c == '\r') { if (!cur.empty()) { t.push_back(cur); cur.clear(); } } else cur += c; }
    if (!cur.empty()) t.push_back(cur);
    return t;
}

const int kRegs = (int)Reg::Count;

// EV <seq> <E|L> <tid> <wintid> <hook> <depth> <26 hex regs>
struct Event {
    uint64_t seq = 0, tid = 0, winTid = 0, hook = 0;
    bool exit = false;
    uint32_t depth = 0;
    uint64_t regs[(int)Reg::Count] = {};
};
bool ParseEvent(const std::string& ln, Event& e) {
    std::vector<std::string> t = Split(ln);
    if (t.size() != 7 + (size_t)kRegs || t[0] != "EV") return false;
    e.seq = strtoull(t[1].c_str(), nullptr, 10);
    e.exit = t[2] == "L";
    e.tid = strtoull(t[3].c_str(), nullptr, 10);
    e.winTid = strtoull(t[4].c_str(), nullptr, 10);
    e.hook = strtoull(t[5].c_str(), nullptr, 16);
    e.depth = (uint32_t)strtoul(t[6].c_str(), nullptr, 10);
    for (int i = 0; i < kRegs; ++i) e.regs[i] = strtoull(t[7 + i].c_str(), nullptr, 16);
    return true;
}

// ICALL argument tokens: positions 0-3 float/double also go in xmm<i> (the integer slot
// carries the same bits, as for varargs); later positions are stack slots.
std::string CallTokens(const std::vector<CallArg>& args) {
    std::string o = " " + std::to_string(args.size()), x;
    for (size_t i = 0; i < args.size(); ++i) {
        o += " " + Hx(args[i].bits);
        if (i < 4 && args[i].kind != CallArg::Int) x += " x" + std::to_string(i) + "=" + Hx(args[i].bits);
    }
    return o + x;
}

class LinuxSession;

class LinuxSession : public Session {
public:
    ~LinuxSession() override { close(); }
    bool open(int pid, std::string& err) override;
    void close() override;
    bool isOpen() const override { return fd_ >= 0; }
    int pid() const override { return pid_; }
    bool addBreakpoint(uint64_t addr, HookFn onEnter, HookFn onExit, std::string& err) override;
    bool removeBreakpoint(uint64_t addr) override;
    int poll(int timeoutMs) override;
    CallResult callFunction(uint64_t addr, const std::vector<CallArg>& args) override { return Call(0, addr, args); }
    std::vector<ModuleInfo> modules() override { return Modules(pid_); }
    bool readMemory(uint64_t addr, void* dst, size_t n) override;
    bool writeMemory(uint64_t addr, const void* src, size_t n) override;

    CallResult Call(uint64_t tid, uint64_t addr, const std::vector<CallArg>& args);

private:
    struct Hook { HookFn onEnter, onExit; uint8_t orig = 0; };
    struct RetBp { uint8_t orig = 0; int refs = 0; };
    bool SendLine(const std::string& ln);
    bool ReadLine(std::string& out, int timeoutMs);     // false: timeout, or the channel is gone
    std::string Request(const std::string& cmd);         // the reply line; "" = channel gone
    void Dispatch(const std::string& evLine);
    void Lost();
    bool OrigByte(uint64_t a, uint8_t& b) const;         // the byte under one of our int3s

    int fd_ = -1, pid_ = 0;
    bool ownAgent_ = false;
    int agentPid_ = 0;                                    // the agent open() started (ownAgent_)
    std::string buf_;
    std::deque<std::string> queued_;
    std::map<uint64_t, Hook> hooks_;
    std::map<uint64_t, RetBp> retBps_;                    // return breakpoints the agent holds for us
};

class Ctx : public HookContext {
public:
    Ctx(LinuxSession& s, const Event& e) : s_(s), e_(e) { memcpy(regs_, e.regs, sizeof regs_); }
    bool isExit() const override { return e_.exit; }
    uint64_t address() const override { return e_.hook; }
    uint64_t threadId() const override { return e_.tid; }
    uint64_t winThreadId() const override { return e_.winTid; }
    uint32_t depth() const override { return e_.depth; }
    uint64_t returnAddress() const override {
        if (e_.exit) return regs_[(int)Reg::Rip];
        uint64_t ra = 0; s_.readMemory(regs_[(int)Reg::Rsp], &ra, 8); return ra;
    }
    uint64_t reg(Reg r) const override { int i = (int)r; return i >= 0 && i < kRegs ? regs_[i] : 0; }
    bool setReg(Reg r, uint64_t v) override {
        int i = (int)r;
        if (i < 0 || i >= kRegs || r == Reg::Rsp || r == Reg::Rip) return false;
        regs_[i] = v; dirty_[i] = true; return true;
    }
    uint64_t arg(int i) const override {
        static const Reg ar[4] = { Reg::Rcx, Reg::Rdx, Reg::R8, Reg::R9 };
        if (i < 0) return 0;
        if (i < 4) return reg(ar[i]);
        uint64_t v = 0; s_.readMemory(regs_[(int)Reg::Rsp] + 8 + 8ull * i, &v, 8); return v;
    }
    bool setArg(int i, uint64_t v) override {
        static const Reg ar[4] = { Reg::Rcx, Reg::Rdx, Reg::R8, Reg::R9 };
        if (i < 0) return false;
        if (i < 4) return setReg(ar[i], v);
        return s_.writeMemory(regs_[(int)Reg::Rsp] + 8 + 8ull * i, &v, 8);
    }
    void skipExit() override { skipExit_ = true; }
    bool readMemory(uint64_t a, void* d, size_t n) override { return s_.readMemory(a, d, n); }
    bool writeMemory(uint64_t a, const void* src, size_t n) override { return s_.writeMemory(a, src, n); }
    CallResult callFunction(uint64_t addr, const std::vector<CallArg>& args) override { return s_.Call(e_.tid, addr, args); }

    bool skipped() const { return skipExit_; }
    std::string ContLine(bool wantExit) const {
        std::string o = "CONT " + std::to_string(e_.seq) + (wantExit ? " L" : "");
        for (int i = 0; i < kRegs; ++i) if (dirty_[i]) o += std::string(" ") + RegName((Reg)i) + "=" + Hx(regs_[i]);
        return o + "\n";
    }

private:
    LinuxSession& s_;
    Event e_;
    uint64_t regs_[(int)Reg::Count];
    bool dirty_[(int)Reg::Count] = {};
    bool skipExit_ = false;
};

// ---- the channel ------------------------------------------------------------------------
void LinuxSession::Lost() {
    if (fd_ >= 0) ::close(fd_);
    fd_ = -1; buf_.clear();
}
bool LinuxSession::SendLine(const std::string& ln) {
    size_t off = 0;
    while (fd_ >= 0 && off < ln.size()) {
        ssize_t w = ::send(fd_, ln.data() + off, ln.size() - off, MSG_NOSIGNAL);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) { Lost(); return false; }
        off += (size_t)w;
    }
    return fd_ >= 0;
}
bool LinuxSession::ReadLine(std::string& out, int timeoutMs) {
    for (;;) {
        size_t nl = buf_.find('\n');
        if (nl != std::string::npos) { out = buf_.substr(0, nl); buf_.erase(0, nl + 1); return true; }
        if (fd_ < 0) return false;
        pollfd p{ fd_, POLLIN, 0 };
        int r = ::poll(&p, 1, timeoutMs);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return false;
        char b[16384]; ssize_t n = ::read(fd_, b, sizeof b);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { Lost(); return false; }
        buf_.append(b, (size_t)n);
    }
}
std::string LinuxSession::Request(const std::string& cmd) {
    if (!SendLine(cmd)) return "";
    std::string ln;
    for (;;) {
        if (!ReadLine(ln, 60000)) { Lost(); return ""; }      // a minute of silence: the agent is wedged
        if (ln.rfind("EV ", 0) == 0) { queued_.push_back(ln); continue; }
        return ln;
    }
}

// ---- open / close --------------------------------------------------------------------------
bool LinuxSession::open(int pid, std::string& err) {
    if (fd_ >= 0) { err = "a session is already open (pid " + std::to_string(pid_) + ")"; return false; }
    if (pid <= 0 || kill(pid, 0) != 0) { err = "no process " + std::to_string(pid); return false; }
    int cur = 0; std::string exe, sock;
    ownAgent_ = false;
    if (!(CurrentSession(cur, exe, sock) && cur == pid && AgentAlive())) {
        if (!StartSession(pid, "", 0, true) || !AgentAlive()) { err = "the debugger agent did not start (ptrace permission?)"; return false; }
        ownAgent_ = true; agentPid_ = AgentPid();
        if (!CurrentSession(cur, exe, sock)) { err = "no session file"; return false; }
    }
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    sockaddr_un a{}; a.sun_family = AF_UNIX;
    strncpy(a.sun_path, sock.c_str(), sizeof a.sun_path - 1);
    if (fd < 0 || connect(fd, (sockaddr*)&a, sizeof a) != 0) {
        if (fd >= 0) ::close(fd);
        err = "cannot connect to the agent at " + sock; return false;
    }
    fd_ = fd; pid_ = pid;
    std::string hello = Request("INSTR\n");
    if (hello.rfind("OK INSTR", 0) != 0) {
        err = hello.empty() ? "the agent closed the connection" : hello;
        Lost(); if (ownAgent_) EndSession(); ownAgent_ = false;
        return false;
    }
    return true;
}

void LinuxSession::close() {
    if (fd_ >= 0 && SendLine("IQUIT\n")) {
        std::string ln;                                  // events still in flight are dropped:
        while (ReadLine(ln, 5000) && ln != "BYE") {}    // the agent releases their threads
    }
    Lost();
    queued_.clear(); hooks_.clear(); retBps_.clear();
    // Stop the agent only when it is still the one open() started (a later attach may own
    // the session now). With no agent left, EndSession restores the patch journal.
    int ap = ownAgent_ ? AgentPid() : 0;
    if (ownAgent_ && (ap == 0 || ap == agentPid_)) EndSession();
    ownAgent_ = false; agentPid_ = 0; pid_ = 0;
}

// ---- breakpoints and hits ------------------------------------------------------------------
bool LinuxSession::addBreakpoint(uint64_t addr, HookFn onEnter, HookFn onExit, std::string& err) {
    if (fd_ < 0) { err = "no session"; return false; }
    if (hooks_.count(addr)) { err = "a breakpoint is already set there"; return false; }
    std::string r = Request("IHOOK " + std::to_string(hooks_.size() + 1) + " " + Hx(addr) + "\n");
    if (r.rfind("OK", 0) != 0) { err = r.empty() ? "the session is gone" : r.substr(r.rfind("ERR ", 0) == 0 ? 4 : 0); return false; }
    Hook h; h.onEnter = std::move(onEnter); h.onExit = std::move(onExit);
    h.orig = (uint8_t)strtoul(r.c_str() + 2, nullptr, 16);
    hooks_[addr] = std::move(h);
    return true;
}
bool LinuxSession::removeBreakpoint(uint64_t addr) {
    auto it = hooks_.find(addr);
    if (it == hooks_.end() || fd_ < 0) return false;
    hooks_.erase(it);                                   // a callback running for it keeps its own copy
    return Request("IUNHOOK " + Hx(addr) + "\n").rfind("OK", 0) == 0;
}

void LinuxSession::Dispatch(const std::string& ln) {
    Event e;
    if (!ParseEvent(ln, e)) return;
    Ctx c(*this, e);
    bool wantExit = false;
    if (!e.exit) {
        auto it = hooks_.find(e.hook);
        HookFn enter = it != hooks_.end() ? it->second.onEnter : HookFn();
        bool hasExit = it != hooks_.end() && it->second.onExit;
        if (enter) enter(c);
        wantExit = hasExit && !c.skipped() && hooks_.count(e.hook);   // removed in its own callback: no exit
        if (wantExit) {                                 // the agent puts an int3 on the return address
            uint64_t ra = c.returnAddress();
            RetBp& rb = retBps_[ra];
            if (rb.refs++ == 0 && !OrigByte(ra, rb.orig)) ReadMemory(pid_, ra, &rb.orig, 1);
        }
    } else {
        uint64_t ra = e.regs[(int)Reg::Rip];
        auto rb = retBps_.find(ra);
        if (rb != retBps_.end() && --rb->second.refs <= 0) retBps_.erase(rb);
        auto it = hooks_.find(e.hook);
        HookFn leave = it != hooks_.end() ? it->second.onExit : HookFn();
        if (leave) leave(c);
    }
    SendLine(c.ContLine(wantExit));
}

int LinuxSession::poll(int timeoutMs) {
    if (fd_ < 0) return -1;
    int n = 0;
    std::string ln;
    while (!queued_.empty()) { ln = queued_.front(); queued_.pop_front(); Dispatch(ln); ++n; }
    if (!n && ReadLine(ln, timeoutMs)) { if (ln.rfind("EV ", 0) == 0) { Dispatch(ln); ++n; } }
    while (fd_ >= 0 && ReadLine(ln, 0)) { if (ln.rfind("EV ", 0) == 0) { Dispatch(ln); ++n; } }
    while (!queued_.empty()) { ln = queued_.front(); queued_.pop_front(); Dispatch(ln); ++n; }
    return fd_ < 0 && !n ? -1 : n;
}

// ---- memory and calls ----------------------------------------------------------------------
bool LinuxSession::OrigByte(uint64_t a, uint8_t& b) const {
    auto h = hooks_.find(a);
    if (h != hooks_.end()) { b = h->second.orig; return true; }
    auto r = retBps_.find(a);
    if (r != retBps_.end()) { b = r->second.orig; return true; }
    return false;
}
bool LinuxSession::readMemory(uint64_t addr, void* dst, size_t n) {
    if (!pid_ || !ReadMemory(pid_, addr, dst, n)) return false;
    uint8_t* d = (uint8_t*)dst;
    for (auto it = hooks_.lower_bound(addr); it != hooks_.end() && it->first < addr + n; ++it) d[it->first - addr] = it->second.orig;
    for (auto it = retBps_.lower_bound(addr); it != retBps_.end() && it->first < addr + n; ++it) d[it->first - addr] = it->second.orig;
    return true;
}
bool LinuxSession::writeMemory(uint64_t addr, const void* src, size_t n) {
    if (!pid_) return false;
    const uint8_t* s = (const uint8_t*)src;
    bool overBp = hooks_.lower_bound(addr) != hooks_.end() && hooks_.lower_bound(addr)->first < addr + n;
    overBp = overBp || (retBps_.lower_bound(addr) != retBps_.end() && retBps_.lower_bound(addr)->first < addr + n);
    if (!overBp) {                                      // data: straight into the process
        iovec l{ (void*)src, n }, r{ (void*)(uintptr_t)addr, n };
        if (process_vm_writev(pid_, &l, 1, &r, 1, 0) == (ssize_t)n) return true;
    }
    if (fd_ < 0) return false;                          // code pages / bytes under our int3s: the agent
    std::string hex; hex.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) { char b[3]; snprintf(b, sizeof b, "%02x", s[i]); hex += b; }
    if (Request("IWRITE " + Hx(addr) + " " + hex + "\n").rfind("OK", 0) != 0) return false;
    for (auto it = hooks_.lower_bound(addr); it != hooks_.end() && it->first < addr + n; ++it) it->second.orig = s[it->first - addr];
    for (auto it = retBps_.lower_bound(addr); it != retBps_.end() && it->first < addr + n; ++it) it->second.orig = s[it->first - addr];
    return true;
}

CallResult LinuxSession::Call(uint64_t tid, uint64_t addr, const std::vector<CallArg>& args) {
    CallResult res;
    if (fd_ < 0) { res.error = "no session"; return res; }
    std::string r = Request("ICALL " + std::to_string(tid) + " " + Hx(addr) + " i" + CallTokens(args) + "\n");
    std::vector<std::string> t = Split(r);
    if (t.size() >= 3 && t[0] == "RET") {
        res.ok = true;
        res.rax = strtoull(t[1].c_str(), nullptr, 16);
        res.xmm0 = strtoull(t[2].c_str(), nullptr, 16);
    } else res.error = r.empty() ? "the session is gone" : r.substr(r.rfind("ERR ", 0) == 0 ? 4 : 0);
    return res;
}

} // namespace

std::unique_ptr<Session> Session::create() { return std::make_unique<LinuxSession>(); }

} // namespace live
