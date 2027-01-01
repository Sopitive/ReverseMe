// live/Debug.cpp -- see Debug.h. What both platforms share: the command queue, breakpoints with their conditions and
// log text, stepping, register and expression views. The part that talks to the system is DebugLinux.cpp (ptrace) and
// win/DebugWin.cpp (the Windows debug API).
#include "live/Debug.h"
#include "live/DebugInt.h"
#include "live/Expr.h"
#include <capstone/capstone.h>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <future>
#include <sstream>
namespace livedbg {

static const char* const kPast = "a recorded moment is shown: go back to now first";

bool RegOf(const user_regs_struct& r, const std::string& n, uint64_t& v) {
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
            qCv_.wait_for(g, std::chrono::milliseconds(state_ == State::Recording ? 0 : state_ == State::Running ? kPollMs : 20), [this] { return !q_.empty() || quit_; });
            work.swap(q_);
        }
        for (auto& w : work) w();
        if (state_ == State::Running) pump();
        if (state_ == State::Recording) recordSome();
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

size_t Debugger::overlay(uint64_t addr, uint8_t* buf, size_t n) {
    std::lock_guard<std::mutex> g(bpMu_);
    for (auto& [id, b] : bps_) if (b.inserted && b.kind == Kind::Sw && b.addr >= addr && b.addr < addr + n) buf[b.addr - addr] = b.orig;
    if (tempInserted_ && tempAddr_ >= addr && tempAddr_ < addr + n) buf[tempAddr_ - addr] = tempOrig_;
    return viewPos_ >= 0 ? rec_.memory((uint64_t)(int64_t)viewPos_, addr, buf, n) : 0;
}

std::string Debugger::status() {
    return post([this] {
        static const char* st[] = { "detached", "running", "stopped", "exited", "running" };
        std::ostringstream o;
        o << "\"ok\":true,\"state\":\"" << st[(int)state_] << "\",\"pid\":" << pid_ << ",\"tid\":" << cur_ << ",\"reason\":\"" << Esc(reason_) << "\"";
        uint64_t rip = 0;
        if (state_ == State::Stopped && th_.count(cur_)) { user_regs_struct r{}; if (viewRegs(cur_, r)) rip = r.rip; }
        o << ",\"rip\":\"" << Hex(rip) << "\",\"threads\":[";
        bool first = true;
        for (auto& [t, x] : th_) {
            uint64_t trip = 0;
            if (x.stopped) { user_regs_struct r{}; if (viewRegs(t, r)) trip = r.rip; }
            o << (first ? "" : ",") << "{\"tid\":" << t << ",\"name\":\"" << Esc(threadName(t)) << "\",\"stopped\":" << (x.stopped ? "true" : "false") << ",\"rip\":\"" << Hex(trip)
              << "\",\"suspended\":" << (suspended_.count(t) ? "true" : "false") << "}";
            first = false;
        }
        { std::lock_guard<std::mutex> g(logMu_); o << "],\"log_next\":" << (logBase_ + log_.size()); }
        if (exc_.valid && state_ == State::Stopped) o << ",\"exception\":" << excJson();
        o << ",\"rec\":" << recJson();
        return o.str();
    });
}

void Debugger::stopHere(int tid, const std::string& reason) {
    stopAll(tid); rewindQueued();
    state_ = State::Stopped; cur_ = tid; reason_ = reason; recOn_ = false;
    if (tid == rec_.tid()) catchUp(tid);
    user_regs_struct r{}; getRegs(tid, r);
    pushLog("stopped: " + reason + " at " + Hex(r.rip) + " (thread " + std::to_string(tid) + ")");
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

// Expressions on a stopped thread: its registers, memory as the program sees it.
liveexpr::Env Debugger::envOf(const user_regs_struct& r) {
    liveexpr::Env env;
    env.reg = [r](const std::string& n, uint64_t& v) { return RegOf(r, n, v); };
    env.mem = [this](uint64_t a, int sz, uint64_t& v) { v = 0; uint8_t buf[8]; if (rd_(a, buf, (size_t)sz) != (size_t)sz) return false; overlay(a, buf, (size_t)sz); memcpy(&v, buf, (size_t)sz); return true; };
    env.name = names_;
    return env;
}

bool Debugger::condition(Bp& b, const liveexpr::Env& env) {
    if (b.cond.empty()) return true;
    uint64_t v = 0; std::string err;
    if (liveexpr::Eval(b.cond, env, v, err)) return v != 0;
    b.note = "condition: " + err; pushLog("breakpoint " + std::to_string(b.id) + ": condition error (" + err + "), breaking");
    return true;
}

void Debugger::onTrap(int tid) {
    user_regs_struct r{}; getRegs(tid, r);
    uint64_t dr6 = takeDr6(tid);
    // the internal "run to here" breakpoint
    if (tempInserted_ && r.rip - 1 == tempAddr_) {
        r.rip -= 1; setRegs(tid, r);
        // step over: the same thread in a deeper round of the same function is not there yet
        if (tempTid_ == 0 || (tempTid_ == tid && r.rsp >= tempSp_)) {
            { std::lock_guard<std::mutex> g(bpMu_); wr_(tempAddr_, &tempOrig_, 1); oldSw_.insert(tempAddr_); tempInserted_ = false; }
            if (tid == rec_.tid() && tempTid_ == tid) ran_ = tempRan_;
            if (recOn_ && tempTid_ == tid) {   // a call run over while recording returned: go on recording
                stopAll(tid); rewindQueued(); catchUp(tid);
                if (th_.count(tid)) { state_ = State::Recording; cur_ = tid; }
                return;
            }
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
        stepPastTemp(tid);
        { std::lock_guard<std::mutex> g(bpMu_); uint8_t cc = 0xCC; wr_(tempAddr_, &cc, 1); }
        contThread(tid, 0);
        return;
    }
    Bp* hit = nullptr;
    for (auto& [id, b] : bps_) {
        if (!b.inserted || !b.enabled) continue;
        if (b.kind == Kind::Sw && b.addr == r.rip - 1) { hit = &b; r.rip -= 1; setRegs(tid, r); break; }
        if (b.kind != Kind::Sw && b.slot >= 0 && (dr6 & (1ull << b.slot)) && (b.kind != Kind::HwExec || b.addr == r.rip)) { hit = &b; break; }
    }
    if (!hit && wasOurs(r.rip - 1)) { r.rip -= 1; setRegs(tid, r); contThread(tid, 0); return; }
    if (!hit && (dr6 & 0xF)) { contThread(tid, 0); return; }   // a hardware breakpoint that was removed while this hit was on its way
    if (!hit) { passTrap(tid); return; }   // the program's own int3 (or a debugger check): it is the program's
    Bp& b = *hit;
    if (b.role >= 4) { onLoader(tid, b.role); return; }
    if (b.role) { onException(tid, b.role); return; }
    // the condition, with this thread's registers
    const liveexpr::Env env = envOf(r);
    const bool pass = condition(b, env);
    auto passOn = [&] {
#ifdef _WIN32
        const bool step = b.kind == Kind::Sw || b.kind == Kind::HwExec;   // Wine drops the resume flag from a context: the hit would repeat for ever
#else
        const bool step = b.kind == Kind::Sw;
#endif
        if (step) {   // step past the instruction with everyone else stopped, then let this thread go
            stopAll(tid);
            stepOverBpAt(tid);
            resumeAll();
        } else if (b.kind == Kind::HwExec) { r.eflags |= 0x10000; setRegs(tid, r); contThread(tid, 0); }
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

std::string Debugger::excJson() {
    char code[16]; snprintf(code, sizeof code, "0x%08X", exc_.code);
    std::ostringstream o;
    o << "{\"tid\":" << exc_.tid << ",\"code\":\"" << code << "\",\"name\":\"" << Esc(ExcName(exc_.code)) << "\",\"desc\":\"" << Esc(exc_.desc) << "\",\"addr\":\"" << Hex(exc_.addr)
      << "\",\"chance\":\"" << (exc_.unhandled ? "unhandled" : "first") << "\",\"mode\":\"" << (exc_.rewound ? "at the instruction" : exc_.hasCtx ? "dispatcher" : "raised")
      << "\",\"hardware\":" << (exc_.hardware ? "true" : "false") << "}";
    return o.str();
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

// ---- startup and modules -------------------------------------------------------------------------------------------
void Debugger::setLoadCallback(std::function<void(const std::string&)> f) { post([this, f]() { onLoad_ = f; return std::string(); }); }

std::string Debugger::setBreakOnLoad(const std::string& f) {
    return post([this, f]() -> std::string { breakOnLoad_ = f; return "\"ok\":true"; });
}

bool Debugger::excContext(int tid, uint64_t regs[16], uint64_t& rip) {
    std::string r = post([&]() -> std::string {
        if (!exc_.valid || exc_.rewound || !exc_.hasCtx || (tid && exc_.tid != tid) || state_ != State::Stopped) return "x";
        memcpy(regs, exc_.ctxRegs, sizeof exc_.ctxRegs); rip = exc_.ctxRip; return "ok";
    });
    return r == "ok";
}

// ---- breakpoints -------------------------------------------------------------------------------------------------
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
    if (b.kind == Kind::Sw) { wr_(b.addr, &b.orig, 1); oldSw_.insert(b.addr); }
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
            if (a.find("\"ok\":true") == std::string::npos) {   // the old one goes back, armed again if it was
                keep.inserted = false; keep.slot = -1; bps_[id] = keep;
                if (keep.enabled) enableBp(id, true);
            }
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

bool Debugger::rawRegs(int tid, uint64_t regs[16], uint64_t& rip, uint64_t& gsBase, int& usedTid, std::string& err) {
    std::string r = post([&]() -> std::string {
        int t = tid ? tid : cur_;
        if (!th_.count(t) || !th_[t].stopped) { err = "the thread is running: pause the program (F12) to see its call stack"; return "x"; }
        user_regs_struct u{}; if (!viewRegs(t, u)) { err = "cannot read the registers"; return "x"; }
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

// ---- run control -------------------------------------------------------------------------------------------------
std::string Debugger::pause() {
    return post([this] {
        if (state_ == State::Recording) { recordDone("recording stopped"); return std::string("\"ok\":true"); }
        if (state_ != State::Running) return Fail(state_ == State::Stopped ? "already stopped" : "not running");
        stopAll(0); rewindQueued();
        state_ = State::Stopped; reason_ = "paused";
        if (!rec_.empty()) catchUp(rec_.tid());
        cur_ = recOn_ && th_.count(rec_.tid()) ? rec_.tid() : th_.count(mainTid_) ? mainTid_ : (th_.empty() ? 0 : th_.begin()->first);
        recOn_ = false;
        pushLog("paused (all threads stopped)");
        return std::string("\"ok\":true");
    });
}

std::string Debugger::cont() {
    return post([this] {
        if (state_ != State::Stopped) return Fail("not stopped");
        if (inPast()) return forward("run", 0);
        if (rec_.empty()) catchUp(cur_);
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

std::string Debugger::step(const std::string& kind, int tid) {
    return post([this, kind, tid] {
        exc_.valid = false;
        if (state_ != State::Stopped) return Fail("stop the program first (pause or a breakpoint)");
        int t = tid ? tid : cur_;
        if (!th_.count(t)) return Fail("no thread " + std::to_string(t));
        if (inPast()) return t == rec_.tid() ? forward(kind, 0) : Fail(kPast);
        catchUp(t);
        user_regs_struct r{}; getRegs(t, r);
        std::string mnem; int size = 0; bool isCall = false, isRet = false;
        if (!decode(r.rip, mnem, size, isCall, isRet)) return Fail("cannot decode the instruction at " + Hex(r.rip));
        if (kind == "over" && isCall) {
            if (!placeTemp(r.rip + (uint64_t)size, t, r.rsp)) return Fail("cannot place the step-over breakpoint");
            tempRan_ = Ran::Call;
            outTid_ = 0; resumeAll();
            return std::string("\"ok\":true,\"running\":true");
        }
        if (kind == "out") return outLoop(t);
        std::string why;
        if (!recStep(t, why)) return Fail(why);
        cur_ = t; reason_ = why.empty() ? "step" : "step: " + why;
        return std::string("\"ok\":true");
    });
}

std::string Debugger::runTo(uint64_t addr) {
    return post([this, addr] {
        if (state_ != State::Stopped) return Fail("stop the program first");
        if (inPast()) return forward("to", addr);
        {
            std::lock_guard<std::mutex> g(bpMu_);
            if (rd_(addr, &tempOrig_, 1) != 1) return Fail("cannot read " + Hex(addr));
            uint8_t cc = 0xCC; if (!wr_(addr, &cc, 1)) return Fail("cannot write " + Hex(addr));
            tempAddr_ = addr; tempTid_ = 0; tempSp_ = 0; tempInserted_ = true;
        }
        outTid_ = 0; reason_.clear();
        resumeAll();
        return std::string("\"ok\":true,\"running\":true");
    });
}

bool Debugger::placeTemp(uint64_t at, int forTid, uint64_t sp) {
    std::lock_guard<std::mutex> g(bpMu_);
    if (rd_(at, &tempOrig_, 1) != 1) return false;
    uint8_t cc = 0xCC; if (!wr_(at, &cc, 1)) return false;
    tempAddr_ = at; tempTid_ = forTid; tempSp_ = sp; tempInserted_ = true; tempRan_ = Ran::Free; return true;
}

// Execute till return (x64dbg): step instructions on thread t (everyone else stopped) until a ret has run. A call is
// run freely to its return address (an internal breakpoint), then the loop goes on from there (onTrap calls back in).
// Bounded, so a loop in the function never hangs the debugger.
std::string Debugger::outLoop(int t) {
    catchUp(t);
    user_regs_struct r{};
    std::string mnem; int size = 0; bool isCall = false, isRet = false;
    for (int n = 0; n < 200000; ++n) {
        getRegs(t, r);
        if (!decode(r.rip, mnem, size, isCall, isRet)) break;
        if (isCall) {
            if (!placeTemp(r.rip + (uint64_t)size, t, r.rsp)) break;
            tempRan_ = Ran::Call; outTid_ = t; resumeAll();
            return std::string("\"ok\":true,\"running\":true");
        }
        std::string why;
        if (!recStep(t, why)) { outTid_ = 0; return Fail(why); }
        if (isRet) {
            outTid_ = 0; cur_ = t; reason_ = "step out";
            getRegs(t, r);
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
        user_regs_struct r{}; if (!viewRegs(t, r)) return Fail("cannot read the registers");
        std::ostringstream o; o << "\"ok\":true,\"tid\":" << t << ",\"regs\":{";
        const char* names[] = { "rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp","r8","r9","r10","r11","r12","r13","r14","r15","rip","rflags","gs_base","fs_base" };
        bool first = true;
        for (auto n : names) { uint64_t v = 0; RegOf(r, n, v); o << (first ? "" : ",") << "\"" << n << "\":\"" << Hex(v) << "\""; first = false; }
        o << "},\"flags\":{";
        const char* fl[] = { "cf","pf","af","zf","sf","tf","if","df","of" }; first = true;
        for (auto n : fl) { uint64_t v = 0; RegOf(r, n, v); o << (first ? "" : ",") << "\"" << n << "\":" << v; first = false; }
        o << "},\"xmm\":[";
        user_fpregs_struct fp{};
        if (viewFp(t, fp)) for (int i = 0; i < 16; ++i) {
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
        if (inPast()) return Fail(kPast);
        user_regs_struct r{}; getRegs(t, r);
        const liveexpr::Env env = envOf(r);
        uint64_t v = 0; std::string err;
        if (!liveexpr::Eval(expr, env, v, err)) return Fail(err);
        std::string low = name; for (char& c : low) c = (char)tolower((unsigned char)c);
        if (!SetRegOf(r, low, v)) return Fail("cannot set '" + name + "' (64-bit registers, rip, rflags and the flags can be set)");
        if (!setRegs(t, r)) return Fail("the system refused the new registers");
        return std::string("\"ok\":true");
    });
}

std::string Debugger::eval(int tid, const std::string& expr) {
    return post([this, tid, expr] {
        int t = tid ? tid : cur_;
        user_regs_struct r{}; bool haveRegs = th_.count(t) && th_[t].stopped && viewRegs(t, r);
        liveexpr::Env env = envOf(r);
        if (!haveRegs) env.reg = [](const std::string&, uint64_t&) { return false; };
        uint64_t v = 0; std::string err;
        if (!liveexpr::Eval(expr, env, v, err)) return Fail(err);
        return "\"ok\":true,\"value\":\"" + Hex(v) + "\",\"signed\":" + std::to_string((long long)v);
    });
}

} // namespace livedbg
