// live/DebugRec.cpp -- the debugger's recording: stepping a thread while keeping what each instruction did, showing an
// earlier moment, moving backwards and forwards in it, and following a value back to where it came from. The data
// itself is Record.h; see Debug.h for the rules.
#include "live/Debug.h"
#include "live/DebugInt.h"
#include "live/Expr.h"
#include <algorithm>
#include <chrono>
#include <cstring>
#include <sstream>
#include <utility>

namespace livedbg {

static RegBlock BlockOf(const user_regs_struct& u) {
    RegBlock b;
    const uint64_t v[16] = { u.rax, u.rcx, u.rdx, u.rbx, u.rsp, u.rbp, u.rsi, u.rdi, u.r8, u.r9, u.r10, u.r11, u.r12, u.r13, u.r14, u.r15 };
    memcpy(b.g, v, sizeof v);
    b.fl = u.eflags & ~0x10100ull;   // without the trap and resume flags: those are ours
    b.rip = u.rip;
    return b;
}

static user_regs_struct RegsOf(const RegBlock& b, uint64_t fs, uint64_t gs) {
    user_regs_struct u{}; const uint64_t* g = b.g;
    u.rax = g[0]; u.rcx = g[1]; u.rdx = g[2]; u.rbx = g[3]; u.rsp = g[4]; u.rbp = g[5]; u.rsi = g[6]; u.rdi = g[7];
    u.r8 = g[8]; u.r9 = g[9]; u.r10 = g[10]; u.r11 = g[11]; u.r12 = g[12]; u.r13 = g[13]; u.r14 = g[14]; u.r15 = g[15];
    u.eflags = b.fl; u.rip = b.rip; u.fs_base = fs; u.gs_base = gs;
    return u;
}

bool Debugger::readBlock(int tid, RegBlock& b, bool xmm) {
    user_regs_struct u{}; if (!getRegs(tid, u)) return false;
    uint64_t keep[32]; memcpy(keep, b.x, sizeof keep);
    b = BlockOf(u); memcpy(b.x, keep, sizeof keep);
    user_fpregs_struct f{};
    if (xmm && getFpRegs(tid, f)) memcpy(b.x, f.xmm_space, sizeof b.x);
    return true;
}

bool Debugger::viewRegs(int tid, user_regs_struct& r) {
    if (!pastOf(tid)) return getRegs(tid, r);
    r = RegsOf(view_, rec_.fsBase, rec_.gsBase);
    return true;
}

bool Debugger::viewFp(int tid, user_fpregs_struct& f) {
    if (!pastOf(tid)) return getFpRegs(tid, f);
    memcpy(f.xmm_space, view_.x, sizeof view_.x);
    return true;
}

InsnInfo* Debugger::recInsn(uint64_t rip) {
    if (InsnInfo* i = rec_.insn(rip)) return i;
    uint8_t b[16] = {}; size_t got = rd_(rip, b, 15);
    if (!got) return nullptr;
    overlay(rip, b, got);
    InsnInfo i; if (!DecodeInsn(b, got, rip, i)) return nullptr;
    return &rec_.setInsn(rip, std::move(i));
}

void Debugger::recordReset() {
    if (state_ == State::Recording) state_ = State::Stopped;
    recOn_ = false; ran_ = Ran::No;
    std::lock_guard<std::mutex> g(bpMu_);
    viewPos_ = -1; rec_.clear();
}

void Debugger::catchUp(int tid) {
    if (!th_.count(tid) || !th_[tid].stopped) return;
    if (rec_.tid() != tid) {
        user_regs_struct u{}; RegBlock b; if (!getRegs(tid, u) || !readBlock(tid, b, true)) return;
        std::lock_guard<std::mutex> g(bpMu_);
        viewPos_ = -1; rec_.begin(b, tid, u.fs_base, u.gs_base); ran_ = Ran::No;
        return;
    }
    RegBlock b = rec_.last(); if (!readBlock(tid, b, true)) return;
    const Ran ran = std::exchange(ran_, Ran::No);
    if (ran == Ran::Free) recheckCode();
    const RegBlock& l = rec_.last();
    if (ran == Ran::No && b.rip == l.rip && b.fl == l.fl && !memcmp(b.g, l.g, sizeof b.g) && !memcmp(b.x, l.x, sizeof b.x)) return;
    std::lock_guard<std::mutex> g(bpMu_);
    rec_.appendOpaque(b, ran == Ran::Free, ran == Ran::Leave, ran != Ran::No);   // nothing ran: registers changed by hand
}

// One instruction of the recorded thread. False: no step was made (why says so).
bool Debugger::recStep(int tid, std::string& why) {
    const RegBlock from = rec_.last();
    InsnInfo* p = rec_.tid() == tid ? recInsn(from.rip) : nullptr;
    if (!p) { ran_ = Ran::Free; return stepOne(tid, why); }
    const InsnInfo in = *p;
    struct Want { Access a; bool known; };
    std::vector<Want> want;
    if (!(in.rep && !from.g[1])) for (auto& m : in.mem) {
        Want w; w.a.addr = EffAddr(m, from, from.rip + in.len, rec_.fsBase, rec_.gsBase); w.a.size = m.size; w.a.wr = m.wr; w.known = m.rd || m.wr;
        w.a.before.resize(m.size);
        if (rd_(w.a.addr, w.a.before.data(), m.size) != m.size) continue;   // it faults, or never gets there
        overlay(w.a.addr, w.a.before.data(), m.size);
        want.push_back(std::move(w));
    }
    if (!stepOne(tid, why)) return false;
    RegBlock to = from; if (!readBlock(tid, to, in.xmm)) { why = "cannot read the registers"; return false; }
    if (!why.empty() && to.rip == from.rip) return true;   // an exception instead of the instruction
    std::vector<Access> acc;
    for (int wr = 0; wr < 2; ++wr) for (auto& w : want) {   // writes last: what a step wrote is newer than what it read
        if (!wr) {
            w.a.after.resize(w.a.size);
            if (rd_(w.a.addr, w.a.after.data(), w.a.size) == w.a.size) overlay(w.a.addr, w.a.after.data(), w.a.size); else w.a.after = w.a.before;
            if (!w.known) w.a.wr = w.a.after != w.a.before;
        }
        if (w.a.wr == (wr == 1)) acc.push_back(w.a);
    }
    std::lock_guard<std::mutex> g(bpMu_);
    rec_.append(to, acc);
    if (in.blind || in.sys) rec_.disturb();   // the kernel writes what it likes
    return true;
}

// ---- recording by itself -----------------------------------------------------------------------------------------
std::string Debugger::record(uint64_t max, uint64_t lo, uint64_t hi, bool untilReturn) {
    return post([=, this]() -> std::string {
        if (state_ != State::Stopped) return Fail("stop the program first (pause or a breakpoint)");
        if (inPast()) return Fail("a recorded moment is shown: go back to now first");
        if (!th_.count(cur_)) return Fail("no thread to record");
        exc_.valid = false; outTid_ = 0;
        catchUp(cur_);
        recLeft_ = max ? max : 500000; recLo_ = lo; recHi_ = hi; recUntilRet_ = untilReturn; recDepth_ = 0;
        recOn_ = recFirst_ = true; state_ = State::Recording; reason_.clear();
        pushLog("recording thread " + std::to_string(cur_));
        return "\"ok\":true,\"running\":true";
    });
}

void Debugger::recordDone(const std::string& reason) {
    recOn_ = false;
    if (state_ == State::Exited || state_ == State::Detached) return;
    state_ = State::Stopped; cur_ = rec_.tid(); reason_ = reason;
    pushLog(reason + ": " + std::to_string(rec_.size()) + " steps kept, now at " + Hex(rec_.last().rip));
}

// A few milliseconds of it, so that the debugger still answers.
void Debugger::recordSome() {
    const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(8);
    const int t = rec_.tid();
    do {
        const RegBlock at = rec_.last();
        const bool first = std::exchange(recFirst_, false);
        if (recUntilRet_ && recDepth_ < 0) return recordDone("recorded until the function returned");
        // breakpoints: they break, log and count as they would in a running program
        if (!first) {
            const uint64_t n = rec_.size();
            for (auto& [id, b] : bps_) {
                if (!b.inserted || !b.enabled) continue;
                bool hit = false; uint64_t by = 0;
                if (b.kind == Kind::Sw || b.kind == Kind::HwExec) hit = b.addr == at.rip;
                else if (n && !rec_.step(n - 1).opaque) for (int i = 0; i < rec_.step(n - 1).accN; ++i) {
                    const auto& a = rec_.accs(n - 1)[i];
                    if ((a.wr || b.kind == Kind::HwAccess) && a.addr < b.addr + (uint64_t)b.size && b.addr < a.addr + a.size) { hit = true; by = rec_.step(n - 1).rip; }
                }
                if (!hit) continue;
                if (b.role) return recordDone("recording stopped: the program raised an exception or loads a module");
                const liveexpr::Env env = envOf(RegsOf(at, rec_.fsBase, rec_.gsBase));
                if (!condition(b, env)) continue;
                b.hits++;
                if (by) { auto& a = b.accessors[by]; a.insn = by; a.count++; if (InsnInfo* i = recInsn(by)) a.text = i->text; }
                if (!b.log.empty()) pushLog(liveexpr::Format(b.log, env));
                const bool brk = b.action == Action::Break;
                if (b.oneshot) { enableBp(id, false); }
                if (brk) return recordDone("breakpoint " + std::to_string(id) + " (while recording)");
            }
        }
        if (!recLeft_) return recordDone("recording stopped at its limit");
        --recLeft_;
        InsnInfo* in = recInsn(at.rip);
        if (!in) return recordDone("recording stopped: cannot read the instruction");
        const bool outside = recHi_ && (at.rip < recLo_ || at.rip >= recHi_);
        if (outside || in->sys) {   // run it with the other threads going, and come back after it
            uint64_t to = at.rip + in->len;
            if (outside) {
                const uint64_t n = rec_.size();
                if (n && !rec_.step(n - 1).opaque && rec_.isRet(n - 1)) return recordDone("recording stopped: returned out of the module");
                if (rd_(at.g[4], &to, 8) != 8 || to < recLo_ || to >= recHi_) return recordDone("recording stopped: the code left the module");
                --recDepth_;
            }
            if (!placeTemp(to, t, at.g[4])) return recordDone("recording stopped: cannot place a breakpoint at the return address");
            tempRan_ = outside ? Ran::Leave : Ran::Call;
            resumeAll();
            return;
        }
        const bool call = in->call, ret = in->ret;
        std::string why;
        if (!recStep(t, why)) return recordDone("recording stopped: " + why);
        if (!why.empty()) return recordDone("recording stopped: " + why);
        recDepth_ += call ? 1 : ret ? -1 : 0;
    } while (std::chrono::steady_clock::now() < end);
}

std::string Debugger::recordClear() {
    return post([this]() -> std::string {
        if (state_ == State::Recording || recOn_) return Fail("still recording: pause first");
        recordReset();
        return "\"ok\":true";
    });
}

void Debugger::memoryEdited() {
    post([this]() -> std::string { recheckCode(); std::lock_guard<std::mutex> g(bpMu_); rec_.disturb(); return ""; });
}

void Debugger::recheckCode() {
    rec_.recheck([this](uint64_t rip, const InsnInfo& was) {
        uint8_t b[16] = {}; size_t got = rd_(rip, b, 15); overlay(rip, b, got);
        InsnInfo i; return got && DecodeInsn(b, got, rip, i) && i.text == was.text;
    });
}

// ---- moving in it ------------------------------------------------------------------------------------------------
std::string Debugger::recJson() {
    std::ostringstream o;
    const int64_t v = viewPos_; const bool gone = state_ == State::Exited || state_ == State::Detached;
    o << "{\"on\":" << (recOn_ ? "true" : "false") << ",\"tid\":" << (gone ? 0 : rec_.tid()) << ",\"size\":" << (gone ? 0 : rec_.size()) << ",\"pos\":" << (gone ? 0 : v >= 0 ? (uint64_t)v : rec_.size())
      << ",\"past\":" << (v >= 0 && !gone ? "true" : "false") << ",\"dropped\":" << rec_.dropped() << "}";
    return o.str();
}

std::string Debugger::show(uint64_t pos, const std::string& reason) {
    {
        std::lock_guard<std::mutex> g(bpMu_);
        if (pos >= rec_.size()) viewPos_ = -1;
        else { view_ = rec_.at(pos); viewPos_ = (int64_t)pos; }
    }
    cur_ = rec_.tid(); reason_ = reason;
    return "\"ok\":true,\"rec\":" + recJson();
}

std::string Debugger::recordGoto(uint64_t pos) {
    return post([this, pos]() -> std::string {
        if (state_ != State::Stopped) return Fail("stop the program first");
        if (rec_.empty() || !rec_.size()) return Fail("nothing is recorded");
        if (!inPast()) catchUp(rec_.tid());
        return show(pos, pos >= rec_.size() ? "now" : "recorded");
    });
}

// The breakpoint that would have stopped the program at this position, if any.
Bp* Debugger::recordedStop(uint64_t pos) {
    for (auto& [id, b] : bps_) {
        if (!b.enabled || b.role || b.action != Action::Break) continue;
        bool hit = false;
        if (b.kind == Kind::Sw || b.kind == Kind::HwExec) hit = rec_.rip(pos) == b.addr;
        else if (pos && !rec_.step(pos - 1).opaque) for (int i = 0; i < rec_.step(pos - 1).accN; ++i) {
            const auto& a = rec_.accs(pos - 1)[i];
            hit |= (a.wr || b.kind == Kind::HwAccess) && a.addr < b.addr + (uint64_t)b.size && b.addr < a.addr + a.size;
        }
        if (!hit) continue;
        if (b.cond.empty()) return &b;
        const RegBlock r = rec_.at(pos);
        liveexpr::Env env = envOf(RegsOf(r, rec_.fsBase, rec_.gsBase));
        env.mem = [this, pos](uint64_t a, int sz, uint64_t& v) {
            v = 0; uint8_t buf[8]; if (rd_(a, buf, (size_t)sz) != (size_t)sz) return false;
            overlay(a, buf, (size_t)sz); rec_.memory(pos, a, buf, (size_t)sz); memcpy(&v, buf, (size_t)sz); return true;
        };
        uint64_t v = 0; std::string err;
        if (!liveexpr::Eval(b.cond, env, v, err) || v) return &b;
    }
    return nullptr;
}

static bool Inside(const Debugger::Ranges& in, uint64_t a) { for (auto& r : in) if (a >= r.first && a < r.second) return true; return false; }

std::string Debugger::back(const std::string& kind, uint64_t addr, const Ranges& in) {
    return post([&]() -> std::string {
        if (state_ != State::Stopped) return Fail("stop the program first");
        if (!inPast()) {
            if (rec_.tid() != cur_) return Fail("nothing is recorded for this thread before this point: step, or record, first");
            catchUp(cur_);
        }
        uint64_t pos = inPast() ? (uint64_t)(int64_t)viewPos_ : rec_.size();
        if (!pos) return Fail(rec_.size() ? "this is where the recording starts" : "nothing is recorded before this point: step, or record, first");
        if (kind.empty() || kind == "into") return show(pos - 1, "stepped back");
        if (kind == "over") return show(rec_.backOver(pos), "stepped back over");
        if (kind == "out") return show(rec_.backOut(pos), "back at the call");
        if (kind == "leave" || kind == "begin") {
            if (kind == "leave") { do pos = rec_.backOver(pos); while (pos && Inside(in, rec_.rip(pos)) && !rec_.step(pos - 1).free); }
            else while (pos && !rec_.step(pos - 1).free) { const uint64_t q = rec_.backOver(pos); if (!Inside(in, rec_.rip(q))) break; pos = q; }
            return show(pos, "stepped back a line");
        }
        if (kind != "run" && kind != "to") return Fail("kind: into, over, out, run, to, leave or begin");
        // what ran freely between two stops cannot be looked into: stop on its near side, then on its far side
        if (rec_.step(pos - 1).free) return show(pos - 1, "before the program ran freely");
        while (pos--) {
            if (kind == "to" ? rec_.rip(pos) == addr : recordedStop(pos) != nullptr) {
                Bp* b = kind == "to" ? nullptr : recordedStop(pos);
                return show(pos, b ? "breakpoint " + std::to_string(b->id) + " (recorded)" : "back at " + Hex(addr));
            }
            if (pos && rec_.step(pos - 1).free) return show(pos, "the program ran freely before this point");
        }
        return show(0, "the start of the recording");
    });
}

// The step commands while a recorded moment is shown: forwards in the recording, up to now.
std::string Debugger::forward(const std::string& kind, uint64_t addr) {
    uint64_t pos = (uint64_t)(int64_t)viewPos_; const uint64_t n = rec_.size();
    std::string what = "recorded";
    if (kind == "over") pos = rec_.forwardOver(pos);
    else if (kind == "out") pos = rec_.forwardOut(pos);
    else if (kind == "run" || kind == "to") {
        for (++pos; pos < n; ++pos) {
            if (kind == "to" && rec_.rip(pos) == addr) break;
            if (kind == "run") if (Bp* b = recordedStop(pos)) { what = "breakpoint " + std::to_string(b->id) + " (recorded)"; break; }
        }
    } else ++pos;
    return show(pos, pos >= n ? "now" : what);
}

static std::string HexOf(const std::vector<uint8_t>& b) {   // up to 8 bytes as a number, more as bytes
    if (b.size() <= 8) { uint64_t v = 0; memcpy(&v, b.data(), b.size()); return Hex(v); }
    std::string s; char t[4]; for (uint8_t c : b) { snprintf(t, sizeof t, "%02X", c); s += t; } return s;
}

static std::string RegValue(const RegBlock& r, int k) {
    if (k < 16) return Hex(r.g[k]);
    if (k == kFlagsReg) return Hex(r.fl);
    char b[40]; snprintf(b, sizeof b, "%016llX%016llX", (unsigned long long)r.x[2 * (k - kXmm0) + 1], (unsigned long long)r.x[2 * (k - kXmm0)]); return b;
}

std::string Debugger::recordList(uint64_t from, uint64_t count) {
    return post([=, this]() -> std::string {
        std::ostringstream o; o << "\"ok\":true,\"rec\":" << recJson() << ",\"steps\":[";
        const uint64_t end = std::min(rec_.size(), from + std::min<uint64_t>(count, 1000));
        RegBlock now = from < end ? rec_.at(from) : RegBlock{};
        for (uint64_t i = from; i < end; ++i) {
            const auto& s = rec_.step(i); const RegBlock next = rec_.at(i + 1); InsnInfo* in = s.opaque ? nullptr : rec_.insn(s.rip);
            o << (i > from ? "," : "") << "{\"pos\":" << i << ",\"rip\":\"" << Hex(s.rip) << "\",\"text\":\""
              << Esc(in ? in->text : s.free ? "(the program ran freely)" : next.rip == now.rip ? "(registers changed by hand)" : "(ran without being recorded)") << "\",\"regs\":{";
            bool first = true;
            for (int k = 0; k < kRegCount; ++k) if (k != kFlagsReg && (s.mask >> k & 1)) { o << (first ? "" : ",") << "\"" << RegName(k) << "\":\"" << RegValue(next, k) << "\""; first = false; }
            o << "},\"mem\":["; first = true;
            for (int k = 0; k < s.accN; ++k) {
                const auto& a = rec_.accs(i)[k];
                o << (first ? "" : ",") << "{\"addr\":\"" << Hex(a.addr) << "\",\"size\":" << a.size << ",\"write\":" << (a.wr ? "true" : "false") << ",\"before\":\"" << HexOf(rec_.bytes(a, false)) << "\""
                  << (a.wr ? ",\"after\":\"" + HexOf(rec_.bytes(a, true)) + "\"" : std::string()) << "}";
                first = false;
            }
            o << "]}"; now = next;
        }
        o << "]"; return o.str();
    });
}

std::string Debugger::entryValues(uint64_t start) {
    return post([this, start]() -> std::string {
        if (state_ != State::Stopped) return Fail("stop the program first");
        user_regs_struct u{}; if (!viewRegs(cur_, u)) return Fail("cannot read the registers");
        const bool mine = rec_.tid() == cur_ && rec_.size();
        if (mine && !inPast()) catchUp(cur_);
        const uint64_t pos = !mine ? 0 : inPast() ? (uint64_t)(int64_t)viewPos_ : rec_.size();
        // back to this round of the function: not into calls it made, not past the call that entered it
        int64_t at = u.rip == start ? (int64_t)pos : -1; int depth = 0;
        if (mine && at < 0) for (uint64_t i = pos; i-- > 0;) {
            if (rec_.step(i).free) break;
            if (rec_.isRet(i)) ++depth; else if (rec_.isCall(i) && depth-- == 0) break;
            if (depth == 0 && rec_.rip(i) == start) at = (int64_t)i;
        }
        if (at < 0) return Fail("the start of this call was not recorded");
        RegBlock r;
        if (mine) r = rec_.at((uint64_t)at); else readBlock(cur_, r, true);
        uint8_t st[64] = {}; const uint64_t sp = r.g[4] + 0x28;
        const size_t got = rd_(sp, st, sizeof st); overlay(sp, st, got);
        const size_t unsure = mine ? rec_.memory((uint64_t)at, sp, st, got) : 0;
        std::ostringstream o; o << "\"ok\":true,\"pos\":" << at << ",\"regs\":[\"" << Hex(r.g[1]) << "\",\"" << Hex(r.g[2]) << "\",\"" << Hex(r.g[8]) << "\",\"" << Hex(r.g[9]) << "\"],\"xmm\":[";
        for (int i = 0; i < 4; ++i) o << (i ? "," : "") << "\"" << Hex(r.x[2 * i]) << "\"";
        o << "],\"stack\":[";
        for (size_t i = 0; i < got / 8; ++i) { uint64_t v = 0; memcpy(&v, st + 8 * i, 8); o << (i ? "," : "") << "\"" << Hex(v) << "\""; }
        o << "],\"unsure\":" << (unsure ? "true" : "false");
        return o.str();
    });
}

// ---- where a value came from -------------------------------------------------------------------------------------
std::string Debugger::origin(const std::string& regName, uint64_t addr, int size) {
    return post([&]() -> std::string {
        if (state_ != State::Stopped) return Fail("stop the program first");
        if (!inPast()) { if (rec_.tid() != cur_) return Fail("nothing is recorded for this thread: step, or record, first"); catchUp(cur_); }
        if (!rec_.size()) return Fail("nothing is recorded before this point: step, or record, first");
        int reg = -1;
        if (!regName.empty()) {
            std::string low = regName; for (char& c : low) c = (char)tolower((unsigned char)c);
            reg = RegIndex(low); if (reg < 0) return Fail("'" + regName + "' is not a register");
        } else if (size < 1 || size > 64) return Fail("size: 1 to 64 bytes");
        uint64_t pos = inPast() ? (uint64_t)(int64_t)viewPos_ : rec_.size();
        std::vector<uint8_t> val;   // the bytes being followed, when it is memory
        auto memAt = [&](uint64_t p, uint64_t a, size_t n) { std::vector<uint8_t> b(n); size_t got = rd_(a, b.data(), n); overlay(a, b.data(), got); rec_.memory(p, a, b.data(), got); b.resize(got); return b; };
        if (reg < 0) { val = memAt(pos, addr, (size_t)size); if (val.size() != (size_t)size) return Fail("cannot read " + Hex(addr)); }
        std::ostringstream o; o << "\"ok\":true,\"pos\":" << pos << ",\"chain\":[";
        bool first = true;
        auto row = [&](int64_t p, const std::string& text, const std::string& what, const std::string& value, const char* kind, const std::string& note, const std::string& inputs = "") {
            o << (first ? "" : ",") << "{\"pos\":" << p << ",\"rip\":\"" << (p >= 0 ? Hex(rec_.rip((uint64_t)p)) : std::string()) << "\",\"text\":\"" << Esc(text) << "\",\"what\":\"" << Esc(what)
              << "\",\"value\":\"" << value << "\",\"kind\":\"" << kind << "\",\"note\":\"" << Esc(note) << "\",\"inputs\":[" << inputs << "]}";
            first = false;
        };
        for (int n = 0; n < 64; ++n) {
            const std::string what = reg >= 0 ? RegName(reg) : "[" + Hex(addr) + "]";
            int64_t gap = -1; std::string note;
            const int64_t s = reg >= 0 ? rec_.lastRegWrite(pos, reg) : rec_.lastWrite(pos, addr, (size_t)size, gap);
            if (reg < 0 && gap >= 0) {
                bool same = false;
                if (s >= 0) same = memAt((uint64_t)s + 1, addr, (size_t)size) == val;
                if (!same) { row(gap, "", what, HexOf(val), "gap", "changed by something that was not recorded (a call that ran freely, another thread, or the program between two stops)"); break; }
                note = "code that was not recorded ran after this; the value is still the one written here";
            }
            const std::string value = reg >= 0 ? RegValue(rec_.at(s >= 0 ? (uint64_t)s + 1 : pos), reg) : HexOf(val);
            if (s < 0) { row(-1, "", what, value, "start", "already there when the recording began"); break; }
            const uint64_t at = (uint64_t)s; const auto& st = rec_.step(at);
            if (st.opaque) {
                InsnInfo* in = recInsn(st.rip);
                row(s, !st.free && !st.rets && in ? in->text : "", what, value, "call", st.free ? "changed while the program ran freely" : rec_.rip(at + 1) == st.rip ? "changed by hand" : "came out of a call that was not recorded");
                break;
            }
            InsnInfo* in = rec_.insn(st.rip);
            if (!in) { row(s, "", what, value, "computed", note); break; }
            const RegBlock r = rec_.at(at);
            // a write that covers only a part of the bytes, or a register changed on the side (rsp in a push, rsi in lods)
            bool side = false;
            if (reg < 0) for (int i = 0; i < st.accN; ++i) { const auto& a = rec_.accs(at)[i]; if (a.wr && a.addr < addr + (uint64_t)size && addr < a.addr + a.size) side = a.addr > addr || a.addr + a.size < addr + (uint64_t)size; }
            if (reg == 4 || (reg >= 0 && in->rep)) side = true;
            if (reg >= 0) for (auto& m : in->mem) if (m.wr && in->copy) side = true;   // a store does not set registers, except the pointers it moves
            if (in->copy && !side) {
                row(s, in->text, what, value, in->constant ? "constant" : "copy", note);
                if (in->constant) break;
                pos = at;
                if (in->srcMem >= 0) {
                    const MemOp& m = in->mem[(size_t)in->srcMem];
                    addr = EffAddr(m, r, st.rip + in->len, rec_.fsBase, rec_.gsBase); size = m.size; reg = -1; val = memAt(pos, addr, (size_t)size);
                    if (val.empty()) break;
                } else reg = in->src;
                continue;
            }
            std::string inputs;
            for (int k = 0; k < kRegCount; ++k) if (k != kFlagsReg && (in->reads >> k & 1)) inputs += (inputs.empty() ? "" : ",") + std::string("{\"name\":\"") + RegName(k) + "\",\"value\":\"" + RegValue(r, k) + "\"}";
            for (int i = 0; i < st.accN; ++i) {
                const auto& a = rec_.accs(at)[i]; if (a.wr && !in->mem.empty() && in->copy) continue;
                inputs += (inputs.empty() ? "" : ",") + std::string("{\"name\":\"[") + Hex(a.addr) + "]\",\"addr\":\"" + Hex(a.addr) + "\",\"size\":" + std::to_string(a.size) + ",\"value\":\"" + HexOf(rec_.bytes(a, false)) + "\"}";
            }
            row(s, in->text, what, value, "computed", note, inputs);
            break;
        }
        o << "]"; return o.str();
    });
}

} // namespace livedbg
