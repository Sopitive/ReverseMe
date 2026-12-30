// LiveInstr.h — the ptrace agent's side of `reverseme instrument` / `trace` (docs/INSTRUMENT.md).
// Included ONCE, by LiveLinux.cpp, inside its anonymous namespace (it uses the agent's state g,
// BpRec, DoCall, PlanBp, AdvancePastSw...). Not a public header.
//
// The instrument host (the reverseme process running the JavaScript) connects to the agent
// socket and sends "INSTR"; that connection stays open as a line protocol in both directions:
//
//   host -> agent   IHOOK <id> <addr>            add an entry hook          -> OK <origbyte>
//                   IUNHOOK <addr>               remove it                  -> OK
//                   ICALL <tid> <addr> <ret> <n> <args...> [x<i>=<bits>]   -> RET <rax> <xmm0>
//                   IWRITE <addr> <hex>          write bytes via ptrace     -> OK
//                   ISTATS                       counters                   -> OK ...
//                   IQUIT                        drop every instrument role -> BYE
//   agent -> host   EV <seq> <E|L> <tid> <wintid> <hook> <depth> <26 hex regs>
//   host -> agent   CONT <seq> [L] [<reg>=<hex>...]     (after any number of commands)
//
// A hook hit is a synchronous round trip: the thread stays stopped while the host runs the
// script's onEnter/onLeave, and the agent serves the host's commands meanwhile (ICALL with the
// event's tid runs ON that thread). `L` in CONT asks for onLeave: the return address gets a
// breakpoint (shared, ref-counted) and the thread a frame {ret, rsp, hook}; the leave event
// fires when that thread reaches the return address with rsp = entry rsp + 8. Frames whose
// rsp is below the current one were unwound (longjmp / exception) and are dropped silently.
// The host going away (EOF) is the same as IQUIT: every instrument int3 is restored.

#pragma once

static const char* const kRegNames[] = { "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip", "eflags",
    "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7" };
static const int kNumRegs = 26;

unsigned long long* GprSlot(user_regs_struct& r, int i) {
    switch (i) {
    case 0: return &r.rax;  case 1: return &r.rbx;  case 2: return &r.rcx;  case 3: return &r.rdx;
    case 4: return &r.rsi;  case 5: return &r.rdi;  case 6: return &r.rbp;  case 7: return &r.rsp;
    case 8: return &r.r8;   case 9: return &r.r9;   case 10: return &r.r10; case 11: return &r.r11;
    case 12: return &r.r12; case 13: return &r.r13; case 14: return &r.r14; case 15: return &r.r15;
    case 16: return &r.rip; case 17: return &r.eflags;
    default: return nullptr;
    }
}
uint64_t XmmLow(const user_fpregs_struct& f, int i) { uint64_t v; memcpy(&v, &f.xmm_space[i * 4], 8); return v; }
void SetXmmLow(user_fpregs_struct& f, int i, uint64_t v) { memcpy(&f.xmm_space[i * 4], &v, 8); }

// Windows thread id from the TEB (gs base -> TEB+0x48 ClientId.UniqueThread); 0 if unknown.
uint64_t WinTid(const user_regs_struct& r) {
    uint64_t teb = r.gs_base, id = 0;
    if (!teb || !MemReadExact(g.pid, teb + 0x48, &id, 8)) return 0;
    return id < 0x100000000ULL ? id : 0;
}

// A thread we may issue ptrace pokes through without interrupting anything: the one an
// event holds, else the paused one, else 0 (callers then interrupt a thread).
// trapTid: the thread HandleTrap is handling (stopped, not yet continued).
uint64_t HeldTrapAddr() { return g.heldTid ? g.heldAddr : 0; }
pid_t HeldTid() { return g.heldTid ? g.heldTid : g.trapTid ? g.trapTid : (g.paused ? g.pausedTid : 0); }
template <class F> void WithAnyStopped(F&& fn) {
    pid_t h = HeldTid();
    if (h) { fn(h); return; }
    if (g.tids.empty()) return;
    pid_t any = g.tids.begin()->first;
    WithStopped(any, [&] { fn(any); });
}

// ---- patch journal --------------------------------------------------------------------
// <session dir>/patches-<pid>.txt: one "addr origbyte" line per int3 currently in the target,
// rewritten on every change. A clean agent exit deletes it; if the agent is killed (-9) it
// stays, and the next `attach` / `detach` / `instrument` puts the bytes back from it
// (RestoreJournal in the client code). Best effort: a thread that hits a stale int3 between
// the agent's death and that restore still takes a SIGTRAP.
std::string JournalPath(int pid) { return SessionDir() + "/patches-" + std::to_string(pid) + ".txt"; }
void JournalSync() {
    std::string p = JournalPath(g.pid), tmp = p + ".tmp";
    bool any = false;
    for (auto& kv : g.bps) if (kv.second.type == BpRec::SwExec) any = true;
    if (!any) { unlink(p.c_str()); return; }
    FILE* f = fopen(tmp.c_str(), "w"); if (!f) return;
    for (auto& kv : g.bps) if (kv.second.type == BpRec::SwExec)
        fprintf(f, "%llx %02x\n", (unsigned long long)kv.first, kv.second.origByte);
    fclose(f); rename(tmp.c_str(), p.c_str());
}

// ---- software breakpoints by role ----------------------------------------------------------
// Ensure an int3 at addr (planning displaced execution through `tid` when given). Returns
// the record, nullptr when the address is unusable (or a hardware bp sits there).
BpRec* SwAt(uint64_t addr, pid_t tid, std::string& err) {
    auto it = g.bps.find(addr);
    if (it != g.bps.end()) { if (it->second.type != BpRec::SwExec) { err = "a hardware breakpoint is set there"; return nullptr; } return &it->second; }
    BpRec bp; bp.addr = addr; bp.type = BpRec::SwExec; bp.user = false; bp.autoResume = true;
    if (!MemReadExact(g.pid, addr, &bp.origByte, 1)) { err = "unreadable address"; return nullptr; }
    if (bp.origByte == 0xCC) { err = "address already holds an int3"; return nullptr; }
    const char* nd = getenv("REVERSEME_LIVE_NO_DISPLACE");
    if (nd && *nd == '1') bp.stepNote = "REVERSEME_LIVE_NO_DISPLACE=1";
    else PlanBp(bp, bp.stepNote, tid, tid ? HeldTrapAddr() : 0);
    g.tempTraps.insert(addr);
    WithAnyStopped([&](pid_t s) { PokeByte(s, addr, 0xCC); });
    BpRec& rec = g.bps[addr] = bp;
    JournalSync();
    return &rec;
}
// Drop the int3 at addr when no role is left. A thread already trapped on it is rewound by
// HandleTrap (tempTraps).
void SwReleaseIfUnused(uint64_t addr) {
    auto it = g.bps.find(addr);
    if (it == g.bps.end() || it->second.type != BpRec::SwExec) return;
    BpRec& b = it->second;
    if (b.user || b.instrId || b.retRefs > 0) return;
    uint8_t orig = b.origByte;
    WithAnyStopped([&](pid_t s) { PokeByte(s, addr, orig); });
    g.bps.erase(it);
    JournalSync();
}

// ---- the channel ---------------------------------------------------------------------------
void InstrTeardown();
bool InstrWrite(const std::string& line) {
    if (g.instrFd < 0) return false;
    size_t off = 0;
    while (off < line.size()) {
        ssize_t w = write(g.instrFd, line.data() + off, line.size() - off);
        if (w <= 0) { if (w < 0 && errno == EINTR) continue; InstrTeardown(); return false; }
        off += (size_t)w;
    }
    return true;
}
// One complete line from the host (blocking). false = the host is gone (channel torn down).
bool InstrReadLine(std::string& out) {
    for (;;) {
        size_t nl = g.instrBuf.find('\n');
        if (nl != std::string::npos) {
            out = g.instrBuf.substr(0, nl); g.instrBuf.erase(0, nl + 1);
            if (!out.empty() && out.back() == '\r') out.pop_back();
            return true;
        }
        if (g.instrFd < 0) return false;
        char b[8192]; ssize_t n = read(g.instrFd, b, sizeof b);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { InstrTeardown(); return false; }
        g.instrBuf.append(b, (size_t)n);
    }
}
std::vector<std::string> Tokens(const std::string& s) {
    std::vector<std::string> t; std::string cur;
    for (char c : s) { if (isspace((unsigned char)c)) { if (!cur.empty()) { t.push_back(cur); cur.clear(); } } else cur += c; }
    if (!cur.empty()) t.push_back(cur);
    return t;
}
std::string HexU(uint64_t v) { char b[24]; snprintf(b, sizeof b, "%llx", (unsigned long long)v); return b; }

// Every instrument role goes; the int3s that served only those roles are restored.
void InstrTeardown() {
    if (g.instrFd >= 0) { close(g.instrFd); g.instrFd = -1; }
    g.instrBuf.clear();
    g.frames.clear();
    std::vector<uint64_t> addrs;
    for (auto& kv : g.bps) if (kv.second.instrId || kv.second.retRefs) {
        kv.second.instrId = 0; kv.second.retRefs = 0; addrs.push_back(kv.first);
    }
    for (uint64_t a : addrs) SwReleaseIfUnused(a);
}

// A host command (any time: idle, or inside an event). Returns the reply line.
std::string InstrCommand(const std::string& line) {
    std::vector<std::string> t = Tokens(line);
    if (t.empty()) return "ERR empty\n";
    const std::string& v = t[0];
    if (v == "IHOOK" && t.size() >= 3) {
        uint32_t id = (uint32_t)strtoul(t[1].c_str(), nullptr, 10);
        uint64_t addr = strtoull(t[2].c_str(), nullptr, 16);
        std::string err; BpRec* b = SwAt(addr, g.heldTid, err);
        if (!b) return "ERR " + err + "\n";
        b->instrId = id ? id : 1;
        char o[32]; snprintf(o, sizeof o, "OK %02x\n", b->origByte); return o;
    }
    if (v == "IUNHOOK" && t.size() >= 2) {
        uint64_t addr = strtoull(t[1].c_str(), nullptr, 16);
        auto it = g.bps.find(addr);
        if (it == g.bps.end() || !it->second.instrId) return "ERR not hooked\n";
        it->second.instrId = 0;
        SwReleaseIfUnused(addr);
        return "OK\n";
    }
    if (v == "ICALL" && t.size() >= 5) {
        // ICALL <tid> <addr> <ret: i|f|v> <n> <args...> [x<i>=<bits>...]
        pid_t tid = (pid_t)strtol(t[1].c_str(), nullptr, 10);
        uint64_t addr = strtoull(t[2].c_str(), nullptr, 16);
        size_t n = strtoul(t[4].c_str(), nullptr, 10);
        std::vector<uint64_t> vals; std::vector<uint64_t> xmm(4, 0); uint32_t xmask = 0;
        for (size_t i = 5; i < t.size(); ++i) {
            const std::string& a = t[i];
            if (a.size() > 3 && a[0] == 'x' && a[2] == '=') { int k = a[1] - '0'; if (k >= 0 && k < 4) { xmm[k] = strtoull(a.c_str() + 3, nullptr, 16); xmask |= 1u << k; } }
            else vals.push_back(strtoull(a.c_str(), nullptr, 16));
        }
        if (vals.size() != n) return "ERR bad ICALL argument count\n";
        if (!tid && g.heldTid == g.pid) tid = g.heldTid;   // the main thread is the held one: interrupting it would hang
        if (tid && tid != g.heldTid) return "ERR calls run on the main thread (tid 0) or on the thread of the current hook\n";
        uint64_t ret = 0, x0 = 0; std::string err;
        CallFp fp; fp.in = xmm; fp.mask = xmask; fp.requireSafe = (tid == 0);
        bool ok = DoCall(addr, vals, {}, {}, ret, err, tid, tid ? g.heldAddr : 0, &fp);
        if (!ok) { std::string e = err; while (!e.empty() && e.back() == '\n') e.pop_back(); return (e.rfind("ERR", 0) == 0 ? e : "ERR " + e) + "\n"; }
        return "RET " + HexU(ret) + " " + HexU(fp.xmm0Out) + "\n";
    }
    if (v == "IWRITE" && t.size() >= 3) {
        // Bytes through ptrace (code pages too). A byte under one of our int3s updates the
        // remembered original byte; the int3 stays.
        uint64_t addr = strtoull(t[1].c_str(), nullptr, 16);
        std::vector<uint8_t> bytes = HexToBytes(t[2]);
        if (bytes.empty() || g.tids.empty()) return "ERR bad IWRITE\n";
        bool journal = false;
        WithAnyStopped([&](pid_t s) {
            for (size_t i = 0; i < bytes.size(); ++i) {
                auto it = g.bps.find(addr + i);
                if (it != g.bps.end() && it->second.type == BpRec::SwExec) { it->second.origByte = bytes[i]; journal = true; }
                else PokeByte(s, addr + i, bytes[i]);
            }
        });
        if (journal) JournalSync();
        return "OK\n";
    }
    if (v == "ISTATS") {
        size_t fr = 0; for (auto& kv : g.frames) fr += kv.second.size();
        size_t hooks = 0, rets = 0; for (auto& kv : g.bps) { if (kv.second.instrId) ++hooks; if (kv.second.retRefs) ++rets; }
        return "OK hooks=" + std::to_string(hooks) + " retbps=" + std::to_string(rets) + " frames=" + std::to_string(fr) +
               " blocks=" + std::to_string(g.blocks.size()) + " threads=" + std::to_string(g.tids.size()) + "\n";
    }
    if (v == "IQUIT") { InstrWrite("BYE\n"); InstrTeardown(); return ""; }
    return "ERR unknown instrument command\n";
}

// Send one event and serve the host until its CONT. Applies the register changes CONT
// carries (rsp / rip are not writable). wantLeave: CONT asked for onLeave.
void InstrEvent(char kind, pid_t t, uint64_t hook, size_t depth, uint64_t at, user_regs_struct& r, bool& wantLeave) {
    wantLeave = false;
    user_fpregs_struct f{}; ptrace(PTRACE_GETFPREGS, t, 0, &f);
    uint64_t seq = ++g.evSeq;
    std::string line = "EV " + std::to_string(seq) + " " + kind + " " + std::to_string(t) + " " + std::to_string(WinTid(r)) +
                       " " + HexU(hook) + " " + std::to_string(depth);
    for (int i = 0; i < kNumRegs; ++i) {
        uint64_t v = i < 18 ? *GprSlot(r, i) : XmmLow(f, i - 18);
        if (i == 16) v = at;                       // report rip AT the breakpoint, not past the int3
        line += " " + HexU(v);
    }
    line += "\n";
    g.heldTid = t; g.heldAddr = at;
    if (!InstrWrite(line)) { g.heldTid = 0; return; }
    std::string in;
    bool gprDirty = false, fpDirty = false;
    while (InstrReadLine(in)) {
        if (in.rfind("CONT", 0) != 0) {
            std::string rep = InstrCommand(in);
            if (!rep.empty() && !InstrWrite(rep)) break;
            if (g.instrFd < 0) break;
            continue;
        }
        std::vector<std::string> tk = Tokens(in);
        for (size_t i = 2; i < tk.size(); ++i) {
            if (tk[i] == "L") { wantLeave = true; continue; }
            size_t eq = tk[i].find('='); if (eq == std::string::npos) continue;
            std::string name = tk[i].substr(0, eq); uint64_t val = strtoull(tk[i].c_str() + eq + 1, nullptr, 16);
            for (int k = 0; k < kNumRegs; ++k) if (name == kRegNames[k]) {
                if (k == 7 || k == 16) break;          // rsp / rip: refused (would break the return bookkeeping)
                if (k < 18) { *GprSlot(r, k) = val; gprDirty = true; }
                else { SetXmmLow(f, k - 18, val); fpDirty = true; }
                break;
            }
        }
        break;
    }
    if (gprDirty) ptrace(PTRACE_SETREGS, t, 0, &r);
    if (fpDirty) ptrace(PTRACE_SETFPREGS, t, 0, &f);
    g.heldTid = 0; g.heldAddr = 0;
}

void RetRefDrop(uint64_t ret) {
    auto it = g.bps.find(ret);
    if (it == g.bps.end()) return;
    if (it->second.retRefs > 0) --it->second.retRefs;
}

// A software breakpoint with instrument roles was hit by thread t (r: its registers, rip one
// past the int3). Leave event first (a return address can also be a hooked entry), then the
// entry event. Returns true when the thread was continued here; false when the caller must
// go on: the bp still has a user (CLI bp/hook) role, or it is gone (caller rewinds rip).
bool InstrTrap(pid_t t, uint64_t addr, user_regs_struct& r) {
    auto it = g.bps.find(addr);
    if (it == g.bps.end()) return false;
    if (it->second.retRefs > 0) {
        auto& fs = g.frames[t];
        while (!fs.empty() && fs.back().rsp + 8 < r.rsp) {        // unwound past without returning
            uint64_t ra = fs.back().ret; fs.pop_back(); RetRefDrop(ra);
            if (ra != addr) SwReleaseIfUnused(ra);
        }
        if (!fs.empty() && fs.back().ret == addr && fs.back().rsp + 8 == r.rsp) {
            AgentState::Frame fr = fs.back(); fs.pop_back(); RetRefDrop(addr);
            bool dummy = false;
            if (g.instrFd >= 0) InstrEvent('L', t, fr.hook, fs.size(), addr, r, dummy);
        }
    }
    it = g.bps.find(addr);
    if (it != g.bps.end() && it->second.instrId && g.instrFd >= 0) {
        bool wantLeave = false;
        size_t depth = g.frames[t].size();
        InstrEvent('E', t, addr, depth, addr, r, wantLeave);
        if (wantLeave && g.instrFd >= 0) {
            uint64_t ra = 0; std::string err;
            if (MemReadExact(g.pid, r.rsp, &ra, 8)) {
                g.heldTid = t; g.heldAddr = addr;            // plan the return bp through this thread
                BpRec* rb = SwAt(ra, t, err);
                g.heldTid = 0; g.heldAddr = 0;
                if (rb) { rb->retRefs++; g.frames[t].push_back({ ra, r.rsp, addr }); }
            }
        }
    }
    it = g.bps.find(addr);
    if (it == g.bps.end()) return false;
    if (it->second.user) return false;
    if (!it->second.instrId && it->second.retRefs <= 0) {
        SwReleaseIfUnused(addr);
        r.rip = addr; ptrace(PTRACE_SETREGS, t, 0, &r); ptrace(PTRACE_CONT, t, 0, 0);
        return true;
    }
    AdvancePastSw(t, it->second, r);
    ptrace(PTRACE_CONT, t, 0, 0);
    return true;
}
