// live/CallLog.cpp -- see CallLog.h.
#ifndef _WIN32   // Linux only: ptrace, perf_event_open, /proc (the Windows build has its own live backend)
#include "live/CallLog.h"
#include "live/LiveTarget.h"
#include "live/Inject.h"
#include "LiveLinux.h"          // live::FindWinePid

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <thread>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <asm/prctl.h>
#include <x86intrin.h>

namespace calllog {

std::vector<uint8_t> Thunk(uint32_t idx, uint64_t rings, uint32_t stride, uint32_t perThread, uint64_t counter, size_t& origOff) {
    std::vector<uint8_t> c;
    auto b = [&](std::initializer_list<uint8_t> x) { c.insert(c.end(), x); };
    auto d32 = [&](uint32_t v) { for (int i = 0; i < 4; ++i) c.push_back((uint8_t)(v >> (8 * i))); };
    auto d64 = [&](uint64_t v) { for (int i = 0; i < 8; ++i) c.push_back((uint8_t)(v >> (8 * i))); };
    b({ 0x65, 0x4C, 0x8B, 0x1C, 0x25, 0x48, 0, 0, 0 });   // mov r11, gs:[0x48]      Wine thread id (TEB ClientId)
    b({ 0x44, 0x89, 0xD8 });                               // mov eax, r11d
    b({ 0xC1, 0xE8, 0x02 });                               // shr eax, 2              (Wine ids are multiples of 4)
    b({ 0x25 }); d32(kSlots - 1);                          // and eax, 1023
    b({ 0x69, 0xC0 }); d32(stride);                        // imul eax, eax, stride
    b({ 0x49, 0xBA }); d64(rings);                         // mov r10, rings
    b({ 0x49, 0x01, 0xC2 });                               // add r10, rax            -> the thread's slot
    b({ 0x4D, 0x89, 0x1A });                               // mov [r10], r11          slot owner
    b({ 0x49, 0x8B, 0x42, 0x08 });                         // mov rax, [r10+8]        head
    b({ 0x4C, 0x8D, 0x58, 0x01 });                         // lea r11, [rax+1]
    b({ 0x4D, 0x89, 0x5A, 0x08 });                         // mov [r10+8], r11        head + 1
    b({ 0x25 }); d32(perThread - 1);                       // and eax, perThread-1
    b({ 0xC1, 0xE0, 0x06 });                               // shl eax, 6
    b({ 0x4D, 0x8D, 0x54, 0x02, 0x40 });                   // lea r10, [r10+rax+0x40] -> the record
    b({ 0x49, 0x89, 0x4A, 0x20 });                         // mov [r10+0x20], rcx
    b({ 0x49, 0x89, 0x52, 0x28 });                         // mov [r10+0x28], rdx
    b({ 0x4D, 0x89, 0x42, 0x30 });                         // mov [r10+0x30], r8
    b({ 0x4D, 0x89, 0x4A, 0x38 });                         // mov [r10+0x38], r9
    b({ 0x48, 0x8B, 0x04, 0x24 });                         // mov rax, [rsp]          return address
    b({ 0x49, 0x89, 0x42, 0x18 });                         // mov [r10+0x18], rax
    b({ 0x65, 0x8B, 0x04, 0x25, 0x48, 0, 0, 0 });          // mov eax, gs:[0x48]
    b({ 0x41, 0x89, 0x42, 0x14 });                         // mov [r10+0x14], eax
    b({ 0x41, 0xC7, 0x42, 0x10 }); d32(idx);               // mov dword [r10+0x10], idx
    b({ 0x0F, 0x31 });                                     // rdtsc                   (rdx is saved above)
    b({ 0x48, 0xC1, 0xE2, 0x20 });                         // shl rdx, 32
    b({ 0x48, 0x09, 0xD0 });                               // or rax, rdx
    b({ 0x49, 0x89, 0x42, 0x08 });                         // mov [r10+8], rax        tsc
    b({ 0x49, 0x8B, 0x52, 0x28 });                         // mov rdx, [r10+0x28]     arg 2 back
    b({ 0x4D, 0x89, 0x1A });                               // mov [r10], r11          seq, written last
    b({ 0x48, 0xB8 }); d64(counter);                       // mov rax, counter
    b({ 0xF0, 0x48, 0xFF, 0x00 });                         // lock inc qword [rax]
    b({ 0xFF, 0x25, 0, 0, 0, 0 });                         // jmp [rip+0]
    origOff = c.size(); d64(0);                            // the original target
    return c;
}

// ---- selftest: run a thunk natively, with a fake TEB behind gs ----
namespace {
typedef uint64_t (__attribute__((ms_abi)) *Fn6)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
__attribute__((ms_abi, noinline)) uint64_t Target6(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) {
    return a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f;
}
}

int SelfTest() {
    int fails = 0, oks = 0;
    auto check = [&](bool c, const std::string& what) { if (c) { ++oks; printf("ok    %s\n", what.c_str()); } else { ++fails; printf("FAIL  %s\n", what.c_str()); } };
    const uint32_t K = 16, stride = 64 + K * kRec;
    // the live layout's protections: code r-x, everything the thunk writes (counter, rings) rw-
    void* code = mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    void* rings = mmap(nullptr, 4096 + (size_t)stride * kSlots, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (code == MAP_FAILED || rings == MAP_FAILED) { printf("FAIL  mmap\n"); return 1; }
    uint64_t* counter = (uint64_t*)rings;
    rings = (char*)rings + 4096;
    size_t off = 0;
    auto th = Thunk(7, (uint64_t)rings, stride, K, (uint64_t)counter, off);
    check(th.size() < 2048 && off + 8 == th.size(), "thunk size " + std::to_string(th.size()) + " bytes, target cell at its end");
    memcpy(code, th.data(), th.size());
    uint64_t tgt = (uint64_t)(void*)&Target6; memcpy((char*)code + off, &tgt, 8);
    if (mprotect(code, 4096, PROT_READ | PROT_EXEC) != 0) { printf("FAIL  mprotect r-x\n"); return 1; }
    uint64_t results[40] = {0}; bool gsOk = true;
    alignas(64) static uint8_t teb[0x100];
    std::thread w([&] {
        memset(teb, 0, sizeof teb); uint64_t wtid = 0x1234; memcpy(teb + 0x48, &wtid, 8);
        if (syscall(SYS_arch_prctl, ARCH_SET_GS, (unsigned long)teb) != 0) { gsOk = false; return; }
        Fn6 f = (Fn6)code;
        for (int i = 0; i < 40; ++i) results[i] = f(1 + i, 2, 3, 4, 5, 6 + i);
        syscall(SYS_arch_prctl, ARCH_SET_GS, 0ul);
    });
    w.join();
    if (!gsOk) { printf("SKIP  arch_prctl(ARCH_SET_GS) refused; thunk not run\n"); return fails ? 1 : 0; }
    bool allRight = true;
    for (int i = 0; i < 40; ++i) allRight &= results[i] == Target6(1 + i, 2, 3, 4, 5, 6 + i);
    check(allRight, "40 calls through the thunk return what the target returns (4 register + 2 stack arguments intact)");
    check(*counter == 40, "per-import counter = 40 (" + std::to_string(*counter) + ")");
    char* slot = (char*)rings + (size_t)((0x1234 >> 2) & (kSlots - 1)) * stride;
    uint64_t owner = 0, head = 0; memcpy(&owner, slot, 8); memcpy(&head, slot + 8, 8);
    check(owner == 0x1234 && head == 40, "slot of Wine thread 0x1234: owner and head 40");
    bool recs = true; uint64_t prevTsc = 0; int seen = 0;
    for (uint64_t s = 40 - K + 1; s <= 40; ++s) {
        Rec r; memcpy(&r, slot + 64 + (size_t)((s - 1) % K) * kRec, sizeof r);
        int i = (int)s - 1;
        recs &= r.seq == s && r.idx == 7 && r.wtid == 0x1234 && r.rcx == (uint64_t)(1 + i) && r.rdx == 2 && r.r8 == 3 && r.r9 == 4 && r.ret != 0;
        recs &= r.tsc >= prevTsc; prevTsc = r.tsc; ++seen;
    }
    check(recs && seen == (int)K, "the ring holds the last 16 calls in order: seq, import, thread, rcx/rdx/r8/r9, return address, rising tsc");
    uint64_t untouched = 0; for (uint32_t s = 0; s < kSlots; ++s) { char* sl = (char*)rings + (size_t)s * stride; if (sl != slot) { uint64_t h2 = 0; memcpy(&h2, sl + 8, 8); untouched |= h2; } }
    check(untouched == 0, "no other slot written");
    munmap(code, 4096); munmap((char*)rings - 4096, 4096 + (size_t)stride * kSlots);
    printf("%s (%d ok, %d failed)\n", fails ? "CALLLOG SELFTEST FAILED" : "ALL CALLLOG SELFTESTS PASSED", oks, fails);
    return fails ? 1 : 0;
}

} // namespace calllog

namespace live {
namespace {

using calllog::kRec; using calllog::kSlots;

std::string Hex(uint64_t v) { char b[32]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return b; }
std::string Low(std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s; }
uint64_t NowNs() { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000000000ull + t.tv_nsec; }

std::string ThreadName(int pid, int tid) {
    char p[96]; snprintf(p, sizeof p, "/proc/%d/task/%d/comm", pid, tid);
    FILE* f = fopen(p, "r"); if (!f) return "";
    char b[64] = {0}; if (!fgets(b, sizeof b, f)) b[0] = 0; fclose(f);
    std::string s = b; while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
    return s;
}
std::vector<int> Tasks(int pid) {
    std::vector<int> v; char p[64]; snprintf(p, sizeof p, "/proc/%d/task", pid);
    DIR* d = opendir(p); if (!d) return v;
    while (dirent* e = readdir(d)) if (e->d_name[0] != '.') v.push_back(atoi(e->d_name));
    closedir(d); std::sort(v.begin(), v.end()); return v;
}

// glob with * and ? (case-insensitive)
bool Glob(const std::string& p, const std::string& s) {
    size_t pi = 0, si = 0, star = std::string::npos, mark = 0;
    while (si < s.size()) {
        if (pi < p.size() && (p[pi] == '?' || tolower((unsigned char)p[pi]) == tolower((unsigned char)s[si]))) { ++pi; ++si; }
        else if (pi < p.size() && p[pi] == '*') { star = pi++; mark = si; }
        else if (star != std::string::npos) { pi = star + 1; si = ++mark; }
        else return false;
    }
    while (pi < p.size() && p[pi] == '*') ++pi;
    return pi == p.size();
}

struct Import { uint32_t idx = 0; std::string dll, name; uint64_t iat = 0, bound = 0; };

// The import directory of the PE image at `base`, read from process memory (names from the import name table;
// ordinals as #n). Delay-load imports are not included.
bool ReadImports(int pid, uint64_t base, uint64_t size, std::vector<Import>& out, std::string& err) {
    auto rd = [&](uint64_t a, void* b, size_t n) { return livetgt::Read(pid, a, b, n) == n; };
    uint32_t lfa = 0; if (!rd(base + 0x3C, &lfa, 4)) { err = "cannot read the PE header"; return false; }
    uint32_t dirRva = 0, dirSize = 0;
    if (!rd(base + lfa + 24 + 112 + 8, &dirRva, 4) || !rd(base + lfa + 24 + 112 + 12, &dirSize, 4)) { err = "cannot read the data directory"; return false; }
    if (!dirRva) { err = "the image has no import directory"; return false; }
    auto str = [&](uint64_t a) { std::string s; char c; while (s.size() < 256 && rd(a + s.size(), &c, 1) && c) s += c; return s; };
    for (uint32_t i = 0; i < 4096; ++i) {
        uint32_t d[5] = {0};
        if (!rd(base + dirRva + 20ull * i, d, 20)) break;
        if (!d[0] && !d[3] && !d[4]) break;
        std::string dll = d[3] ? str(base + d[3]) : "?";
        uint32_t intRva = d[0] ? d[0] : d[4];
        for (uint32_t k = 0; k < 65536; ++k) {
            uint64_t ent = 0, bound = 0;
            if (!rd(base + intRva + 8ull * k, &ent, 8)) break;
            uint64_t iat = base + d[4] + 8ull * k;
            if (!rd(iat, &bound, 8)) break;
            if (!ent && !bound) break;
            if (!ent) break;
            Import im; im.dll = dll; im.iat = iat; im.bound = bound;
            if (ent >> 63) im.name = "#" + std::to_string(ent & 0xFFFF);
            else if (ent < size) im.name = str(base + ent + 2);
            else im.name = "?";
            im.idx = (uint32_t)out.size();
            out.push_back(im);
        }
    }
    if (out.empty()) err = "no imports found";
    return !out.empty();
}

struct MapPerm { uint64_t lo, hi; bool x; };
std::vector<MapPerm> Perms(int pid) {
    std::vector<MapPerm> v; std::ifstream f("/proc/" + std::to_string(pid) + "/maps"); std::string line;
    while (std::getline(f, line)) { unsigned long long a, b; char pr[8] = {0}; if (sscanf(line.c_str(), "%llx-%llx %7s", &a, &b, pr) == 3) v.push_back({ a, b, pr[2] == 'x' }); }
    return v;
}
int PermOf(const std::vector<MapPerm>& v, uint64_t a) { for (auto& m : v) if (a >= m.lo && a < m.hi) return m.x ? 1 : 0; return -1; }

// ---- every thread stopped (PTRACE_SEIZE + INTERRUPT), for the IAT writes ----
struct Stopped { int tid; int sig; uint64_t gsBase; };
bool StopAll(int pid, std::vector<Stopped>& st, std::string& err) {
    std::set<int> have;
    for (int round = 0; round < 8; ++round) {
        bool any = false;
        for (int tid : Tasks(pid)) {
            if (have.count(tid)) continue;
            have.insert(tid); any = true;
            if (ptrace(PTRACE_SEIZE, tid, 0, 0) != 0) {
                if (errno == ESRCH) continue;   // it just ended
                err = "cannot trace thread " + std::to_string(tid) + ": " + strerror(errno) +
                      (errno == EPERM ? " (another tracer -- `reverseme detach`? -- or ptrace_scope)" : "");
                for (auto& s : st) ptrace(PTRACE_DETACH, s.tid, 0, (void*)(long)s.sig);
                st.clear(); return false;
            }
            ptrace(PTRACE_INTERRUPT, tid, 0, 0);
            int ws = 0, sig = 0;
            if (waitpid(tid, &ws, __WALL) != tid) continue;
            if (WIFEXITED(ws) || WIFSIGNALED(ws)) continue;
            if (WIFSTOPPED(ws) && ((unsigned)ws >> 16) != PTRACE_EVENT_STOP) {
                sig = WSTOPSIG(ws) == SIGTRAP ? 0 : WSTOPSIG(ws);
                int ws2 = 0; if (waitpid(tid, &ws2, __WALL | WNOHANG) == tid && WIFSTOPPED(ws2) && ((unsigned)ws2 >> 16) != PTRACE_EVENT_STOP) sig = WSTOPSIG(ws2) == SIGTRAP ? sig : WSTOPSIG(ws2);
            }
            user_regs_struct r{}; uint64_t gs = 0;
            if (ptrace(PTRACE_GETREGS, tid, 0, &r) == 0) gs = r.gs_base;
            st.push_back({ tid, sig, gs });
        }
        if (!any) break;   // no thread appeared while we stopped the others
    }
    return true;
}
void ResumeAll(std::vector<Stopped>& st) { for (auto& s : st) ptrace(PTRACE_DETACH, s.tid, 0, (void*)(long)s.sig); st.clear(); }

// ---- the session file ----
std::string SessionPath(int pid) {
    const char* rt = getenv("XDG_RUNTIME_DIR");
    std::string dir = std::string(rt && *rt ? rt : "/tmp") + "/reverseme";
    mkdir(dir.c_str(), 0700);
    return dir + "/calllog-" + std::to_string(pid) + ".txt";
}
struct LogSession {
    int pid = 0; std::string module; uint64_t base = 0;
    uint64_t code = 0, codeSize = 0, rings = 0, ringsSize = 0, counters = 0; uint32_t perThread = 0, stride = 0;
    uint64_t tsc0 = 0, ns0 = 0, wall0 = 0; bool stopped = false;
    std::vector<Import> imps; std::vector<uint64_t> thunkAt; std::vector<std::string> boundTo;
    std::map<uint64_t, std::pair<int, std::string>> threads;   // Wine tid -> (Linux tid, name)
};
bool SaveSession(const LogSession& s) {
    std::ofstream f(SessionPath(s.pid));
    if (!f) return false;
    f << "pid " << s.pid << "\nmodule " << s.module << "\nbase " << s.base << "\ncode " << s.code << " " << s.codeSize
      << "\nrings " << s.rings << " " << s.ringsSize << " " << s.perThread << " " << s.stride << "\ncounters " << s.counters
      << "\nclock " << s.tsc0 << " " << s.ns0 << " " << s.wall0 << "\nstopped " << (s.stopped ? 1 : 0) << "\n";
    for (size_t i = 0; i < s.imps.size(); ++i)
        f << "imp " << s.imps[i].idx << " " << s.imps[i].iat << " " << s.imps[i].bound << " " << s.thunkAt[i] << " " << s.imps[i].dll << " " << s.imps[i].name << "\t" << s.boundTo[i] << "\n";
    for (auto& [w, p] : s.threads) f << "thr " << w << " " << p.first << " " << p.second << "\n";
    return (bool)f;
}
bool LoadSession(int pid, LogSession& s) {
    std::ifstream f(SessionPath(pid)); if (!f) return false;
    std::string line;
    while (std::getline(f, line)) {
        std::istringstream is(line); std::string k; is >> k;
        if (k == "pid") is >> s.pid;
        else if (k == "module") { is >> std::ws; std::getline(is, s.module); }
        else if (k == "base") is >> s.base;
        else if (k == "code") is >> s.code >> s.codeSize;
        else if (k == "rings") is >> s.rings >> s.ringsSize >> s.perThread >> s.stride;
        else if (k == "counters") is >> s.counters;
        else if (k == "clock") is >> s.tsc0 >> s.ns0 >> s.wall0;
        else if (k == "stopped") { int v = 0; is >> v; s.stopped = v != 0; }
        else if (k == "imp") {
            Import im; uint64_t th = 0; is >> im.idx >> im.iat >> im.bound >> th >> im.dll >> std::ws;
            std::string rest; std::getline(is, rest); size_t tab = rest.find('\t');
            im.name = rest.substr(0, tab); s.imps.push_back(im); s.thunkAt.push_back(th);
            s.boundTo.push_back(tab == std::string::npos ? "" : rest.substr(tab + 1));
        } else if (k == "thr") { uint64_t w = 0; int t = 0; std::string nm; is >> w >> t >> std::ws; std::getline(is, nm); s.threads[w] = { t, nm }; }
    }
    if (s.pid != pid || !s.code) return false;
    // a file left by an earlier process that had the same pid: our thunks are not in this one
    uint8_t first[2] = {0, 0};
    if (livetgt::Read(pid, s.code, first, 2) != 2 || first[0] != 0x65 || first[1] != 0x4C) return false;
    return true;
}

// Which image's imports: --module, else VIctory's title image, else the one named like the target, else the main exe.
const livetgt::Image* PickModule(livetgt::Target& t, const std::string& want, const std::string& target) {
    auto eff = [&](const livetgt::Image& m) { auto it = t.res.modEff.find(Low(m.name)); return it == t.res.modEff.end() ? std::string() : it->second.first; };
    if (!want.empty()) {
        for (auto& m : t.images) if (Low(m.name) == Low(want) || Low(eff(m)) == Low(want)) return &m;
        for (auto& m : t.images) if (Glob(want, m.name)) return &m;
        return nullptr;
    }
    for (auto& m : t.images) if (Low(m.name).rfind("victory-image-", 0) == 0) return &m;
    for (auto& m : t.images) if (Low(m.name) == Low(target) || Low(eff(m)) == Low(target)) return &m;
    for (auto& m : t.images) if (Low(m.name).size() > 4 && Low(m.name).compare(Low(m.name).size() - 4, 4, ".exe") == 0 && m.path.find("/windows/system32/") == std::string::npos) return &m;
    return nullptr;
}

// What an IAT value points at: "module!name", "data:module+0x..", "unmapped 0x.." (for map and the session).
std::string BoundLabel(livetgt::Target& t, const std::vector<MapPerm>& perms, uint64_t v) {
    if (!v) return "null";
    int x = PermOf(perms, v);
    if (x < 0) return "unmapped " + Hex(v);
    std::string l = t.label(v, true);
    if (x == 0) return "data " + l;
    return l;
}
std::string ModOfLabel(const std::string& l) {
    if (l.rfind("data ", 0) == 0) return "(data import)";
    if (l.rfind("unmapped", 0) == 0 || l == "null") return "(unbound)";
    // executable code outside every PE image: a stub the runtime made (VIctory binds an import it does not
    // implement to a generated, logging thunk) or JIT code -- the "unimplemented import" list of an HLE runtime
    if (l.rfind("0x", 0) == 0) return "(runtime stub: code outside any image)";
    size_t e = l.find_first_of("!+"); return e == std::string::npos ? "(no module)" : l.substr(0, e);
}

void Usage() {
    fprintf(stderr,
        "usage: reverseme calllog <exe|pid> map   [--module M] [--all] [--dll D] [--find TEXT]\n"
        "       reverseme calllog <exe|pid> start [--module M] [--only GLOB,..] [--skip GLOB,..] [--per-thread N]\n"
        "       reverseme calllog <exe|pid> show  [--thread T] [--last N] [--top N] [--threads N] [--json]\n"
        "       reverseme calllog <exe|pid> stop\n"
        "       reverseme calllog --selftest\n");
}

// The skip list every start uses: imports that take an argument in rax, or are not calls at all.
const char* kNeverHook[] = { "__chkstk", "_chkstk", "__alloca_probe", "_alloca_probe", "__alloca_probe_16", "__alloca_probe_8", nullptr };

} // namespace

int CallLog(const std::vector<std::string>& args) {
    std::vector<std::string> pos;
    std::string module, dllFilter, find, threadSel;
    std::vector<std::string> only, skip;
    bool all = false, json = false; uint32_t perThread = 256; int lastN = 20, topN = 25, threadsN = 3;
    for (size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        auto val = [&](const char* w) -> std::string { if (i + 1 >= args.size()) { fprintf(stderr, "calllog: %s needs a value\n", w); exit(2); } return args[++i]; };
        auto csv = [](const std::string& s) { std::vector<std::string> v; std::stringstream ss(s); std::string x; while (std::getline(ss, x, ',')) if (!x.empty()) v.push_back(x); return v; };
        if (a == "--selftest") return calllog::SelfTest();
        else if (a == "--module") module = val("--module");
        else if (a == "--all") all = true;
        else if (a == "--dll") dllFilter = val("--dll");
        else if (a == "--find") find = val("--find");
        else if (a == "--only") { auto v = csv(val("--only")); only.insert(only.end(), v.begin(), v.end()); }
        else if (a == "--skip") { auto v = csv(val("--skip")); skip.insert(skip.end(), v.begin(), v.end()); }
        else if (a == "--per-thread") perThread = (uint32_t)strtoul(val("--per-thread").c_str(), nullptr, 0);
        else if (a == "--thread") threadSel = val("--thread");
        else if (a == "--last") lastN = std::max(1, atoi(val("--last").c_str()));
        else if (a == "--top") topN = std::max(1, atoi(val("--top").c_str()));
        else if (a == "--threads") threadsN = std::max(0, atoi(val("--threads").c_str()));
        else if (a == "--json") json = true;
        else if (a == "-h" || a == "--help") { Usage(); return 0; }
        else if (a.size() > 2 && a[0] == '-' && a[1] == '-') { fprintf(stderr, "calllog: unknown option %s\n", a.c_str()); Usage(); return 2; }
        else pos.push_back(a);
    }
    if (pos.size() != 2) { Usage(); return 2; }
    const std::string sub = pos[1];
    if (sub != "map" && sub != "start" && sub != "show" && sub != "stop") { Usage(); return 2; }
    if (perThread < 16 || perThread > 4096 || (perThread & (perThread - 1))) { fprintf(stderr, "calllog: --per-thread must be a power of two from 16 to 4096\n"); return 2; }

    int pid = FindWinePid(pos[0]);
    if (pid <= 0) { fprintf(stderr, "calllog: no running process for '%s'\n", pos[0].c_str()); return 2; }

    // ---------------------------------------------------------------- show
    if (sub == "show") {
        LogSession s; if (!LoadSession(pid, s)) { fprintf(stderr, "calllog: no call log in pid %d (start one with `reverseme calllog %s start`)\n", pid, pos[0].c_str()); return 2; }
        livetgt::Target t; std::string err;
        if (!t.open(pid, true, err)) { fprintf(stderr, "calllog: %s\n", err.c_str()); return 2; }
        const size_t n = s.imps.size();
        std::vector<uint64_t> counts(n, 0);
        if (livetgt::Read(pid, s.counters, counts.data(), n * 8) != n * 8) { fprintf(stderr, "calllog: cannot read the counters (did the process restart?)\n"); return 2; }
        // the TSC rate, from the install-time pair; a short session calibrates here
        uint64_t tscNow = __rdtsc(), nsNow = NowNs();
        double hz = 0;
        if (nsNow > s.ns0 + 1000000000ull && tscNow > s.tsc0) hz = (double)(tscNow - s.tsc0) * 1e9 / (double)(nsNow - s.ns0);
        else { uint64_t a = __rdtsc(), na = NowNs(); usleep(100000); uint64_t b = __rdtsc(), nb = NowNs(); hz = (double)(b - a) * 1e9 / (double)(nb - na); tscNow = __rdtsc(); }
        auto ago = [&](uint64_t tsc) { return tsc > tscNow ? 0.0 : (double)(tscNow - tsc) / hz; };
        // slot headers in one call (1024 iovecs)
        std::vector<uint64_t> hdr(kSlots * 2, 0);
        { std::vector<iovec> l(kSlots), r(kSlots);
          for (uint32_t i = 0; i < kSlots; ++i) { l[i] = { &hdr[2 * i], 16 }; r[i] = { (void*)(s.rings + (uint64_t)i * s.stride), 16 }; }
          process_vm_readv(pid, l.data(), kSlots, r.data(), kSlots, 0); }
        struct Thr { uint32_t slot; uint64_t wtid, head; std::vector<calllog::Rec> recs; double lastAgo = 1e18; };
        std::vector<Thr> thr;
        for (uint32_t i = 0; i < kSlots; ++i) {
            if (!hdr[2 * i + 1]) continue;
            Thr x; x.slot = i; x.wtid = hdr[2 * i]; x.head = hdr[2 * i + 1];
            std::vector<calllog::Rec> ring(s.perThread);
            livetgt::Read(pid, s.rings + (uint64_t)i * s.stride + 64, ring.data(), (size_t)s.perThread * kRec);
            for (auto& r : ring) if (r.seq && r.seq + s.perThread > x.head && r.seq <= x.head && r.idx < n) x.recs.push_back(r);
            std::sort(x.recs.begin(), x.recs.end(), [](auto& a, auto& b) { return a.seq < b.seq; });
            if (!x.recs.empty()) x.lastAgo = ago(x.recs.back().tsc);
            thr.push_back(std::move(x));
        }
        auto nameOf = [&](uint64_t w) -> std::string {
            auto it = s.threads.find(w);
            char b[160];
            if (it != s.threads.end()) { snprintf(b, sizeof b, "wtid 0x%llx (tid %d %s)", (unsigned long long)w, it->second.first, it->second.second.c_str()); return b; }
            snprintf(b, sizeof b, "wtid 0x%llx (new thread)", (unsigned long long)w); return b;
        };
        auto impName = [&](uint32_t i) { return s.imps[i].dll + "!" + s.imps[i].name; };
        std::map<uint64_t, std::string> callerCache;
        auto caller = [&](uint64_t ret) -> std::string { auto it = callerCache.find(ret); if (it != callerCache.end()) return it->second; return callerCache[ret] = t.label(ret); };
        uint64_t total = 0; for (auto c : counts) total += c;
        const double up = (double)(nsNow - s.ns0) / 1e9;

        if (json) {
            for (auto& x : thr) for (auto& r : x.recs) {
                auto it = s.threads.find(x.wtid);
                printf("{\"wtid\":%llu,\"tid\":%d,\"seq\":%llu,\"ago_s\":%.6f,\"import\":\"%s\",\"args\":[\"%s\",\"%s\",\"%s\",\"%s\"],\"caller\":\"%s\"}\n",
                       (unsigned long long)x.wtid, it == s.threads.end() ? 0 : it->second.first, (unsigned long long)r.seq, ago(r.tsc), impName(r.idx).c_str(),
                       Hex(r.rcx).c_str(), Hex(r.rdx).c_str(), Hex(r.r8).c_str(), Hex(r.r9).c_str(), caller(r.ret).c_str());
            }
            return 0;
        }
        printf("calllog pid %d, %s: %zu imports hooked %.1f s ago%s; %llu calls (%.0f/s); %zu threads called an import\n",
               pid, s.module.c_str(), n, up, s.stopped ? " (stopped: the IAT is restored; rings show the last calls before that)" : "",
               (unsigned long long)total, up > 0 ? (double)total / up : 0.0, thr.size());
        // TOP IMPORTS
        std::vector<uint32_t> ord(n); for (uint32_t i = 0; i < n; ++i) ord[i] = i;
        std::sort(ord.begin(), ord.end(), [&](uint32_t a, uint32_t b) { return counts[a] > counts[b]; });
        printf("\nTOP IMPORTS                                          calls        /s  bound to\n");
        for (int k = 0; k < topN && k < (int)n && counts[ord[k]]; ++k) {
            uint32_t i = ord[k];
            printf("  %-48s %10llu %9.0f  %s\n", impName(i).c_str(), (unsigned long long)counts[i], up > 0 ? counts[i] / up : 0.0, s.boundTo[i].c_str());
        }
        size_t never = 0; for (auto c : counts) never += c == 0;
        printf("  (%zu of %zu hooked imports not called since start)\n", never, n);
        // THREADS, quiet longest first
        std::sort(thr.begin(), thr.end(), [](const Thr& a, const Thr& b) { return a.lastAgo > b.lastAgo; });
        double newest = 1e18; for (auto& x : thr) newest = std::min(newest, x.lastAgo);
        printf("\nTHREADS (quiet longest first)                         calls   last call\n");
        for (auto& x : thr) {
            if (x.recs.empty()) continue;
            const auto& r = x.recs.back();
            bool alive = true; auto it = s.threads.find(x.wtid);
            if (it != s.threads.end()) { char p[96]; snprintf(p, sizeof p, "/proc/%d/task/%d", pid, it->second.first); struct stat sb; alive = stat(p, &sb) == 0; }
            printf("  %-48s %9llu  %8.3f s ago  %s  <- %s%s\n", nameOf(x.wtid).c_str(), (unsigned long long)x.head, x.lastAgo,
                   impName(r.idx).c_str(), caller(r.ret).c_str(), !alive ? "  [thread gone]" : (x.lastAgo > 1.0 && newest < 0.1 ? "  [quiet]" : ""));
        }
        // LAST CALLS: the selected thread, else the quietest few
        std::vector<const Thr*> pick;
        if (!threadSel.empty()) {
            for (auto& x : thr) {
                auto it = s.threads.find(x.wtid);
                char wh[32]; snprintf(wh, sizeof wh, "0x%llx", (unsigned long long)x.wtid);
                bool m = Low(threadSel) == wh || std::to_string(x.wtid) == threadSel ||
                         (it != s.threads.end() && (std::to_string(it->second.first) == threadSel || Low(it->second.second).find(Low(threadSel)) != std::string::npos));
                if (m) pick.push_back(&x);
            }
            if (pick.empty()) { fprintf(stderr, "calllog: no thread matches '%s' (Wine tid 0x.., Linux tid, or a name substring)\n", threadSel.c_str()); return 2; }
        } else for (auto& x : thr) { if ((int)pick.size() >= threadsN) break; if (!x.recs.empty()) pick.push_back(&x); }
        for (const Thr* x : pick) {
            printf("\nLAST CALLS of %s (%llu calls, newest last)\n", nameOf(x->wtid).c_str(), (unsigned long long)x->head);
            size_t from = x->recs.size() > (size_t)lastN ? x->recs.size() - (size_t)lastN : 0;
            for (size_t i = from; i < x->recs.size(); ++i) {
                const auto& r = x->recs[i];
                printf("  -%10.6f s  %s(%s, %s, %s, %s)  <- %s\n", ago(r.tsc), impName(r.idx).c_str(), Hex(r.rcx).c_str(), Hex(r.rdx).c_str(), Hex(r.r8).c_str(), Hex(r.r9).c_str(), caller(r.ret).c_str());
            }
        }
        return 0;
    }

    // ---------------------------------------------------------------- stop
    if (sub == "stop") {
        LogSession s; if (!LoadSession(pid, s)) { fprintf(stderr, "calllog: no call log in pid %d\n", pid); return 2; }
        if (s.stopped) { printf("calllog: already stopped (the IAT of %s is the original)\n", s.module.c_str()); return 0; }
        std::vector<Stopped> st; std::string err;
        if (!StopAll(pid, st, err)) { fprintf(stderr, "calllog: %s\n", err.c_str()); return 2; }
        size_t restored = 0, changed = 0;
        for (size_t i = 0; i < s.imps.size(); ++i) {
            uint64_t cur = 0; livetgt::Read(pid, s.imps[i].iat, &cur, 8);
            if (cur != s.thunkAt[i]) { ++changed; continue; }   // someone re-bound the slot since: leave theirs
            if (livetgt::WriteForce(pid, s.imps[i].iat, &s.imps[i].bound, 8)) ++restored;
        }
        const size_t nStopped = st.size();
        ResumeAll(st);
        s.stopped = true; SaveSession(s);
        printf("calllog: restored %zu IAT slots of %s (%zu threads stopped for the writes)", restored, s.module.c_str(), nStopped);
        printf("%s\n", changed ? (" (" + std::to_string(changed) + " slots had been re-bound by the process since start: left as they are)").c_str() : "");
        printf("  the thunks and rings stay mapped (%s, %s): `calllog show` still prints the calls made before the stop\n", Hex(s.code).c_str(), Hex(s.rings).c_str());
        return 0;
    }

    // ---------------------------------------------------------------- map / start: read the imports
    livetgt::Target t; std::string err;
    if (!t.open(pid, sub == "map" ? false : true, err)) { fprintf(stderr, "calllog: %s\n", err.c_str()); return 2; }
    const livetgt::Image* img = PickModule(t, module, pos[0]);
    if (!img) { fprintf(stderr, "calllog: no image %s in pid %d; --module NAME picks one of:", module.empty() ? "to log" : ("'" + module + "'").c_str(), pid); for (auto& m : t.images) fprintf(stderr, " %s", m.name.c_str()); fprintf(stderr, "\n"); return 2; }
    std::vector<Import> imps;
    if (!ReadImports(pid, img->base, img->end - img->base, imps, err)) { fprintf(stderr, "calllog: %s: %s\n", img->name.c_str(), err.c_str()); return 2; }
    auto perms = Perms(pid);
    std::vector<std::string> bound(imps.size());
    LogSession running; bool isRunning = LoadSession(pid, running) && !running.stopped;
    for (size_t i = 0; i < imps.size(); ++i) {
        bound[i] = BoundLabel(t, perms, imps[i].bound);
        if (isRunning) for (size_t k = 0; k < running.thunkAt.size(); ++k)
            if (running.thunkAt[k] == imps[i].bound) { bound[i] = "calllog thunk -> " + running.boundTo[k]; break; }
    }

    if (sub == "map") {
        bool hooked = isRunning;
        std::string eff; { auto it = t.res.modEff.find(Low(img->name)); if (it != t.res.modEff.end()) eff = " = " + it->second.first; }
        printf("calllog map: %s%s at %s, %zu imports%s\n", img->name.c_str(), eff.c_str(), Hex(img->base).c_str(), imps.size(),
               hooked ? " (a call log is running: slots show our thunks; the original targets are in the session)" : "");
        // per DLL: where its imports are bound
        std::map<std::string, std::map<std::string, int>> cov;
        for (size_t i = 0; i < imps.size(); ++i) cov[imps[i].dll][ModOfLabel(bound[i])]++;
        printf("\nIMPORTED DLL                           imports  bound to\n");
        for (auto& [dll, m] : cov) {
            int tot = 0; for (auto& [k, v] : m) tot += v;
            std::vector<std::pair<int, std::string>> v; for (auto& [k, c] : m) v.push_back({ c, k });
            std::sort(v.rbegin(), v.rend());
            std::string s; for (auto& [c, k] : v) s += (s.empty() ? "" : ", ") + std::to_string(c) + " " + k;
            printf("  %-38s %6d  %s\n", dll.c_str(), tot, s.c_str());
        }
        // several differently named imports bound to one address: a catch-all stub (or an alias the runtime chose)
        std::map<uint64_t, std::vector<size_t>> byTarget;
        for (size_t i = 0; i < imps.size(); ++i) if (imps[i].bound) byTarget[imps[i].bound].push_back(i);
        size_t shared = 0;
        for (auto& [tg, v] : byTarget) {
            std::set<std::string> names; for (size_t i : v) names.insert(imps[i].name);
            if (names.size() < 3) continue;
            if (!shared++) printf("\nSHARED TARGETS (3+ different imports bound to one function: a catch-all stub?)\n");
            std::string ex; int k = 0; for (auto& nm : names) { if (k++ == 4) { ex += ", ..."; break; } ex += (ex.empty() ? "" : ", ") + nm; }
            printf("  %-44s %3zu imports: %s\n", bound[v[0]].c_str(), names.size(), ex.c_str());
        }
        bool lines = all || !dllFilter.empty() || !find.empty();
        if (lines) {
            printf("\n  #     IAT slot            import -> bound to\n");
            for (size_t i = 0; i < imps.size(); ++i) {
                std::string full = imps[i].dll + "!" + imps[i].name;
                if (!dllFilter.empty() && !Glob(dllFilter, imps[i].dll)) continue;
                if (!find.empty() && Low(full + " " + bound[i]).find(Low(find)) == std::string::npos) continue;
                printf("  %-5zu %-18s %s -> %s\n", i, Hex(imps[i].iat).c_str(), full.c_str(), bound[i].c_str());
            }
        } else printf("\n(--all lists every slot; --dll GLOB or --find TEXT a subset)\n");
        return 0;
    }

    // ---------------------------------------------------------------- start
    if (isRunning) { fprintf(stderr, "calllog: already running in pid %d (%s); `calllog %s stop` first\n", pid, running.module.c_str(), pos[0].c_str()); return 2; }
    std::vector<size_t> sel;
    size_t skippedData = 0, skippedUser = 0;
    for (size_t i = 0; i < imps.size(); ++i) {
        const Import& im = imps[i]; std::string full = im.dll + "!" + im.name;
        bool never = false; for (int k = 0; kNeverHook[k]; ++k) never |= im.name == kNeverHook[k];
        if (never) { ++skippedUser; continue; }
        if (PermOf(perms, im.bound) != 1) { ++skippedData; continue; }   // a data import, or unbound: never a call target
        bool ok = only.empty();
        for (auto& g : only) ok |= Glob(g, full) || Glob(g, im.name) || Glob(g, im.dll);
        for (auto& g : skip) if (Glob(g, full) || Glob(g, im.name) || Glob(g, im.dll)) ok = false;
        if (!ok) { ++skippedUser; continue; }
        sel.push_back(i);
    }
    if (sel.empty()) { fprintf(stderr, "calllog: nothing to hook (%zu imports; %zu data/unbound, %zu filtered)\n", imps.size(), skippedData, skippedUser); return 2; }

    LogSession s; s.pid = pid; s.module = img->name; s.base = img->base; s.perThread = perThread; s.stride = 64 + perThread * kRec;
    size_t dummy = 0; const size_t thunkLen = calllog::Thunk(0, 0, 0, 16, 0, dummy).size(), thunkStride = (thunkLen + 15) & ~(size_t)15;
    const size_t countersLen = (sel.size() * 8 + 63) & ~(size_t)63;
    // code (r-x) and everything the thunks write (r/w: counters, then the rings) in separate regions: the
    // installer's /proc/<pid>/mem writes ignore page protection, the thunks' own writes do not
    s.codeSize = (sel.size() * thunkStride + 0xFFFF) & ~(uint64_t)0xFFFF;
    s.ringsSize = (countersLen + (uint64_t)s.stride * kSlots + 0xFFFF) & ~(uint64_t)0xFFFF;

    std::vector<Stopped> st;
    if (!StopAll(pid, st, err)) { fprintf(stderr, "calllog: %s\n", err.c_str()); return 2; }
    const uint64_t tStop = NowNs();
    bool ok = true;
    {
        // map the two regions: mmap run by one stopped thread at an existing `syscall` instruction
        uint64_t sysAddr = liveinj::FindSyscallInsn(pid);
        int runner = st.empty() ? 0 : st[0].tid;
        for (auto& x : st) if (x.tid == pid) runner = pid;
        uint64_t r1 = 0, r2 = 0; int other = -1;
        ok = runner && liveinj::Syscall(runner, sysAddr, SYS_mmap, { 0, s.codeSize, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, (uint64_t)-1, 0 }, r1, other, err);
        if (other >= 0) for (auto& x : st) if (x.tid == runner && WIFSTOPPED(other) && WSTOPSIG(other) != SIGTRAP) x.sig = WSTOPSIG(other);
        if (ok && r1 > (uint64_t)-4096) { ok = false; err = std::string("mmap in the target failed: ") + strerror((int)-(int64_t)r1); }
        if (ok) ok = liveinj::Syscall(runner, sysAddr, SYS_mmap, { 0, s.ringsSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, (uint64_t)-1, 0 }, r2, other, err);
        if (ok && r2 > (uint64_t)-4096) { ok = false; err = std::string("mmap in the target failed: ") + strerror((int)-(int64_t)r2); }
        if (ok) {
            s.code = r1; s.counters = r2; s.rings = r2 + countersLen;
            bool codeX = false, dataW = false;
            { std::ifstream f("/proc/" + std::to_string(pid) + "/maps"); std::string line;
              while (std::getline(f, line)) { unsigned long long a, b; char pr[8] = {0};
                if (sscanf(line.c_str(), "%llx-%llx %7s", &a, &b, pr) != 3) continue;
                if (s.code >= a && s.code < b) codeX = pr[0] == 'r' && pr[2] == 'x';
                if (s.rings >= a && s.rings < b) dataW = pr[0] == 'r' && pr[1] == 'w'; } }
            if (!codeX || !dataW) { ok = false; err = "the new regions do not have the expected protections (code r-x, data rw-)"; }
            s.imps.clear(); s.thunkAt.clear(); s.boundTo.clear();
            std::vector<uint8_t> blob(sel.size() * thunkStride, 0xCC);
            for (size_t k = 0; k < sel.size(); ++k) {
                Import im = imps[sel[k]]; im.idx = (uint32_t)k;
                size_t off = 0;
                auto th = calllog::Thunk((uint32_t)k, s.rings, s.stride, perThread, s.counters + 8 * k, off);
                memcpy(th.data() + off, &im.bound, 8);
                memcpy(blob.data() + k * thunkStride, th.data(), th.size());
                s.imps.push_back(im); s.thunkAt.push_back(s.code + k * thunkStride); s.boundTo.push_back(bound[sel[k]]);
            }
            if (ok) ok = livetgt::WriteForce(pid, s.code, blob.data(), blob.size());
            if (!ok) err = "cannot write the thunks into the target (/proc/<pid>/mem)";
        }
        size_t wrote = 0;
        if (ok) {
            // the IAT, last: every thread is stopped, so no call sees half a pointer
            for (size_t k = 0; k < sel.size(); ++k) {
                uint64_t cur = 0; livetgt::Read(pid, s.imps[k].iat, &cur, 8);
                if (cur != s.imps[k].bound) continue;            // changed under us: leave it
                if (livetgt::WriteForce(pid, s.imps[k].iat, &s.thunkAt[k], 8)) ++wrote;
            }
            if (!wrote) { ok = false; err = "no IAT slot could be written"; }
        }
        // Wine thread ids of the stopped threads (TEB from gs base; ClientId.UniqueThread at +0x48)
        for (auto& x : st) {
            uint64_t w = 0;
            if (x.gsBase && livetgt::Read(pid, x.gsBase + 0x48, &w, 8) == 8 && w && w < (1ull << 32)) s.threads[w] = { x.tid, ThreadName(pid, x.tid) };
        }
        s.tsc0 = __rdtsc(); s.ns0 = NowNs(); s.wall0 = (uint64_t)time(nullptr);
    }
    const double stopMs = (double)(NowNs() - tStop) / 1e6;
    ResumeAll(st);
    if (!ok) { fprintf(stderr, "calllog: %s (the IAT was not changed)\n", err.c_str()); return 2; }
    if (!SaveSession(s)) fprintf(stderr, "calllog: warning: cannot write %s\n", SessionPath(pid).c_str());
    printf("calllog: logging %zu imports of %s (%zu data/unbound and %zu filtered left alone); threads were stopped %.1f ms for the IAT writes\n",
           sel.size(), img->name.c_str(), skippedData, skippedUser, stopMs);
    printf("  %zu threads mapped to Wine thread ids; rings %u calls per thread at %s, thunks at %s\n", s.threads.size(), perThread, Hex(s.rings).c_str(), Hex(s.code).c_str());
    printf("  next: reverseme calllog %s show    (stop: reverseme calllog %s stop)\n", pos[0].c_str(), pos[0].c_str());
    return 0;
}

} // namespace live
#endif // _WIN32
