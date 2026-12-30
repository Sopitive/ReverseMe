// LiveSessionTest.cpp — hidden verb `reverseme __livetest <pid>`: drives the hook-session API
// (LiveSession.h) against tests/instrument_target/itarget.exe and prints PASS/FAIL lines plus
// the breakpoint round-trip time. Run by tests/live_session.sh; only meant for that target
// (it needs its exports: it_add, it_fact, it_work, g_round, g_go, ...). The compiler drops the
// calls to it_point / it_strlen (pure, result unused), so only the called functions are hooked.

#include "LiveSession.h"
#include "LiveLinux.h"
#include "LivePe.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <vector>

#include <signal.h>
#include <unistd.h>
#include <sys/wait.h>

namespace live {
namespace {

int g_fails = 0;
void Check(bool ok, const std::string& what, const std::string& detail = "") {
    printf("%s  %s%s%s\n", ok ? "PASS" : "FAIL", what.c_str(), detail.empty() ? "" : "  -- ", detail.c_str());
    fflush(stdout);
    if (!ok) ++g_fails;
}
double NowUs() {
    return std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

// The code sections of the PE file on disk: [va, va+n) must equal file[raw, raw+n).
struct CodeSec { uint32_t va = 0, raw = 0, n = 0; };
bool LoadCode(const std::string& path, std::vector<uint8_t>& file, std::vector<CodeSec>& secs) {
    FILE* f = fopen(path.c_str(), "rb");
    if (!f) return false;
    char b[65536]; size_t k;
    while ((k = fread(b, 1, sizeof b, f)) > 0) file.insert(file.end(), b, b + k);
    fclose(f);
    auto u16 = [&](size_t o) { uint16_t v = 0; if (o + 2 <= file.size()) memcpy(&v, &file[o], 2); return v; };
    auto u32 = [&](size_t o) { uint32_t v = 0; if (o + 4 <= file.size()) memcpy(&v, &file[o], 4); return v; };
    uint32_t pe = u32(0x3C);
    if (u32(pe) != 0x4550) return false;
    uint16_t nsec = u16(pe + 6), opt = u16(pe + 20);
    size_t tab = pe + 24 + opt;
    for (uint16_t i = 0; i < nsec; ++i) {
        size_t s = tab + 40ull * i;
        uint32_t vsize = u32(s + 8), va = u32(s + 12), rsize = u32(s + 16), raw = u32(s + 20), ch = u32(s + 36);
        if (ch & 0x20) secs.push_back({ va, raw, std::min(vsize, rsize) });
    }
    return !secs.empty();
}
// Bytes of the live code sections that differ from the file (raw reads: int3s count).
int CodeDiffs(int pid, uint64_t base, const std::vector<uint8_t>& file, const std::vector<CodeSec>& secs, std::string& first) {
    int d = 0;
    for (auto& s : secs) {
        std::vector<uint8_t> m(s.n);
        if (!ReadMemory(pid, base + s.va, m.data(), m.size())) { first = "unreadable"; return -1; }
        for (uint32_t i = 0; i < s.n; ++i) if (m[i] != file[s.raw + i]) {
            if (!d++) { char b[96]; snprintf(b, sizeof b, "first at rva 0x%x: %02x (file %02x)", s.va + i, m[i], file[s.raw + i]); first = b; }
        }
    }
    return d;
}

// The target's exports and loop control.
struct Target {
    int pid = 0;
    uint64_t base = 0;
    std::string path;
    std::map<std::string, uint64_t> sym;
    uint64_t operator[](const char* n) const { auto it = sym.find(n); return it == sym.end() ? 0 : it->second; }
};
bool FindTarget(Session& s, Target& t, std::string& err) {
    for (auto& m : s.modules()) {
        std::string ln = m.name; for (char& c : ln) c = (char)tolower((unsigned char)c);
        if (ln == "itarget.exe") { t.base = m.base; t.path = m.path; }
    }
    if (!t.base) { err = "itarget.exe is not mapped in pid " + std::to_string(t.pid); return false; }
    livepe::ReadFn rd = [&](uint64_t a, void* d, size_t n) { return s.readMemory(a, d, n); };
    for (auto& e : livepe::Exports(rd, t.base)) t.sym[e.name] = t.base + e.rva;
    for (const char* n : { "it_add", "it_scale", "it_point", "it_fact", "it_strlen", "it_store", "it_work", "it_mul3",
                           "g_round", "g_value", "g_last_add", "g_last_scale", "g_go", "g_pt", "g_marker" })
        if (!t.sym.count(n)) { err = std::string("export missing: ") + n; return false; }
    return true;
}
int64_t Get64(Session& s, uint64_t a) { int64_t v = 0; s.readMemory(a, &v, 8); return v; }
void Set64(Session& s, uint64_t a, int64_t v) { s.writeMemory(a, &v, 8); }

// Serve hits until g_round has advanced by `rounds` (or timeoutMs passes). false on timeout.
bool RunRounds(Session& s, const Target& t, int rounds, int timeoutMs = 10000) {
    int64_t start = Get64(s, t["g_round"]);
    double end = NowUs() + timeoutMs * 1000.0;
    while (NowUs() < end) {
        if (s.poll(20) < 0) return false;
        if (Get64(s, t["g_round"]) >= start + rounds) return true;
    }
    return false;
}
// Stop the target's loop (g_go = 0) and serve hits until none came for quietMs.
void Quiesce(Session& s, const Target& t, int quietMs = 300) {
    Set64(s, t["g_go"], 0);
    double last = NowUs();
    while (NowUs() - last < quietMs * 1000.0) { int n = s.poll(20); if (n < 0) return; if (n > 0) last = NowUs(); }
}
void Go(Session& s, const Target& t) { Set64(s, t["g_go"], 1); }

// 1. Entry / exit counts on the recursive it_fact and the two-thread it_work; the gap between
// consecutive it_fact hits (CONT out -> next EV in) is the breakpoint round trip.
void TestCounts(Session& s, const Target& t, std::vector<double>& rtt) {
    struct C { int enter = 0, exit = 0; std::set<uint64_t> tids; std::vector<uint64_t> rets; std::set<uint32_t> depths; } fact, work;
    double prevEnd = 0; uint64_t prevTid = 0;
    auto timed = [&](HookContext& c, C& k, bool isExit) {
        double now = NowUs();
        if (prevEnd && c.threadId() == prevTid && now - prevEnd < 5000) rtt.push_back(now - prevEnd);
        if (isExit) { ++k.exit; k.rets.push_back(c.returnValue()); } else { ++k.enter; k.depths.insert(c.depth()); }
        k.tids.insert(c.threadId());
        prevTid = c.threadId(); prevEnd = NowUs();
    };
    std::string err;
    bool a = s.addBreakpoint(t["it_fact"], [&](HookContext& c) { timed(c, fact, false); }, [&](HookContext& c) { timed(c, fact, true); }, err);
    bool b = a && s.addBreakpoint(t["it_work"], [&](HookContext& c) { ++work.enter; work.tids.insert(c.threadId()); },
                                  [&](HookContext& c) { ++work.exit; work.rets.push_back(c.returnValue()); }, err);
    Check(a && b, "add breakpoints on it_fact and it_work (entry + exit)", err);
    if (!a || !b) return;
    int64_t r0 = Get64(s, t["g_round"]);
    bool ran = RunRounds(s, t, 40);
    Quiesce(s, t);
    int64_t rounds = Get64(s, t["g_round"]) - r0;
    s.removeBreakpoint(t["it_fact"]); s.removeBreakpoint(t["it_work"]);
    Go(s, t);
    Check(ran, "40 rounds ran under the breakpoints", std::to_string(rounds) + " rounds");
    char d[200];
    snprintf(d, sizeof d, "enter %d exit %d over %lld rounds, depths %zu, threads %zu", fact.enter, fact.exit, (long long)rounds, fact.depths.size(), fact.tids.size());
    Check(fact.enter == fact.exit && fact.enter == 5 * rounds && fact.depths == std::set<uint32_t>{ 0, 1, 2, 3, 4 }, "it_fact(5): 5 enters + 5 exits per round, depths 0..4", d);
    bool seq = !fact.rets.empty() && fact.rets.size() % 5 == 0;
    for (size_t i = 0; seq && i < fact.rets.size(); ++i) seq = fact.rets[i] == std::vector<uint64_t>{ 1, 2, 6, 24, 120 }[i % 5];
    Check(seq, "it_fact exit return values run 1, 2, 6, 24, 120 (innermost first)");
    snprintf(d, sizeof d, "enter %d exit %d over %lld rounds, threads %zu", work.enter, work.exit, (long long)rounds, work.tids.size());
    Check(work.enter == work.exit && work.tids.size() == 2 && work.enter >= 2 * rounds - 2 && work.enter <= 2 * rounds + 2,
          "it_work: both worker threads, one call each per round, every enter has its exit", d);
    bool wr = !work.rets.empty();
    auto inRound = [&](int64_t r) { return r >= r0 - 1 && r <= r0 + rounds + 1; };
    for (uint64_t v : work.rets) wr = wr && (inRound((int64_t)v) || inRound((int64_t)v - 1000));
    Check(wr, "it_work exit return values are id*1000 + round");
}

// 2. Arguments read and changed, return values changed (integer and xmm0).
void TestArgsAndReturns(Session& s, const Target& t) {
    std::string err;
    // it_add(round, 7): b becomes 1000 on entry; the exit sees round + 1000.
    int hits = 0, okArgs = 0, okRet = 0; uint64_t lastA = 0;
    bool a = s.addBreakpoint(t["it_add"],
        [&](HookContext& c) { ++hits; lastA = c.arg(0); if (c.arg(1) == 7 && lastA == (uint64_t)Get64(s, t["g_round"]) + 1) ++okArgs; c.setArg(1, 1000); },
        [&](HookContext& c) { if (c.returnValue() == lastA + 1000) ++okRet; }, err);
    Check(a, "add it_add breakpoint", err);
    RunRounds(s, t, 5); Quiesce(s, t);
    int64_t la = Get64(s, t["g_last_add"]), gr = Get64(s, t["g_round"]);
    char d[160]; snprintf(d, sizeof d, "hits %d, args seen %d, exits %d, g_last_add %lld, round %lld", hits, okArgs, okRet, (long long)la, (long long)gr);
    Check(hits >= 5 && okArgs == hits, "entry reads it_add(round, 7) from rcx/rdx", d);
    Check(okRet == hits && la == gr + 1000, "changed argument b=1000 reaches the function (g_last_add = round + 1000)", d);
    s.removeBreakpoint(t["it_add"]);

    // Return value: it_add exit sets rax; it_scale(2.5, 4.0f) exit sets xmm0 = 3.25.
    int fargs = 0, fhits = 0;
    a = s.addBreakpoint(t["it_add"], nullptr, [&](HookContext& c) { c.setReturnValue(0x5151); }, err)
     && s.addBreakpoint(t["it_scale"],
        [&](HookContext& c) { ++fhits; if (BitsDouble(c.reg(Reg::Xmm0)) == 2.5 && BitsFloat(c.reg(Reg::Xmm1)) == 4.0f) ++fargs; },
        [&](HookContext& c) { if (BitsDouble(c.returnXmm0()) == 10.0) c.setReturnXmm0(DoubleBits(3.25)); }, err);
    Check(a, "add exit breakpoints on it_add / it_scale", err);
    Go(s, t); RunRounds(s, t, 5); Quiesce(s, t);
    snprintf(d, sizeof d, "g_last_add 0x%llx, g_last_scale %g, float args seen %d/%d", (unsigned long long)Get64(s, t["g_last_add"]),
             BitsDouble((uint64_t)Get64(s, t["g_last_scale"])), fargs, fhits);
    Check(Get64(s, t["g_last_add"]) == 0x5151, "changed integer return value reaches the caller", d);
    Check(fhits >= 5 && fargs == fhits, "entry reads float arguments it_scale(2.5 in xmm0, 4.0f in xmm1)", d);
    Check(BitsDouble((uint64_t)Get64(s, t["g_last_scale"])) == 3.25, "changed xmm0 return value reaches the caller (3.25)", d);
    s.removeBreakpoint(t["it_add"]); s.removeBreakpoint(t["it_scale"]);
    Go(s, t);
}

// 3. Memory read / write (data, and a code byte under a breakpoint) and calls.
void TestMemoryAndCalls(Session& s, const Target& t) {
    char mk[21] = {};
    Check(s.readMemory(t["g_marker"], mk, 20) && std::string(mk) == "RM-INSTR-MARKER-0123", "read g_marker", mk);
    int32_t x = 0, nx = 9;
    s.readMemory(t["g_pt"], &x, 4);
    Check(x == 3 && s.writeMemory(t["g_pt"], &nx, 4), "write g_pt.x = 9 (was 3)");

    // Code: with a breakpoint on it_store, a masked read shows the original byte, a raw read the
    // int3; rewriting that byte through the session keeps the int3.
    std::string err; int stores = 0;
    s.addBreakpoint(t["it_store"], [&](HookContext&) { ++stores; }, nullptr, err);
    uint8_t masked = 0, raw = 0, file0 = 0;
    s.readMemory(t["it_store"], &masked, 1); ReadMemory(t.pid, t["it_store"], &raw, 1);
    bool w = s.writeMemory(t["it_store"], &masked, 1);
    ReadMemory(t.pid, t["it_store"], &file0, 1);
    char d[160]; snprintf(d, sizeof d, "masked %02x raw %02x after-write raw %02x", masked, raw, file0);
    Check(masked != 0xCC && raw == 0xCC && w && file0 == 0xCC, "code byte under a breakpoint: masked read, raw int3, write keeps the int3", d);

    // Calls on the hooked thread (from inside a callback) and on the main thread (outside).
    CallResult mul, scale, pt; int inCb = 0;
    bool hs = s.addBreakpoint(t["it_add"], [&](HookContext& c) {
        if (inCb++) return;
        mul = c.callFunction(t["it_mul3"], { CallArg::i(3), CallArg::i(4), CallArg::i(5) });
        scale = c.callFunction(t["it_scale"], { CallArg::d(1.5), CallArg::f(2.0f) });
        pt = c.callFunction(t["it_point"], { CallArg::i(t["g_pt"]) });
    }, nullptr, err);
    Check(hs, "add it_add breakpoint (calls are made from its callback)", err);
    RunRounds(s, t, 3);
    Check(inCb > 0, "it_add callback ran", std::to_string(inCb) + " hit(s)");
    Check(mul.ok && mul.rax == 60, "call it_mul3(3, 4, 5) inside a callback = 60", mul.ok ? std::to_string(mul.rax) : mul.error);
    Check(scale.ok && scale.asDouble() == 3.0, "call it_scale(1.5, 2.0f) inside a callback = 3.0 (xmm0)", scale.ok ? std::to_string(scale.asDouble()) : scale.error);
    Check(pt.ok && pt.rax == 904, "call it_point(&g_pt) sees the written g_pt.x (9*100+4 = 904)", pt.ok ? std::to_string(pt.rax) : pt.error);
    s.removeBreakpoint(t["it_add"]);
    CallResult outside = s.callFunction(t["it_mul3"], { CallArg::i(2), CallArg::i(3), CallArg::i(7) });
    printf("INFO  call outside a callback (main thread): %s\n", outside.ok ? ("= " + std::to_string(outside.rax)).c_str() : ("refused: " + outside.error).c_str());
    Check(!outside.ok ? outside.error.find("inside Wine") != std::string::npos : outside.rax == 42,
          "call outside a callback: correct result, or refused because the main thread is inside Wine");
    s.writeMemory(t["g_pt"], &x, 4);                           // g_pt.x back to 3

    // 4. Removing a breakpoint from inside its own callback, mid-run; it_store keeps working.
    int after = stores;
    stores = 0;
    s.removeBreakpoint(t["it_store"]);
    int seen = 0;
    s.addBreakpoint(t["it_store"], [&](HookContext&) { if (++seen == 3) s.removeBreakpoint(t["it_store"]); }, nullptr, err);
    RunRounds(s, t, 8);
    int64_t gv = Get64(s, t["g_value"]), gr = Get64(s, t["g_round"]);
    snprintf(d, sizeof d, "hits %d (earlier %d); g_value %lld, round %lld", seen, after, (long long)gv, (long long)gr);
    Check(seen == 3 && (gv == gr * 3 || gv == (gr + 1) * 3), "breakpoint removed inside its 3rd hit: no more hits, it_store still right", d);
}

// 5. After kill -9 of the debugger agent the int3s stay (journal on disk); the next open
// restores them from the journal before anything else.
void TestKilledAgent(const Target& t, const std::vector<uint8_t>& file, const std::vector<CodeSec>& secs) {
    auto s = Session::create(); std::string err;
    if (!s->open(t.pid, err)) { Check(false, "open a second session", err); return; }
    int agent = AgentPid();
    std::string e1;
    Quiesce(*s, t);                                    // nothing runs into the int3s while no one serves them
    bool a = s->addBreakpoint(t["it_add"], [](HookContext&) {}, nullptr, err) && s->addBreakpoint(t["it_fact"], [](HookContext&) {}, nullptr, err);
    int before = CodeDiffs(t.pid, t.base, file, secs, e1);
    kill(agent, SIGKILL); waitpid(agent, nullptr, 0);
    usleep(100 * 1000);
    std::string jp = std::string(getenv("XDG_RUNTIME_DIR") ? getenv("XDG_RUNTIME_DIR") : "") + "/reverseme/patches-" + std::to_string(t.pid) + ".txt";
    bool journal = access(jp.c_str(), F_OK) == 0;
    int left = CodeDiffs(t.pid, t.base, file, secs, e1);
    char d[200]; snprintf(d, sizeof d, "agent %d killed; %d int3 byte(s) left in the code, journal %s", agent, left, journal ? "present" : "MISSING");
    Check(a && before == 2 && left == 2 && journal, "kill -9 of the agent leaves the int3s and their journal", d);

    auto s2 = Session::create();
    bool re = s2->open(t.pid, err);
    std::string e2; int after = CodeDiffs(t.pid, t.base, file, secs, e2);
    snprintf(d, sizeof d, "%d byte(s) differ after the next open%s%s", after, e2.empty() ? "" : ": ", e2.c_str());
    Check(re && after == 0 && access(jp.c_str(), F_OK) != 0, "the next open restores the bytes from the journal (code == file)", d);
    Go(*s2, t);
    int64_t r0 = Get64(*s2, t["g_round"]);
    usleep(400 * 1000);
    int64_t r1 = Get64(*s2, t["g_round"]);
    snprintf(d, sizeof d, "round %lld -> %lld", (long long)r0, (long long)r1);
    Check(r1 > r0, "the target runs on through the restored functions", d);
    s2->close();
    s->close();                                        // its agent is gone: nothing left to do
}

} // namespace

int LiveTestMain(int argc, char** argv) {
    if (argc < 2) { fprintf(stderr, "usage: __livetest <pid of tests/instrument_target/itarget.exe>\n"); return 2; }
    Target t; t.pid = atoi(argv[1]);
    auto s = Session::create(); std::string err;
    if (!s || !s->open(t.pid, err)) { fprintf(stderr, "open failed: %s\n", err.c_str()); return 2; }
    if (!FindTarget(*s, t, err)) { fprintf(stderr, "%s\n", err.c_str()); s->close(); return 2; }
    std::vector<uint8_t> file; std::vector<CodeSec> secs; std::string e;
    if (!LoadCode(t.path, file, secs)) { fprintf(stderr, "cannot read the code sections of %s\n", t.path.c_str()); s->close(); return 2; }
    Go(*s, t);
    int base = CodeDiffs(t.pid, t.base, file, secs, e);
    Check(base == 0, "code sections equal the file before any breakpoint", e);

    std::vector<double> rtt;
    TestCounts(*s, t, rtt);
    TestArgsAndReturns(*s, t);
    TestMemoryAndCalls(*s, t);
    s->close();
    e.clear(); int after = CodeDiffs(t.pid, t.base, file, secs, e);
    Check(after == 0, "after close the code sections equal the file", e);
    TestKilledAgent(t, file, secs);

    if (!rtt.empty()) {
        std::sort(rtt.begin(), rtt.end());
        auto q = [&](double f) { return rtt[std::min(rtt.size() - 1, (size_t)(f * rtt.size()))]; };
        printf("RTT   breakpoint round trip (CONT sent -> next hit received, same thread): n=%zu min %.1f us, median %.1f us, p90 %.1f us\n",
               rtt.size(), rtt.front(), q(0.5), q(0.9));
    }
    printf("%s  %d failure(s)\n", g_fails ? "FAILED" : "ALL PASSED", g_fails);
    return g_fails ? 1 : 0;
}

} // namespace live
