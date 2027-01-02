// strdec/Hidden.cpp -- picks the functions worth looking at, runs the three searches and removes what is stored plainly.
#include "strdec/Hidden.h"
#include "strdec/Emu.h"
#include <atomic>
#include <chrono>
#include <mutex>
#include <set>
#include <thread>
#include <unordered_set>

namespace strdec {
namespace {

using Clock = std::chrono::steady_clock;

struct Feat { std::vector<Range> loops; std::vector<std::pair<uint32_t, uint32_t>> calls; std::vector<uint32_t> tails; uint32_t insns = 0; bool constants = false, big = false; };

bool FrameAddr(const cs_x86_op& o) { return o.mem.index == X86_REG_INVALID && (o.mem.base == X86_REG_RSP || o.mem.base == X86_REG_RBP || o.mem.base == X86_REG_RIP || o.mem.base == X86_REG_INVALID); }

// Does this loop load data, change it and store it? Marks: 1 loaded, 2 changed, 4 changed by xor / rotate / not. Plain
// add and sub on 4- and 8-byte values are ordinary arithmetic, so they count only for byte, word and vector stores.
bool DecodeLoop(const std::vector<Ins>& v, size_t b, size_t e) {
    uint8_t g[16] = {}, x[32] = {}; std::map<int64_t, uint8_t> slot;
    auto flag = [&](const cs_x86_op& o) -> uint8_t {
        if (o.type == X86_OP_MEM) { if (FrameAddr(o) && o.mem.base != X86_REG_RIP) { auto it = slot.find(o.mem.disp); if (it != slot.end()) return it->second | 1; } return 1; }
        if (o.type != X86_OP_REG) return 0; int r = RegOf(o.reg).no; if (r >= 0) return g[r]; r = VecOf(o.reg); return r >= 0 ? x[r] : 0; };
    auto put = [&](const cs_x86_op& o, uint8_t f) { int r = RegOf(o.reg).no; if (r >= 0) { g[r] = f; return; } r = VecOf(o.reg); if (r >= 0) x[r] = f; };
    for (int pass = 0; pass < 2; ++pass) for (size_t i = b; i <= e; ++i) {
        const Ins& q = v[i]; if (q.id == X86_INS_CALL) { if ((g[1] | g[2] | g[8]) & 4) return true; g[0] = 2; for (int k : { 1, 2, 8, 9, 10, 11 }) g[k] = 0; continue; }   // append(c ^ key)
        if (q.id == X86_INS_STOSB && (g[0] & 2)) return true;
        if (q.id == X86_INS_LODSB) { g[0] = 1; continue; }
        if (q.n < 1) continue;
        const auto& d = q.op[0]; const auto& s = q.op[q.n - 1];
        bool strong = false, arith = false;
        switch (q.id) {
        case X86_INS_XOR: case X86_INS_PXOR: case X86_INS_XORPS: case X86_INS_XORPD: case X86_INS_VPXOR: case X86_INS_VXORPS: case X86_INS_ROL: case X86_INS_ROR: case X86_INS_NOT:
            if (q.n == 2 && d.type == X86_OP_REG && s.type == X86_OP_REG && d.reg == s.reg) { put(d, 0); continue; } strong = arith = true; break;
        case X86_INS_ADD: case X86_INS_SUB: case X86_INS_NEG: case X86_INS_INC: case X86_INS_DEC: case X86_INS_IMUL: case X86_INS_SHL: case X86_INS_SHR: case X86_INS_SAR: case X86_INS_OR: case X86_INS_AND: case X86_INS_LEA:
        case X86_INS_PADDB: case X86_INS_PSUBB: case X86_INS_PADDW: case X86_INS_PSUBW: case X86_INS_PADDD: case X86_INS_VPADDB: case X86_INS_VPSUBB: case X86_INS_PSLLW: case X86_INS_PSRLW: case X86_INS_PANDN: case X86_INS_PSHUFB: arith = true; break;
        default: break;
        }
        if (q.id == X86_INS_LEA) { uint8_t f = 0; for (unsigned r : { (unsigned)q.op[1].mem.base, (unsigned)q.op[1].mem.index }) { int n = RegOf(r).no; if (n >= 0) f |= g[n]; } put(d, f ? f | 2 : 0); continue; }
        if (d.type == X86_OP_MEM) {
            if (!(d.access & CS_AC_WRITE) || q.id == X86_INS_CMP || q.id == X86_INS_TEST) continue;
            uint8_t f = arith ? (strong ? 7 : 3) : flag(s);
            if (FrameAddr(d) && d.mem.base != X86_REG_RIP) { slot[d.mem.disp] = arith && d.size >= 4 && !strong ? (uint8_t)(1 | (flag(s) & 4)) : f; continue; }
            if (d.mem.base == X86_REG_RIP) continue;
            bool small = d.size <= 2 || d.size >= 16;
            if ((f & 4) || ((f & 2) && small)) return true;
            continue;
        }
        if (d.type != X86_OP_REG || q.id == X86_INS_CMP || q.id == X86_INS_TEST || q.id == X86_INS_PUSH) continue;
        uint8_t f = flag(s); if (arith) { f |= flag(d); if (q.n > 2) f |= flag(q.op[1]); if (f) f |= strong ? 6 : 2; } else if (q.n > 2) f |= flag(q.op[1]);
        else if (VecOf(d.reg) >= 0 && q.id != X86_INS_MOVAPS && q.id != X86_INS_MOVUPS && q.id != X86_INS_MOVDQA && q.id != X86_INS_MOVDQU && q.id != X86_INS_MOVD && q.id != X86_INS_MOVQ) f |= flag(d);   // unpack, pack
        put(d, f);
    }
    return false;
}

Feat Look(const Program& P, const Func& f, const std::vector<Ins>& v) {
    Feat r; r.insns = (uint32_t)v.size(); size_t score = 0, small = 0; bool mixes = false, wideStore = false;
    auto inside = [&](uint32_t t) { for (auto& p : f.parts) if (t >= p.b && t < p.e) return true; return false; };
    uint32_t ptr[16] = {};      // register -> the function whose address it was just given, for `call reg`
    auto code = [&](const Ins& q, const cs_x86_op& o) -> uint32_t { if (o.type != X86_OP_MEM || o.mem.base != X86_REG_RIP || o.size != 8) return 0; uint64_t a = P.u64((uint64_t)q.end() + (uint64_t)o.mem.disp); return P.inImage(a) && P.exec(a - P.base) ? (uint32_t)(a - P.base) : 0; };
    for (size_t i = 0; i < v.size(); ++i) {
        const Ins& x = v[i];
        if (x.id == X86_INS_CALL && !x.target && x.n == 1) { Reg g = RegOf(x.op[0].type == X86_OP_REG ? (unsigned)x.op[0].reg : 0); uint32_t t = g.no >= 0 ? ptr[g.no] : code(x, x.op[0]); if (t) r.calls.push_back({ x.rva, t }); }
        if (x.id == X86_INS_CALL) for (int k : { 0, 1, 2, 8, 9, 10, 11 }) ptr[k] = 0;
        for (int k = 0; k < 16; ++k) if (x.gprW >> k & 1) ptr[k] = 0;
        if (x.n == 2 && x.op[0].type == X86_OP_REG) { Reg g = RegOf(x.op[0].reg); if (g.no >= 0 && g.w == 8) { if (x.id == X86_INS_MOV) ptr[g.no] = code(x, x.op[1]); else if (x.id == X86_INS_LEA && x.op[1].mem.base == X86_REG_RIP) { uint64_t t = (uint64_t)x.end() + (uint64_t)x.op[1].mem.disp; if (P.exec(t)) ptr[g.no] = (uint32_t)t; } } }
        if (x.target) {
            if (x.id == X86_INS_CALL) { r.calls.push_back({ x.rva, x.target }); continue; }
            if (!inside(x.target)) { if (x.id == X86_INS_JMP) { r.tails.push_back(x.target); r.calls.push_back({ x.rva, x.target }); } continue; }
            if (x.target <= x.rva && r.loops.size() < 24) {
                auto it = std::lower_bound(v.begin(), v.begin() + i + 1, x.target, [](const Ins& a, uint32_t t) { return a.rva < t; });
                size_t b = (size_t)(it - v.begin()); if (i - b <= 600 && it->rva == x.target && DecodeLoop(v, b, i)) r.loops.push_back({ x.target, x.end() });
            }
            continue;
        }
        if (x.n != 2 || x.id == X86_INS_CMP || x.id == X86_INS_TEST) continue;
        const auto& d = x.op[0]; const auto& s = x.op[1];
        // an unrolled decoder: constant vectors combined and stored, no loop left
        if ((x.id == X86_INS_PXOR || x.id == X86_INS_XORPS || x.id == X86_INS_PADDB || x.id == X86_INS_PSUBB || x.id == X86_INS_PADDW || x.id == X86_INS_PSUBW) && !(s.type == X86_OP_REG && s.reg == d.reg)) mixes = true;
        if (d.type == X86_OP_MEM && d.size >= 8 && s.type == X86_OP_REG && VecOf(s.reg) >= 0) wideStore = true;
        if (s.type == X86_OP_IMM && (x.id == X86_INS_MOV || x.id == X86_INS_MOVABS)) {
            int w = d.size, pr = 0; for (int k = 0; k < w && k < 8; ++k) pr += Printable((uint8_t)((uint64_t)s.imm >> (k * 8)));
            if (d.type == X86_OP_MEM || pr >= 2) score += pr; else small += pr;
        } else if (d.type == X86_OP_MEM && (d.size <= 2 || d.size >= 16) && d.mem.index == X86_REG_INVALID) ++small;
        if (s.type == X86_OP_MEM && s.mem.base == X86_REG_RIP && VecOf(d.type == X86_OP_REG ? (unsigned)d.reg : 0) >= 0 && s.size >= 8) {
            uint64_t a = (uint64_t)x.end() + (uint64_t)s.mem.disp; int pr = 0; if (P.has(a, s.size)) for (int k = 0; k < s.size; ++k) pr += Printable(P.img[a + k]); if (pr >= 4) score += pr;
        }
    }
    r.constants = score >= 4 || small >= 4 || (mixes && wideStore); return r;
}

// The branches to take from the first instruction to `to`, by the shortest way.
bool PathTo(const std::vector<Ins>& v, uint32_t to, std::unordered_map<uint32_t, uint32_t>& force) {
    force.clear(); if (v.empty()) return false;
    auto at = [&](uint32_t r) { auto it = std::lower_bound(v.begin(), v.end(), r, [](const Ins& a, uint32_t t) { return a.rva < t; }); return it != v.end() && it->rva == r ? (int)(it - v.begin()) : -1; };
    int goal = at(to); if (goal < 0) return false;
    std::vector<int> from(v.size(), -1), q{ 0 }; from[0] = 0;
    for (size_t h = 0; h < q.size() && from[goal] < 0; ++h) {
        int i = q[h]; const Ins& x = v[i]; auto go = [&](int t) { if (t >= 0 && from[t] < 0) { from[t] = i; q.push_back(t); } };
        if (x.target && x.id != X86_INS_CALL) go(at(x.target));
        if (!EndsFlow(x.id)) go(at(x.end()));
    }
    if (from[goal] < 0) return false;
    for (int i = goal; i != 0; i = from[i]) { const Ins& x = v[from[i]]; if (IsJcc(x.id)) force[x.rva] = v[i].rva; }
    return true;
}

template <class F> void Parallel(size_t n, int jobs, F f) {
    std::atomic<size_t> next{ 0 }; auto work = [&](int t) { for (size_t i; (i = next++) < n;) f(t, i); };
    std::vector<std::thread> th; for (int t = 1; t < jobs; ++t) th.emplace_back(work, t);
    work(0); for (auto& t : th) t.join();
}

char Low(char c) { return c >= 'A' && c <= 'Z' ? (char)(c | 32) : c; }
std::string LowStr(std::string s) { for (auto& c : s) c = Low(c); return s; }

// The data sections as text: as they are, and the low bytes of UTF-16 at both alignments. Everything else is 0.
std::vector<std::string> PlainViews(const Program& P) {
    std::vector<std::string> v;
    for (auto& s : P.secs) {
        if ((s.ch & 0x20000000u) || s.raw >= P.file.size()) continue;
        size_t n = std::min<size_t>(s.rawsize, P.file.size() - s.raw); const uint8_t* p = &P.file[s.raw];
        std::string a(n, 0); for (size_t i = 0; i < n; ++i) if (Printable(p[i])) a[i] = Low((char)p[i]);
        for (int k = 0; k < 2; ++k) { std::string w; w.reserve(n / 2); for (size_t i = k; i + 1 < n; i += 2) w += p[i + 1] ? 0 : a[i]; v.push_back(std::move(w)); }
        v.push_back(std::move(a));
    }
    return v;
}
void MarkPlain(const std::vector<std::string>& views, std::vector<Hidden>& out) {
    std::unordered_map<uint32_t, std::vector<size_t>> by; std::vector<std::string> low(out.size()); std::vector<uint8_t> pre(65536, 0);
    auto key = [](const char* p) { uint32_t k; memcpy(&k, p, 4); return k; };
    for (size_t i = 0; i < out.size(); ++i) { low[i] = LowStr(out[i].text); if (low[i].size() < 4) continue; uint32_t k = key(low[i].data()); by[k].push_back(i); pre[k & 0xFFFF] = 1; }
    for (auto& b : views) for (size_t o = 0; o + 4 <= b.size(); ++o) {
        uint32_t k = key(&b[o]); if (!pre[k & 0xFFFF]) continue; auto it = by.find(k); if (it == by.end()) continue;
        for (size_t i : it->second) { auto& t = low[i]; if (out[i].plain || t.size() > b.size() - o || b.compare(o, t.size(), t)) continue;
            bool whole = (o == 0 || !b[o - 1]) && (o + t.size() == b.size() || !b[o + t.size()]);
            if (whole || t.size() >= 8) out[i].plain = true; else out[i].inner = true; }
    }
}

struct Worker { std::unique_ptr<Dec> dec; std::unique_ptr<Interp> in; std::unique_ptr<Emu> emu; std::vector<Ins> ins; };

} // namespace

const char* KindName(Hidden::Kind k) { return k == Hidden::Stack ? "stack" : k == Hidden::Loop ? "loop" : "decoder"; }
const char* ConfidenceName(int c) { return ConfName(c); }

bool FindHidden(const std::string& path, const Options& o, std::vector<Hidden>& out, Stats& st, uint64_t& base, std::string& err) {
    const auto t0 = Clock::now(); auto spent = [&] { return std::chrono::duration<double>(Clock::now() - t0).count(); };
    Program P; if (!P.load(path)) { err = P.err; return false; }
    base = P.base; const size_t minLen = std::max<size_t>(o.minLen, 4);
    int hw = (int)std::thread::hardware_concurrency(), jobs = o.jobs > 0 ? std::min(o.jobs, 64) : std::clamp(hw / 2, 1, 8);
    std::vector<Worker> W(jobs); for (auto& w : W) { w.dec = std::make_unique<Dec>(); if (!w.dec->in) { err = "the disassembler could not be started"; return false; } w.in = std::make_unique<Interp>(P, minLen); }

    // ---- functions and what each looks like
    std::vector<Feat> F; std::unordered_map<uint32_t, Feat> done; size_t before = P.fns.size();
    for (int round = 0; round < 4; ++round) {
        std::vector<size_t> todo; for (size_t i = 0; i < P.fns.size(); ++i) if (!done.count(P.fns[i].rva)) todo.push_back(i);
        std::vector<Feat> got(todo.size());
        Parallel(todo.size(), jobs, [&](int t, size_t k) { auto& w = W[t]; const Func& f = P.fns[todo[k]]; bool full = P.decode(*w.dec, f, w.ins, 120000); got[k] = Look(P, f, w.ins); got[k].big = !full; });
        std::vector<uint32_t> targets;
        for (size_t k = 0; k < todo.size(); ++k) { for (auto& c : got[k].calls) if (P.indexOf(c.second) < 0) targets.push_back(c.second); done.emplace(P.fns[todo[k]].rva, std::move(got[k])); }
        if (!P.addLeaves(*W[0].dec, targets)) break;
    }
    for (auto& f : P.fns) { auto it = done.find(f.rva); F.push_back(it != done.end() ? std::move(it->second) : Feat{}); }
    done.clear(); const size_t N = P.fns.size(); st.functions = N; st.leaves = N - before;
    std::vector<std::vector<Hidden>> res(N); std::mutex mu;
    auto placeOf = [&](uint64_t va) { char b[48]; if (P.inImage(va)) { snprintf(b, sizeof b, "global 0x%llX", (unsigned long long)va); return std::string(b); } return std::string(va >= 0x7E0000000000ull && va < 0x7E0000400000ull ? "stack" : "pointer"); };

    // ---- stack: no emulator
    std::atomic<size_t> scanned{ 0 }, noConst{ 0 }, tooBig{ 0 };
    Parallel(N, jobs, [&](int t, size_t i) {
        if (F[i].big) { ++tooBig; return; } if (!F[i].constants) { ++noConst; return; }
        auto& in = *W[t].in; in.wantCall = nullptr; in.run(*W[t].dec, P.fns[i]); ++scanned;
        for (auto& b : in.built) { Hidden h; h.kind = Hidden::Stack; h.wide = b.run.wide; h.conf = b.run.conf; h.text = b.run.text; h.fn = P.fns[i].rva; h.at = b.first; h.place = b.sym == kStackSym ? "stack" : b.sym ? "pointer" : placeOf(b.off); res[i].push_back(std::move(h)); }
    });
    st.scanned = scanned; st.noConstants = noConst; st.tooBig = tooBig;

    auto views = PlainViews(P); std::unordered_set<std::string> whole;
    for (auto& v : views) for (size_t i = 0; i < v.size();) { if (!v[i]) { ++i; continue; } size_t j = i; while (j < v.size() && v[j]) ++j; if (j - i >= 4 && j - i <= 512) whole.insert(v.substr(i, j - i)); i = j; }
    auto isPlain = [&](const std::string& s) { return whole.count(LowStr(s)) != 0; };

    Uc uc; st.emulator = !o.noEmu && uc.load(o.unicorn);
    std::atomic<size_t> copied{ 0 }, unstable{ 0 }, badInsn{ 0 }, budget{ 0 };
    // Run twice with different invented values; only text that both runs agree on is kept.
    auto confirmed = [&](Emu& e, Job j, Outcome& a) {
        j.seed = 0; if (!e.run(j, a)) return false; copied += a.copies;
        if (a.end == End::BadInsn) ++badInsn; else if (a.end == End::Budget) ++budget;
        a.found.erase(std::remove_if(a.found.begin(), a.found.end(), [&](const Found& f) { return isPlain(f.run.text); }), a.found.end());
        if (a.found.empty()) return true;
        Outcome b; j.seed = 1; if (!e.run(j, b)) { a.found.clear(); return true; }
        std::vector<Found> keep;
        for (auto& f : a.found) { bool ok = false; for (auto& g : b.found) if (g.run.text == f.run.text && g.run.wide == f.run.wide) { f.run.conf = std::min(f.run.conf, g.run.conf); ok = true; break; } if (ok) keep.push_back(std::move(f)); else ++unstable; }
        a.found.swap(keep); return true;
    };

    // ---- loop: functions with a decode loop, small ones first
    std::vector<size_t> loops; for (size_t i = 0; i < N; ++i) if (!F[i].loops.empty()) loops.push_back(i);
    st.withLoop = loops.size(); std::stable_sort(loops.begin(), loops.end(), [&](size_t a, size_t b) { return F[a].insns < F[b].insns; });
    std::atomic<size_t> loopRun{ 0 }, loopBig{ 0 }, loopTime{ 0 };
    if (st.emulator) Parallel(loops.size(), jobs, [&](int t, size_t k) {
        size_t i = loops[k]; auto& w = W[t]; if (F[i].insns > 20000 || F[i].big) { ++loopBig; return; } if (spent() > o.seconds * 0.6) { ++loopTime; return; }
        if (!w.emu) w.emu = std::make_unique<Emu>(P, uc, minLen);
        ++loopRun; Job j; j.start = P.fns[i].rva; j.loops = &F[i].loops; j.skipLongCalls = true; Outcome a; std::vector<Hidden>& R = res[i];
        auto take = [&] { for (auto& f : a.found) { if (f.inCallee) continue;      // a callee's work is found at its call sites
                Hidden h; h.kind = f.inLoop ? Hidden::Loop : Hidden::Stack; h.wide = f.run.wide; h.conf = f.run.conf; h.text = f.run.text; h.fn = P.fns[i].rva; h.at = f.inLoop ? f.last : f.first; h.place = placeOf(f.va); R.push_back(std::move(h)); } };
        if (!confirmed(*w.emu, j, a)) return; auto seen = a.loopsSeen; take();
        if (seen.size() >= F[i].loops.size()) return;
        // a loop behind a condition that did not hold: go there by the shortest way
        P.decode(*w.dec, P.fns[i], w.ins, 120000); std::unordered_map<uint32_t, uint32_t> force; int tries = 0;
        for (auto& l : F[i].loops) { if (seen.count(l.b) || tries >= 6) continue; if (!PathTo(w.ins, l.b, force)) continue; ++tries; Job q = j; q.force = &force; q.forceEnd = l.b; q.budget = 100000; if (confirmed(*w.emu, q, a)) { take(); seen.insert(a.loopsSeen.begin(), a.loopsSeen.end()); } }
    });
    st.loopRun = loopRun; st.loopTooBig = loopBig; st.loopTime = loopTime;

    // ---- decoder: functions with a decode loop that somebody calls; then small functions that only pass arguments on
    std::unordered_map<uint32_t, std::vector<std::pair<uint32_t, uint32_t>>> callers;      // target -> (caller index, site)
    for (size_t i = 0; i < N; ++i) for (auto& c : F[i].calls) { int t = P.indexOf(c.second); if (t >= 0 && (size_t)t != i) callers[c.second].push_back({ (uint32_t)i, c.first }); }
    std::vector<size_t> cand; std::set<size_t> tried; for (size_t i : loops) if (F[i].insns <= 5000 && !F[i].big && callers.count(P.fns[i].rva)) { cand.push_back(i); tried.insert(i); }
    std::atomic<size_t> sites{ 0 }, sitesRun{ 0 }, sitesNoArgs{ 0 }, sitesCapped{ 0 }, noText{ 0 }, good{ 0 }, decTime{ 0 };
    if (st.emulator) for (int round = 0; round < 3 && !cand.empty(); ++round) {
        st.decoders += cand.size(); std::set<size_t> wrappers, proven;
        Parallel(cand.size(), jobs, [&](int t, size_t k) {
            const size_t di = cand[k]; const uint32_t D = P.fns[di].rva; auto& w = W[t]; if (spent() > o.seconds) { ++decTime; return; }
            if (!w.emu) w.emu = std::make_unique<Emu>(P, uc, minLen);
            const auto& all = callers.at(D); sites += all.size(); const size_t kCap = 5000, n = std::min(all.size(), kCap); sitesCapped += all.size() - n;
            std::vector<std::pair<size_t, Hidden>> mine; size_t ran = 0, texts = 0; std::vector<char> used(n, 0); std::vector<size_t> again;
            auto batch = [&](const std::vector<size_t>& pickd) {
                std::map<uint32_t, std::set<uint32_t>> by; for (size_t q : pickd) { used[q] = 1; by[all[q].first].insert(all[q].second); }
                for (auto& [c, want] : by) {
                    if (spent() > o.seconds) { ++decTime; return; } if (F[c].big) continue;
                    auto& in = *w.in; in.wantCall = [&, &want = want](uint32_t s, uint32_t) { return want.count(s) != 0; }; in.run(*w.dec, P.fns[c]); in.wantCall = nullptr; sitesCapped += in.overLimit;
                    for (auto& cs : in.calls) {
                        bool any = false; for (int r : { 1, 2, 8, 9 }) any |= cs.r[r].full() || cs.r[r].sym == kStackSym;
                        size_t had = texts;
                        if (!any) ++sitesNoArgs;
                        else { ++ran; Job j; j.start = D; j.call = &cs; j.budget = 400000; Outcome a; if (confirmed(*w.emu, j, a)) {
                            bool hit = false; for (auto& f : a.found) { Hidden h; h.kind = Hidden::Decoder; h.wide = f.run.wide; h.conf = f.run.conf; h.text = f.run.text; h.fn = P.fns[c].rva; h.at = cs.site; h.decoder = D; h.place = placeOf(f.va); hit |= h.conf >= kMedium; mine.push_back({ c, std::move(h) }); } texts += hit; } }
                        if (texts == had && F[c].insns <= 200 && callers.count(P.fns[c].rva)) again.push_back(c);
                    }
                }
            };
            std::vector<size_t> first; const size_t kSample = 12; for (size_t q = 0; q < std::min(n, kSample); ++q) first.push_back(q * n / std::min(n, kSample));
            batch(first);
            if (!texts) { ++noText; sitesRun += ran; std::lock_guard<std::mutex> l(mu); wrappers.insert(again.begin(), again.end()); for (auto& m : mine) res[di].push_back(std::move(m.second)); return; }
            std::vector<size_t> rest; for (size_t q = 0; q < n; ++q) if (!used[q]) rest.push_back(q);
            batch(rest); ++good; sitesRun += ran;
            bool sure = texts >= 3 && texts * 10 >= ran * 6;      // a proven decoder: its other results gain a step
            std::lock_guard<std::mutex> l(mu); proven.insert(di); wrappers.insert(again.begin(), again.end());
            for (auto& m : mine) { if (sure && m.second.conf < kHigh) ++m.second.conf; res[di].push_back(std::move(m.second)); }
        });
        // Arguments that only exist while the caller runs (a loop over a table of texts): run the callers of proven decoders.
        std::vector<std::pair<size_t, std::map<uint32_t, uint32_t>>> whole2; { std::map<size_t, std::map<uint32_t, uint32_t>> m; for (size_t d : proven) for (auto& c : callers.at(P.fns[d].rva)) if (F[c.first].insns <= 20000 && !F[c.first].big) m[c.first][c.second] = P.fns[d].rva; whole2.assign(m.begin(), m.end()); proven.clear(); }
        Parallel(whole2.size(), jobs, [&](int t, size_t k) {
            auto& w = W[t]; if (spent() > o.seconds) { ++decTime; return; } if (!w.emu) w.emu = std::make_unique<Emu>(P, uc, minLen);
            size_t i = whole2[k].first; Job j; j.start = P.fns[i].rva; j.skipLongCalls = true; j.budget = 400000; Outcome a; if (!confirmed(*w.emu, j, a)) return;
            for (auto& f : a.found) { auto it = whole2[k].second.find(f.first); if (!f.inCallee || it == whole2[k].second.end()) continue;
                Hidden h; h.kind = Hidden::Decoder; h.wide = f.run.wide; h.conf = f.run.conf; h.text = f.run.text; h.fn = P.fns[i].rva; h.at = f.first; h.decoder = it->second; h.place = placeOf(f.va); res[i].push_back(std::move(h)); }
        });
        cand.clear(); for (size_t i : wrappers) if (tried.insert(i).second) cand.push_back(i);
    }
    st.sites = sites; st.sitesRun = sitesRun; st.sitesNoArgs = sitesNoArgs; st.sitesCapped = sitesCapped; st.decodersNoText = noText; st.decodersGood = good; st.decoderTime = decTime;
    st.copied = copied; st.unstable = unstable; st.badInsn = badInsn; st.budget = budget;

    // ---- one row per text and function; a loop's own text is not repeated at every caller
    std::vector<Hidden> v; for (auto& r : res) for (auto& h : r) v.push_back(std::move(h));
    std::stable_sort(v.begin(), v.end(), [](const Hidden& a, const Hidden& b) { return a.kind != b.kind ? a.kind < b.kind : a.conf > b.conf; });
    std::set<std::pair<uint32_t, std::string>> inFn; std::set<std::pair<uint32_t, std::string>> atSite; out.clear();
    // text caught while it was still being written, or a piece of it handed on: only the whole is kept
    { std::map<std::pair<uint32_t, uint32_t>, std::vector<std::string>> by; auto key = [](const Hidden& h) { return std::make_pair(h.fn, h.kind == Hidden::Decoder ? h.at : 0u); };
      for (auto& h : v) if (h.kind != Hidden::Stack) { auto& l = by[key(h)]; if (l.size() < 2000) l.push_back((h.wide ? "w" : "a") + h.text); }
      v.erase(std::remove_if(v.begin(), v.end(), [&](const Hidden& h) { if (h.kind == Hidden::Stack) return false; for (auto& l : by[key(h)]) { size_t n = h.text.size(); if ((l[0] == 'w') == h.wide && l.size() - 1 > n && (!l.compare(1, n, h.text) || !l.compare(l.size() - n, n, h.text))) return true; } return false; }), v.end()); }
    for (auto& h : v) {
        std::string k = (h.wide ? "w" : "a") + h.text;
        if (h.kind == Hidden::Decoder) { if (inFn.count({ h.fn, k }) || inFn.count({ h.decoder, k }) || !atSite.insert({ h.at, k }).second) continue; }
        else if (!inFn.insert({ h.fn, k }).second) continue;
        if (out.size() >= 200000) { st.truncated = true; break; }
        out.push_back(std::move(h));
    }
    MarkPlain(views, out);
    for (auto& h : out) if (h.inner) h.conf = std::min<int>(h.conf, h.kind == Hidden::Stack ? kMedium : kLow);      // a short piece of a plain string: it may be cut out of that
    std::stable_sort(out.begin(), out.end(), [](const Hidden& a, const Hidden& b) { return a.at < b.at; });
    st.seconds = spent(); return true;
}

} // namespace strdec
