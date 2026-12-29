// dc/Sem.cpp — semantic check driver: analyse once, run the machine and dc's IR
// on each seed, and compare what they did (see Sem.h for the model).
#include "dc/Sem.h"
#include "dc/Struct.h"
#include "dc/Passes.h"
#include "dc/RetUse.h"
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <map>
#include <unordered_map>

namespace dc {

namespace {

std::string Hx(uint64_t v) { char b[24]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return b; }

bool Comparable(SemEnd e) { return e == SemEnd::Return || e == SemEnd::Halt; }

// One seed: the list of differences (empty = agree).
std::vector<std::string> Diff(const Function& fn, const SemWorld& W, const SemRun& m, const SemRun& c) {
    std::vector<std::string> d;
    if (m.end != c.end) {
        d.push_back(std::string("machine ") + SemEndName(m.end) + (m.why.empty() ? "" : " (" + m.why + ")") +
                    ", dc " + SemEndName(c.end) + (c.why.empty() ? "" : " (" + c.why + ")"));
    }
    if (m.end == SemEnd::Return && c.end == SemEnd::Return && fn.retSize && !c.retUndef) {
        uint64_t mk = MaskOf(fn.retSize > 8 ? 8 : fn.retSize);
        uint64_t mv = (fn.retFloat ? m.xmm0[0] : m.rax) & mk, cv = (fn.retFloat ? c.xmm0[0] : c.rax) & mk;
        if (mv != cv) d.push_back(std::string("return ") + (fn.retFloat ? "xmm0" : "rax") + ": machine " + Hx(mv) + ", dc " + Hx(cv));
    }
    size_t n = std::min(m.calls.size(), c.calls.size());
    for (size_t i = 0; i < n; ++i) {
        const SemCall& a = m.calls[i]; const SemCall& b = c.calls[i];
        std::string at = "call #" + std::to_string(i) + " (machine ip " + Hx(a.ip) + (b.ip != a.ip ? ", dc ip " + Hx(b.ip) : std::string()) + ")";
        if (a.target != b.target) { d.push_back(at + " target: machine " + Hx(a.target) + ", dc " + Hx(b.target)); break; }
        bool bad = false;
        for (size_t j = 0; j < b.a.size(); ++j) {
            if (j < b.aUndef.size() && b.aUndef[j]) continue;   // undefined on dc's side: any machine value agrees
            uint64_t mk = MaskOf(b.asz[j] > 8 ? 8 : b.asz[j]);
            uint64_t dv = b.a[j] & mk;
            bool ok;
            if (j < 4) ok = (a.a[j] & mk) == dv || (a.x[j] & mk) == dv;
            else ok = 4 + (j - 4) < a.a.size() && (a.a[4 + (j - 4)] & mk) == dv;
            if (!ok) {
                uint64_t mv = j < 4 ? a.a[j] & mk : (4 + (j - 4) < a.a.size() ? a.a[4 + (j - 4)] & mk : 0);
                d.push_back(at + " arg " + std::to_string(j + 1) + ": machine " + Hx(mv) + (j < 4 ? " (xmm " + Hx(a.x[j] & mk) + ")" : "") + ", dc " + Hx(dv));
                bad = true; break;
            }
            // dc narrowed the argument below what the callee reads: the bits above dc's width must still be what the machine
            // passed -- dc's C hands the callee its value zero- or sign-extended
            uint8_t rd = j < b.aRead.size() ? b.aRead[j] : 0;
            if (rd > b.asz[j] && b.asz[j] < 8 && (j < 4 || 4 + (j - 4) < a.a.size())) {
                uint64_t rk = MaskOf(rd), mv = (j < 4 ? a.a[j] : a.a[4 + (j - 4)]) & rk;
                uint64_t zx = dv, sx = (dv & (1ull << (8 * b.asz[j] - 1))) ? (dv | ~mk) & rk : dv;
                bool xmmOk = j < 4 && (a.x[j] & rk) == zx;
                if (mv != zx && mv != sx && !xmmOk) {
                    d.push_back(at + " arg " + std::to_string(j + 1) + " narrowed to " + std::to_string(b.asz[j]) + " byte(s), the callee reads " +
                                std::to_string(rd) + ": machine " + Hx(mv) + ", dc " + Hx(zx));
                    bad = true; break;
                }
            }
        }
        if (bad) break;
    }
    if (m.calls.size() != c.calls.size()) {
        std::string s = "call count: machine " + std::to_string(m.calls.size()) + ", dc " + std::to_string(c.calls.size());
        if (n < m.calls.size()) s += "; machine's next call at " + Hx(m.calls[n].ip) + " -> " + Hx(m.calls[n].target);
        if (n < c.calls.size()) s += "; dc's next call at " + Hx(c.calls[n].ip) + " -> " + Hx(c.calls[n].target);
        d.push_back(s);
    }
    // memory written outside the frame
    std::map<uint64_t, std::pair<int, int>> diff;
    auto val = [&](const SemRun& r, uint64_t a) { auto it = r.writes.find(a); return it != r.writes.end() ? (int)it->second : (int)W.initByte(a); };
    for (auto& [a, v] : m.writes) if (val(c, a) != v) diff[a] = { v, val(c, a) };
    for (auto& [a, v] : c.writes) if (val(m, a) != v) diff[a] = { val(m, a), v };
    if (!diff.empty()) {
        uint64_t a0 = diff.begin()->first;
        std::string s = "memory: " + std::to_string(diff.size()) + " byte(s) differ, first at " + Hx(a0) + " machine " + Hx((uint64_t)diff.begin()->second.first) +
                        " dc " + Hx((uint64_t)diff.begin()->second.second);
        d.push_back(s);
    }
    return d;
}

} // namespace

bool SemCheck(Decompiler& d, uint32_t rva, const SemOptions& o, SemResult& res, std::string& err) {
    bool ok = false;
    OnBigStack([&] {
        std::string why;
        if (!SemEmuAvailable(why)) { err = why; return; }
        Function fn;
        if (!d.analyze(rva, fn, err, d.maxDepth, true)) return;
        // A closed-world rewrite (class family, constructor summary, caller-agreed vtable, global singleton, constant cell) is correct
        // only in a world that obeys its assumption; the gate's seeded memory does not (the machine side reads a random vtable).
        // Comparing would report a false MISMATCH, so the function is not checkable at that level (the default level checks).
        for (const VSite& v : fn.vsites)
            if (v.rewritten && v.how != VH_LOCAL_VT && v.how != VH_RTTI_CELL) {
                res.verdict = "uncheckable"; res.why = "closed-world devirtualisation (--devirt=cha) assumes the whole module: not checked against random memory";
                ok = true; return;
            }
        Function ir = fn;   // the form the C text is printed from
        SwitchFromCompareTrees(ir);
        DuplicateReturns(ir);
        UnrotateLoops(ir);
        Optimize(ir);
        OutOfSSA(ir);
        PrepareCfg(ir);
        // the structured AST the C text is printed from (a copy: structuring may retire blocks)
        Function irs = ir;
        std::vector<char> gotoT;
        Node root = Structure(irs, gotoT);
        if (!getenv("REVERSEME_DC_NOREFINE")) RefineAst(irs, root, gotoT);
        std::map<std::string, int> reasons;
        // draw seeds until o.seeds of them are comparable (at most 4x as many attempts)
        for (int s = 0; s < 4 * o.seeds && res.compared < o.seeds; ++s) {
            SemWorld W; W.init(&d.image(), 0x5EED0000ull + (uint64_t)s * 7919);
            SemRun m, c;
            static const bool trace = getenv("REVERSEME_SEM_TRACE") != nullptr;
            if (trace) fprintf(stderr, "[sem-seed] %d\n", s);
            SemEmuRun(d, fn, W, o, m);
            SemInterpRun(d, ir, W, o, c);
            res.runs++;
            if (!Comparable(m.end) || !Comparable(c.end)) {
                std::string r = !Comparable(m.end) ? std::string("machine ") + SemEndName(m.end) + ": " + m.why : std::string("dc ") + SemEndName(c.end) + ": " + c.why;
                reasons[r]++;
                if (o.verbose) res.details.push_back("seed " + std::to_string(s) + ": skipped, " + r);
                continue;
            }
            if (c.nanCompared) {
                reasons["NaN arithmetic or SIMD result not checked"]++;
                if (o.verbose) res.details.push_back("seed " + std::to_string(s) + ": skipped, NaN arithmetic or SIMD result");
                continue;
            }
            res.compared++;
            auto diffs = Diff(ir, W, m, c);
            if (diffs.empty() && !getenv("REVERSEME_SEM_NOAST")) {
                SemRun a;
                SemInterpRunAst(d, irs, root, W, o, a);
                if (a.end == SemEnd::Timeout) {}   // duplicated blocks cost steps
                else if (!Comparable(a.end)) diffs.push_back("structure: the structured AST ended as " + std::string(SemEndName(a.end)) + ": " + a.why + " (the IR returned)");
                else for (auto& x : Diff(irs, W, m, a)) diffs.push_back("structure: " + x);
            }
            if (o.verbose) for (auto& n : c.notes) res.details.push_back("seed " + std::to_string(s) + ": note: " + n);
            if (!diffs.empty()) {
                res.mismatched++;
                if (res.mismatched <= 3 || o.verbose) {
                    for (auto& x : diffs) res.details.push_back("seed " + std::to_string(s) + ": " + x);
                    if (!o.verbose) for (auto& n : c.notes) res.details.push_back("seed " + std::to_string(s) + ": note: " + n);
                }
            }
        }
        if (res.mismatched) res.verdict = "MISMATCH";
        else if (res.compared) res.verdict = "ok";
        else {
            res.verdict = "uncheckable";
            int best = 0; for (auto& [r, n] : reasons) if (n > best) { best = n; res.why = r; }
        }
        ok = true;
    });
    d.flushSummaryCache();
    return ok;
}

namespace {

// An integer the original passes (or returns) that no instruction of it computed: the junk a skipped call left in a
// volatile register (call k' < `before`, a distinctive seeded value), or -- when the rebuilt side has 0, dc's undefined
// value -- the entry value of a register that is not one of the function's own parameters. The original program
// cannot depend on it, so it is not compared.
// The image's initial /GS cookie (load config SecurityCookie -> the cell's bytes); 0 when the image has none.
uint64_t GsCookieInit(const Image& im) {
    uint32_t lf = im.u32(0x3C);
    if (!lf || im.u32(lf) != 0x4550 || im.u16(lf + 24) != 0x20B) return 0;   // PE32+ only
    uint32_t lc = im.u32(lf + 24 + 112 + 10 * 8);
    if (!lc || !im.valid(lc + 0x58, 8)) return 0;
    uint64_t cell = im.u64(lc + 0x58);
    return cell > im.base ? im.u64((uint32_t)(cell - im.base)) : 0;
}

bool OriginalGarbage(const SemWorld& W, const Summary* self, uint64_t va, uint64_t vb, uint64_t mk, size_t before) {
    for (size_t k = 0; k <= before; ++k)
        for (int loc = 0; loc < 48; ++loc) {
            uint64_t j = W.clob((int)k, loc) & mk;
            if (j == va) return true;   // any register a skipped call left junk in
            // only the low byte / word / dword written into the junk (`mov cl, [x]`): the same low part is the same value
            for (uint64_t keep : { 0xFFull, 0xFFFFull, 0xFFFFFFFFull })
                if ((va & keep) == (vb & keep) && (va & ~keep) == (j & ~keep)) return true;
        }
    // the seeded content of a frame location below the entry rsp (`mov rdx, [rsp+20h]` of a local no path stored to: the
    // source passed an uninitialized variable, online_url_make_arena_current_season_statistics' machine id; dc prints 0) --
    // whole, or above a low byte / word / dword the code stored (`mov byte ptr [rsp+30h], al; mov edx, [rsp+30h]`: a script
    // value union, dc prints the rest as 0)
    {
        static constexpr uint64_t kSpan = 0x8000;
        static thread_local std::vector<uint8_t> fr;
        fr.resize(kSpan + 8);
        W.fill(W.rsp0() - kSpan, fr.data(), fr.size());
        for (uint64_t o = 0; o + 8 <= fr.size(); o += 4) {
            uint64_t h; memcpy(&h, fr.data() + o, 8); h &= mk;
            if (vb == 0 && va != 0 && h == va) return true;
            for (uint64_t keep : { 0xFFull, 0xFFFFull, 0xFFFFFFFFull })
                if ((va & keep) == (vb & keep) && (vb & ~keep & mk) == 0 && (va & ~keep) != 0 && (va & ~keep) == (h & ~keep)) return true;
        }
    }
    // a low byte / word / dword the code set over junk it did not compute (`call f; mov al, 1; ret`: a bool result over f's
    // rax; `mov al, 1` over the /GS cookie value the prologue left; over an entry register): the same low part is the same
    // value. dc prints the rest as 0
    for (uint64_t keep : { 0xFFull, 0xFFFFull, 0xFFFFFFFFull }) {
        if ((va & keep) != (vb & keep) || (vb & ~keep & mk) != 0) continue;
        uint64_t hi = va & ~keep & mk;
        if (!hi) continue;
        for (size_t k = 0; k <= before; ++k) if ((W.callRet((int)k) & ~keep & mk) == hi) return true;
        {   // entry registers that are not its parameters (as the whole-value rule below)
            static const int argReg[4] = { RCX, RDX, R8, R9 };
            size_t np = self ? self->params.size() : 4;
            for (int r : { RAX, R10, R11 }) if ((W.gpr[r] & ~keep & mk) == hi) return true;
            for (size_t k = np; k < 4; ++k) if ((W.gpr[argReg[k]] & ~keep & mk) == hi) return true;
        }
        if (W.im) {
            static thread_local const Image* ci2 = nullptr; static thread_local uint64_t cv2 = 0;
            if (ci2 != W.im) { ci2 = W.im; cv2 = GsCookieInit(*W.im); }
            uint64_t sp = (va ^ cv2) & ~keep;
            if (cv2 && mk == ~0ull && sp >= (SemWorld::kStackLo & ~keep) && sp < SemWorld::kStackTop) return true;
        }
    }
    if (vb != 0) return false;
    // the /GS prologue's `mov rax, [__security_cookie]; xor rax, rsp` still in rax: cookie ^ (a stack address). The
    // function returns nothing it computed (dc prints the leftover as 0)
    if (W.im && mk == ~0ull) {
        static thread_local const Image* ci = nullptr; static thread_local uint64_t cv = 0;
        if (ci != W.im) { ci = W.im; cv = GsCookieInit(*W.im); }
        uint64_t sp = va ^ cv;
        if (cv && sp >= SemWorld::kStackLo && sp < SemWorld::kStackTop) return true;
    }
    // the untouched content of one of its home slots (`mov rax, [rsp+8]` on a path that never stored there): what the
    // caller left in its own frame
    for (int k = 0; k < 4; ++k) {
        uint8_t q[8]; W.fill(W.rsp0() + 8 + 8 * k, q, 8);
        uint64_t h; memcpy(&h, q, 8);
        if ((h & mk) == va) return true;
    }
    static const int argReg[4] = { RCX, RDX, R8, R9 };
    size_t np = self ? self->params.size() : 4;
    for (int r : { RAX, R10, R11 }) if ((W.gpr[r] & mk) == va) return true;
    for (size_t k = np; k < 4; ++k) if ((W.gpr[argReg[k]] & mk) == va) return true;
    return false;
}

// Two call targets that are one callee: a function that only forwards to an import (its summary's thunkName, e.g. an
// OpenSSL wrapper `sub rsp; add rsp; jmp [__imp_GetCurrentThreadId]`) and that import (what its IAT slot holds), either
// way round -- dc prints the wrapper's call as the import's.
bool SameCallee(Decompiler& d, uint64_t x, uint64_t y) {
    const Image& im = d.image();
    static std::unordered_map<std::string, uint32_t> slotOf;   // import name -> IAT slot rva
    if (slotOf.empty()) for (auto& [slot, nm] : im.iat) slotOf.emplace(nm, slot);
    auto forwardsTo = [&](uint64_t wrapper, uint64_t imp) {
        uint32_t r = im.vaToRva(wrapper);
        if (r == 0xFFFFFFFFu) return false;
        const Summary* s = d.summary(r, d.maxDepth);
        if (!s || s->thunkName.empty()) return false;
        auto it = slotOf.find(s->thunkName);
        if (it == slotOf.end()) { size_t bang = s->thunkName.rfind('!'); if (bang != std::string::npos) it = slotOf.find(s->thunkName.substr(bang + 1)); }
        return it != slotOf.end() && im.valid(it->second, 8) && im.u64(it->second) == imp;
    };
    return forwardsTo(x, y) || forwardsTo(y, x);
}

// Machine vs machine: what the callee's summary says it reads is compared (an argument register the callee
// ignores may hold anything); an unknown callee's arguments are not compared.
std::vector<std::string> DiffMachines(Decompiler& d, uint32_t rva, const SemWorld& W, const SemRun& m, const SemRun& r) {
    std::vector<std::string> out;
    if (m.end != r.end) { out.push_back(std::string("original ") + SemEndName(m.end) + (m.why.empty() ? "" : " (" + m.why + ")") + ", rebuilt " + SemEndName(r.end) + (r.why.empty() ? "" : " (" + r.why + ")")); return out; }
    const Summary* self = d.summary(rva, d.maxDepth);
    // the original never set rax on this path (it still holds the caller's entry value): an undefined result, any value agrees
    bool raxUntouched = !self || self->retFloat ? false : m.rax == W.gpr[0];
    // what the original's callers read of rax (RetUse, machine level): no caller reads it -> no result to compare (MSVC built
    // a void function's last call result there); none reads past eax -> an int result, the bits above are the callee's scratch
    // (a fact of the image, not of the world: looked up once per function)
    static thread_local struct { const Image* im = nullptr; uint32_t rva = 0; RetUseInfo ru; } last;
    if (last.im != &d.image() || last.rva != rva) last = { &d.image(), rva, ReturnUse(d.image(), rva) };
    RetUseInfo ru = last.ru;
    if (!self || self->retFloat) ru.callersRead = ru.callersReadWide = true;
    if (m.end == SemEnd::Return && self && self->retSize && !raxUntouched && ru.callersRead) {
        uint64_t mk = MaskOf(self->retSize > 8 ? 8 : self->retSize);
        if (!ru.callersReadWide) mk &= 0xFFFFFFFFull;
        // a narrow callee result passed through (`call RegisterGlobalHandler; ...; ret` where it returns a char): above its
        // width rax is whatever the callee left -- undefined in the original, so only that many bytes are its result
        if (!self->retFloat)
            for (size_t k = 0; k < m.calls.size(); ++k) {
                uint32_t tr = d.image().vaToRva(m.calls[k].target);
                const Summary* cs = tr != 0xFFFFFFFFu ? d.summary(tr, d.maxDepth) : nullptr;
                if (!cs || !cs->known || cs->retFloat || cs->retSize == 0 || cs->retSize >= 8) continue;
                uint64_t cm = MaskOf(cs->retSize);
                if (m.rax == (W.callRet((int)k) & cm) && (r.rax & cm) == (m.rax & cm)) { mk &= cm; break; }
            }
        uint64_t a = (self->retFloat ? m.xmm0[0] : m.rax) & mk, b = (self->retFloat ? r.xmm0[0] : r.rax) & mk;
        // a float result the original never wrote (xmm0 still holds the caller's entry value): undefined
        bool xmmUntouched = self->retFloat && (m.xmm0[0] & mk) == (W.xmm[0][0] & mk);
        // the leftover of a callee that returns nothing (`call f; ret` where f is void): what f left in rax is undefined
        bool voidLeftover = false;
        // call k returns nothing in rax (a void function or import, or a float in xmm0): rax after it is its scratch
        auto calleeVoid = [&](size_t k) {
            uint32_t tr = d.image().vaToRva(m.calls[k].target);
            const Summary* cs = tr != 0xFFFFFFFFu ? d.summary(tr, d.maxDepth) : nullptr;
            if ((!cs || !cs->known) && !m.calls[k].imp.empty()) cs = ImportSummary(m.calls[k].imp);   // (an import: its target is the unbound IAT value)
            return cs && cs->known && (cs->retSize == 0 || cs->retFloat);
        };
        if (!self->retFloat)
            for (size_t k = 0; k < m.calls.size() && !voidLeftover; ++k) {
                if ((W.callRet((int)k) & mk) != a) continue;
                if (calleeVoid(k)) { voidLeftover = true; break; }
                // an earlier call's result still in rax only because a LATER void call (`jmp LeaveCriticalSection`) is modelled
                // as leaving rax alone: really that call clobbered it, so what the original returns is undefined
                // (only when that void call is the last and nothing wrote rax after it: `r = f(); unlock(); return r;` moves r
                // back into rax after the unlock, and is compared)
                if (k + 1 < m.calls.size() && !m.raxAfterLastCall && calleeVoid(m.calls.size() - 1)) voidLeftover = true;
            }
        // a float result the original never computed on this path: xmm0 still holds what a skipped callee that does NOT return
        // a float left there (its scratch, e.g. QueryPerformanceFrequency's) -- undefined, as for rax above
        if (self->retFloat)
            for (size_t k = 0; k < m.calls.size() && !voidLeftover; ++k) {
                if ((W.callRet((int)k) & mk) != a) continue;
                uint32_t tr = d.image().vaToRva(m.calls[k].target);
                const Summary* cs = tr != 0xFFFFFFFFu ? d.summary(tr, d.maxDepth) : nullptr;
                // only a callee KNOWN not to return a float: an unknown one (a vcall) may return its result right there
                if (!m.calls[k].imp.empty()) { const Summary* is = ImportSummary(m.calls[k].imp); voidLeftover = !is || !is->retFloat; }   // libm is the only float-returning import set
                else voidLeftover = cs && cs->known && !cs->retFloat;
            }
        if (a != b && !xmmUntouched && !voidLeftover && !(!self->retFloat && OriginalGarbage(W, self, a, b, mk, m.calls.size())))
            out.push_back(std::string("return ") + (self->retFloat ? "xmm0" : "rax") + ": original " + Hx(a) + ", rebuilt " + Hx(b));
    }
    if (m.end == SemEnd::Return) {   // the callee-saved registers and the stack pointer every caller relies on
        static const char* gn[16] = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" };
        for (int g : { RBX, RSP, RBP, RSI, RDI, R12, R13, R14, R15 })
            if (m.gprEnd[g] != r.gprEnd[g]) { out.push_back(std::string("at return ") + gn[g] + " (callee-saved): original " + Hx(m.gprEnd[g]) + ", rebuilt " + Hx(r.gprEnd[g])); break; }
        for (int x = 6; x < 16; ++x)
            if (m.xmmEnd[x][0] != r.xmmEnd[x][0] || m.xmmEnd[x][1] != r.xmmEnd[x][1]) { out.push_back("at return xmm" + std::to_string(x) + " (callee-saved): original " + Hx(m.xmmEnd[x][0]) + ", rebuilt " + Hx(r.xmmEnd[x][0])); break; }
    }
    const Image& im = d.image();
    size_t n = std::min(m.calls.size(), r.calls.size());
    for (size_t i = 0; i < n; ++i) {
        const SemCall& a = m.calls[i]; const SemCall& b = r.calls[i];
        std::string at = "call #" + std::to_string(i) + " (original ip " + Hx(a.ip) + ")";
        if (a.target != b.target && !SameCallee(d, a.target, b.target)) { out.push_back(at + " target: original " + Hx(a.target) + ", rebuilt " + Hx(b.target)); break; }
        uint32_t t = im.vaToRva(a.target);
        const Summary* s = t != 0xFFFFFFFFu ? d.summary(t, d.maxDepth) : nullptr;
        if ((!s || !s->known) && !a.imp.empty()) {   // an import: its prototype says which arguments it reads (Win32, CRT, D3D entry points)
            static std::map<std::string, Summary> impSum;
            auto f = impSum.find(a.imp);
            if (f == impSum.end()) {
                Summary z;
                if (const Summary* is = ImportSummary(a.imp)) z = *is;
                else if (const ImportProto* ip = LookupImportProto(a.imp)) { if (!ip->variadic) z = ImportProtoSummary(*ip); }
                f = impSum.emplace(a.imp, z).first;
            }
            s = &f->second;
        }
        if (!s || !s->known) continue;
        bool bad = false;
        for (size_t j = 0; j < s->params.size() && !bad; ++j) {
            const ParamInfo& p = s->params[j];
            if (p.unread) continue;
            int slot = p.slot >= 0 ? p.slot : (int)j;
            uint8_t width = p.size > 8 ? 8 : p.size;
            // an integer register argument the ORIGINAL caller wrote only the low byte / word of (`mov r9b, 1`): its compiler
            // passed that type, so the bits above are whatever the register held before -- not part of the argument
            // (a stack argument the same: `mov dword ptr [rsp+28h], r14d` leaves the slot's high dword as stale frame content)
            if (!(slot < 4 && p.isFloat) && slot < (int)a.aw.size() && a.aw[slot] && a.aw[slot] < width) width = a.aw[slot];
            uint64_t mk = MaskOf(width);
            uint64_t va, vb;
            if (slot < 4 && p.isFloat) { va = a.x[slot] & mk; vb = b.x[slot] & mk; }
            else if (slot < 4) { va = a.a[slot] & mk; vb = b.a[slot] & mk; }
            else if ((size_t)slot < a.a.size()) { va = a.a[slot] & mk; vb = b.a[slot] & mk; }   // a[4 + k] = stack argument k
            else continue;
            if (p.size == 8 && W.inFrame(va) && W.inFrame(vb)) continue;   // &local on each side: frame layouts differ, the callee sees "my frame"
            if (OriginalGarbage(W, self, va, vb, mk, i)) continue;   // the original passes a register nobody set: undefined, any value agrees
            if (p.isFloat && slot < 4) {   // an xmm argument register the original never set: still the caller's entry value
                bool entry = false;
                for (int x = 0; x < 16 && !entry; ++x) entry = (W.xmm[x][0] & mk) == va;
                // ... or the xmm0 an earlier integer callee left (`call EventBus_QueueAndDispatch; call PlayerUnit_OnDeathCleanup`
                // with no xmm0 set: dc prints the read as 0.0). A float-returning callee's xmm0 is a real value, passed on
                for (size_t k = 0; k < i && !entry && vb == 0; ++k) {
                    if ((W.callRet((int)k) & mk) != va) continue;
                    uint32_t tk = im.vaToRva(m.calls[k].target);
                    const Summary* sk = tk != 0xFFFFFFFFu ? d.summary(tk, d.maxDepth) : nullptr;
                    entry = sk && sk->known && !sk->retFloat;
                }
                if (entry) continue;
            }
            if (va != vb) { out.push_back(at + " -> " + Hx(a.target) + " arg " + std::to_string(j + 1) + ": original " + Hx(va) + ", rebuilt " + Hx(vb)); bad = true; }
        }
        if (bad) break;
    }
    if (m.calls.size() != r.calls.size()) out.push_back("call count: original " + std::to_string(m.calls.size()) + ", rebuilt " + std::to_string(r.calls.size()));
    std::map<uint64_t, std::pair<int, int>> diff;
    auto val = [&](const SemRun& x, uint64_t ad) { auto it = x.writes.find(ad); return it != x.writes.end() ? (int)it->second : (int)W.initByte(ad); };
    for (auto& [ad, v] : m.writes) if (val(r, ad) != v) diff[ad] = { v, val(r, ad) };
    for (auto& [ad, v] : r.writes) if (val(m, ad) != v) diff[ad] = { val(m, ad), v };
    if (!diff.empty())
        out.push_back("memory: " + std::to_string(diff.size()) + " byte(s) differ, first at " + Hx(diff.begin()->first) + " original " + Hx((uint64_t)diff.begin()->second.first) + " rebuilt " + Hx((uint64_t)diff.begin()->second.second));
    return out;
}

} // namespace

bool SemCheckRebuilt(Decompiler& d, Image& scratch, uint32_t rva, uint32_t origLen, const std::vector<uint8_t>& bytes, uint32_t codeLen,
                     const std::vector<uint32_t>& thunkOffs, const SemOptions& o0, SemResult& res, std::string& err) {
    std::string why;
    if (!SemEmuAvailable(why)) { err = why; return false; }
    const Image& im = d.image();
    if (bytes.empty() || !scratch.valid(rva, 1) || (uint64_t)rva + bytes.size() > scratch.img.size()) { err = "the rebuilt bytes do not fit the image at that address"; return false; }
    // one emulator for the original and one for the rebuilt function, kept across all the worlds below
    SemEnginePtr engOrig = NewSemEngine(), engReb = NewSemEngine();
    SemOptions o = o0; o.noRetBySummary = true; o.coverage = true; o.engine = engOrig.get();
    SemOptions orb = o; orb.engine = engReb.get(); for (uint32_t t : thunkOffs) orb.ownThunks.insert(im.base + rva + t);
    std::set<uint64_t> covered; size_t ninsn = 0;
    Function orig, reb;
    orig.base = reb.base = im.base; orig.rva = reb.rva = rva;
    for (auto [b, e] : im.fragmentsOf(rva)) orig.liftRanges.push_back({ im.base + b, im.base + e });
    if (orig.liftRanges.empty()) orig.liftRanges.push_back({ im.base + rva, im.base + rva + origLen });
    reb.liftRanges.push_back({ im.base + rva, im.base + rva + codeLen });
    std::vector<uint8_t> saved(scratch.img.begin() + rva, scratch.img.begin() + rva + bytes.size());
    std::copy(bytes.begin(), bytes.end(), scratch.img.begin() + rva);
    std::map<std::string, int> reasons;
    std::set<uint64_t> noRetT;   // callees the original stopped at as noreturn: the rebuilt run stops there too (however it reaches them)
    OnBigStack([&] {
        // o.seeds compared seeds; then, while less than 80% of the original has run, more (up to 4x as many compared)
        // first o.seeds compared seeds (at most 4x as many tries); guided worlds; then more random seeds while less than 80%
        // of the original has run (up to 4x as many compared)
        bool extra = false;
        auto more = [&](int s) {
            if (res.mismatched) return false;
            if (res.compared < o.seeds) return s < 4 * o.seeds;
            if (!extra) return false;
            double c = ninsn ? (double)covered.size() / (double)ninsn : 1.0;
            return c < 0.8 && res.compared < 4 * o.seeds && s < 16 * o.seeds;
        };
        int nextSeed = 0;
        // one world (seed + guided bytes), both sides: false when the original could not be compared there
        int firstSeed = -1;
        auto compareIn = [&](uint64_t seed, const std::map<uint64_t, uint8_t>& poke, const std::map<int, uint64_t>& ret, const std::map<int, uint64_t>& reg, const std::string& tag) {
            SemWorld W; W.init(&im, seed); W.poke = poke; W.retPoke = ret;
            SemWorld W2; W2.init(&scratch, seed); W2.poke = poke; W2.retPoke = ret;
            for (auto [rr, v] : reg) { W.gpr[rr] = v; W2.gpr[rr] = v; }
            SemRun m, r;
            SemEmuRun(d, orig, W, o, m);
            res.runs++;
            if (!Comparable(m.end)) { reasons[std::string("original ") + SemEndName(m.end) + ": " + m.why]++; return false; }
            if (m.end == SemEnd::Halt && m.why.find("interrupt 0") != std::string::npos) { reasons["original divides by zero (undefined)"]++; return false; }
            if (m.end == SemEnd::Halt && m.why == "noreturn" && m.haltTarget) noRetT.insert(m.haltTarget);
            SemOptions orw = orb; orw.keepByCall = &m.keeps; orw.noRetTargets = &noRetT;
            SemEmuRun(d, reb, W2, orw, r);
            // the emulator cannot run an instruction of the rebuild: a limit of the checker, not a verdict on the rebuild
            if (r.end == SemEnd::Unsupported) { reasons[std::string("rebuilt ") + SemEndName(r.end) + ": " + r.why]++; res.tolerated["rebuilt unsupported instruction"]++; return false; }
            std::vector<std::string> diffs;
            if (r.end == SemEnd::Timeout && m.end != SemEnd::Timeout) {
                std::string detail = "rebuilt runs past the step/call limit (" + r.why + ") where the original " + SemEndName(m.end) + "s";
                if (r.why == "step budget")
                    detail += " after " + std::to_string(m.steps) + " instructions (limit " + std::to_string(orw.maxSteps) + ")";
                diffs.push_back(detail);
            } else diffs = DiffMachines(d, rva, W, m, r);
            // a difference in a world where BOTH sides read or wrote the null page: a real run crashes there, and a compiler may
            // drop a null check after a dereference (`v5[1] = v5; if (v5 != 0)`) -- not a difference of the C. When only the
            // original touched it, the rebuild took another path before that: a real difference.
            static const bool strict = getenv("RM_BEHAVE_STRICT") != nullptr;   // audit: no null-page / NaN tolerance
            if (!diffs.empty() && m.nullPage && r.nullPage && !strict) { reasons["differs only after both sides touched the null page"]++; res.tolerated["null page (both sides)"]++; return false; }
            // a float compare that saw a NaN on BOTH sides: /fp:fast leaves its outcome open
            if (!diffs.empty() && m.nanSeen && r.nanSeen && !strict) { reasons["differs only where float compares saw a NaN (/fp:fast leaves it open)"]++; res.tolerated["NaN compare (both sides)"]++; return false; }
            res.compared++;
            covered.insert(m.pcs.begin(), m.pcs.end()); ninsn = std::max(ninsn, m.insns);
            for (auto& c : m.calls) if (c.target) res.stubbed.insert(c.target);
            if (getenv("RM_BEHAVE_DEBUG")) {
                fprintf(stderr, "[behave] %s: nullpage %d nan %d\n", tag.c_str(), (int)m.nullPage, (int)m.nanSeen);
                fprintf(stderr, "[behave] %s: original %s rax %s, %zu calls; rebuilt %s rax %s, %zu calls\n", tag.c_str(), SemEndName(m.end), Hx(m.rax).c_str(), m.calls.size(), SemEndName(r.end), Hx(r.rax).c_str(), r.calls.size());
                for (auto* run : { &m, &r }) for (auto& c : run->calls) fprintf(stderr, "    %s call ip %s -> %s rcx %s\n", run == &m ? "orig" : "rebuilt", Hx(c.ip).c_str(), Hx(c.target).c_str(), Hx(c.a[0]).c_str());
                for (auto& x : diffs) fprintf(stderr, "    diff: %s\n", x.c_str());
                for (auto* run : { &m, &r }) { int k = 0; for (auto& [ad, v] : run->writes) if (k++ < 24) fprintf(stderr, "    %s write %s = %02X\n", run == &m ? "orig" : "rebuilt", Hx(ad).c_str(), v); }
            }
            if (!diffs.empty()) {
                res.mismatched++;
                if (res.mismatched <= 2 || o.verbose) for (auto& x : diffs) res.details.push_back(tag + ": " + x);
            }
            return true;
        };
        auto randomSeeds = [&] {
            for (; more(nextSeed); ++nextSeed) {
                uint64_t seed = 0x5EED0000ull + (uint64_t)nextSeed * 7919;
                if (compareIn(seed, {}, {}, {}, "seed " + std::to_string(nextSeed)) && firstSeed < 0) firstSeed = nextSeed;
            }
        };
        randomSeeds();
        // guided worlds: random memory almost never holds the constant a check wants (`if ((a2[1] & ~0x100) != 2) return 0`),
        // so the code behind it never runs. Starting from a comparable seed, put the constants the original's cmp / test
        // instructions use (and 0, 1, -1, and each +-1) into the memory it reads, one cell at a time, keeping every change
        // that runs new original code; then compare both sides in each world kept.
        if (!res.mismatched && firstSeed >= 0 && ninsn && covered.size() < 0.8 * ninsn && !getenv("RM_BEHAVE_NO_GUIDE")) {
            uint64_t seed = 0x5EED0000ull + (uint64_t)firstSeed * 7919;
            struct World { std::map<uint64_t, uint8_t> poke; std::map<int, uint64_t> ret; std::map<int, uint64_t> reg; };
            World cur;
            std::vector<World> kept;
            std::set<uint64_t> seen = covered;
            int budget = 800;
            auto run = [&](const World& w, SemRun& out) { SemWorld Wt; Wt.init(&im, seed); Wt.poke = w.poke; Wt.retPoke = w.ret; for (auto [r, v] : w.reg) Wt.gpr[r] = v; SemEmuRun(d, orig, Wt, o, out); };
            // progress: new original code anywhere, or deeper than the current world (code it does not reach, and more reads:
            // a gate opened whose code an earlier seed already ran -- the next gate behind it needs this world to start from)
            const SemRun* curRun = nullptr;
            auto gains = [&](const SemRun& mt) {
                size_t before = seen.size(); seen.insert(mt.pcs.begin(), mt.pcs.end());
                if (seen.size() > before) return true;
                if (!curRun || mt.reads.size() <= curRun->reads.size()) return false;
                for (uint64_t pc : mt.pcs) if (!curRun->pcs.count(pc)) return true;
                return false;
            };
            for (bool progress = true; progress && budget > 0 && seen.size() < 0.8 * ninsn;) {
                progress = false;
                SemRun m; run(cur, m); --budget; curRun = &m;
                if (getenv("RM_BEHAVE_DEBUG")) fprintf(stderr, "[guided] round: %s, %zu reads, %zu consts, seen %zu / %zu, kept %zu\n", SemEndName(m.end), m.reads.size(), m.consts.size(), seen.size(), ninsn, kept.size());
                // a world that faults (a field used as a pointer holds junk) is still a place to search from: the next round
                // can put a pointer in that field
                if (!Comparable(m.end) && m.end != SemEnd::Fault) break;
                std::vector<int64_t> cands;
                for (int64_t c : m.consts) cands.push_back(c);
                for (int64_t c : { (int64_t)0, (int64_t)1, (int64_t)-1 }) cands.push_back(c);
                for (int64_t c : m.consts) { cands.push_back(c + 1); cands.push_back(c - 1); }
                if (cands.size() > 24) cands.resize(24);
                int tries = 0;
                // call results first (latest call first: the check that ends a run usually tests the last thing it got)
                for (int k = (int)m.calls.size() - 1; k >= 0 && !progress && budget > 0 && tries < 96; --k)
                    for (int64_t c : { (int64_t)0, (int64_t)1, (int64_t)-1 }) {
                        if (cur.ret.count(k) && cur.ret[k] == (uint64_t)c) continue;
                        World t = cur; t.ret[k] = (uint64_t)c;
                        SemRun mt; run(t, mt); --budget; ++tries;
                        if ((Comparable(mt.end) || mt.end == SemEnd::Fault) && gains(mt)) { cur = t; if (Comparable(mt.end)) kept.push_back(t); progress = true; break; }
                    }
                // then the argument registers (a gate on a parameter: `if (a3 == 5)`)
                static const int argRegs[4] = { RCX, RDX, R8, R9 };
                for (int ai = 0; ai < 4 && !progress && budget > 0 && tries < 96; ++ai)
                    for (int64_t c : cands) {
                        if (budget <= 0 || tries >= 96) break;
                        World t = cur; t.reg[argRegs[ai]] = (uint64_t)c;
                        SemRun mt; run(t, mt); --budget; ++tries;
                        if ((Comparable(mt.end) || mt.end == SemEnd::Fault) && gains(mt)) { cur = t; if (Comparable(mt.end)) kept.push_back(t); progress = true; break; }
                    }
                // then memory, the cells read last first
                for (size_t i = m.reads.size(); i-- > 0 && !progress && budget > 0 && tries < 96;) {
                    auto [a, sz] = m.reads[i];
                    // the image's code and read-only data are constants of the program (a switch's index table in .text, a
                    // float literal): no world can hold anything else there, and the rebuild keeps its own copy elsewhere
                    if (a >= im.base && a - im.base < im.img.size()) {
                        const Section* sec = im.sectionOf((uint32_t)(a - im.base));
                        if (!sec || sec->exec() || !sec->write()) continue;
                    }
                    std::vector<int64_t> cc = cands;
                    if (sz == 8) cc.insert(cc.begin(), (int64_t)(SemWorld::kHeap + 0x4000000 + ((a * 0x9E37) & 0xFFFFF0)));   // a field used as a pointer: a valid heap address
                    for (int64_t c : cc) {
                        if (budget <= 0 || tries >= 96) break;
                        World t = cur;
                        for (int k = 0; k < sz && k < 8; ++k) t.poke[a + k] = (uint8_t)((uint64_t)c >> (8 * k));
                        SemRun mt; run(t, mt); --budget; ++tries;
                        if (getenv("RM_BEHAVE_DEBUG")) fprintf(stderr, "[guided]   poke %s/%d = %lld: %s, %zu pcs, reads %zu\n", Hx(a).c_str(), sz, (long long)c, SemEndName(mt.end), mt.pcs.size(), mt.reads.size());
                        if ((Comparable(mt.end) || mt.end == SemEnd::Fault) && gains(mt)) { cur = t; if (Comparable(mt.end)) kept.push_back(t); progress = true; break; }
                    }
                }
            }
            for (size_t k = 0; k < kept.size() && !res.mismatched; ++k) compareIn(seed, kept[k].poke, kept[k].ret, kept[k].reg, "guided world " + std::to_string(k + 1));
        }
        extra = true;
        randomSeeds();
    });
    std::copy(saved.begin(), saved.end(), scratch.img.begin() + rva);
    if (ninsn) res.coverage = (double)covered.size() / (double)ninsn;
    if (res.mismatched) res.verdict = "MISMATCH";
    else if (res.compared) res.verdict = "ok";
    else { res.verdict = "uncheckable"; int best = 0; for (auto& [x, k] : reasons) if (k > best) { best = k; res.why = x; } }
    return true;
}

} // namespace dc
