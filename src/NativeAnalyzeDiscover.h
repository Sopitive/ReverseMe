#pragma once
// =============================================================================
// NativeAnalyzeDiscover.h -- function discovery BEYOND .pdata  (BENCHMARK R10)
//
// .pdata only lists functions that have unwind data. Leaf functions that never
// touch the stack (getters, `movss xmm0,[rcx+4]; ret`, thunks, ret stubs) have
// none, so a .pdata-only function model is ~66k functions where IDA has ~98k on
// reach_tag_test.exe, and every reference inside a missing leaf is attributed to
// "(no .pdata function)" or to the wrong neighbour.
//
// Sources, each recorded in the provenance mask:
//   DF_CALL  direct `call rel32` target (from a decode of every known function)
//   DF_JMP   `jmp` target that leaves its own function (tail call)
//   DF_LEA   `lea reg,[rip+X]` with X in code (callbacks passed as arguments)
//   DF_PTR   an 8-byte VA in .rdata/.data pointing into code (vtables, fn tables)
//   DF_EXPORT the PE export directory
//   DF_GAP   gap sweep: code between known functions, after int3 padding, that
//            decodes cleanly to a terminator (unreferenced leaves)
//
// Rules that keep this from splitting real functions at internal labels:
//   * a candidate INSIDE a .pdata range is never accepted -- .pdata is ground truth;
//   * every candidate must survive a recursive-descent validation: no undecodable
//     byte, no privileged/IO/far instruction, no path running into a .pdata range,
//     at least one terminating instruction (ret / jmp / int3 after a call);
//   * a discovered function ends at min(its descent extent, the next start).
// Cached on disk by NativeAnalyze::Analyze (see ReAnalysisImpl.cpp).
// =============================================================================
#include <cstdint>
#include <cstring>
#include <vector>
#include <map>
#include <set>
#include <algorithm>
#include <thread>
#include <atomic>
#include <mutex>
#include "capstone/capstone.h"
#include "DecompPostProcess.h"

namespace nadisc {

enum : uint32_t { DF_CALL = 1, DF_JMP = 2, DF_LEA = 4, DF_PTR = 8, DF_EXPORT = 16, DF_GAP = 32,
                  DF_JCC = 64,      // conditional jump out of a known function
                  DF_CONT = 128,    // jmp/jcc to the exact end of the jumping function (its body continues there)
                  DF_CHUNK = 256,   // result: a chunk of `parent` (not a function of its own)
                  DF_EXTEND = 512,  // result: extends `parent` (contiguous continuation)
                  DF_SEH = 1024 };  // result: an SEH __except filter/handler funclet of `parent`
static const uint32_t kDiscoverVersion = 9;   // 9: SEH __except funclets kept standalone (DF_SEH, not DF_CHUNK) instead of folded into the owner

// b/e: extent. how: provenance mask; with DF_CHUNK / DF_EXTEND the entry is not a
// function but a piece of the function starting at `parent`.
struct Fn { uint32_t b = 0, e = 0, how = 0, parent = 0; };

struct Img {
    const std::vector<uint8_t>& bytes;
    const std::vector<decpp::Sec>& secs;
    uint64_t base;
    std::vector<std::pair<uint32_t, uint32_t>> exec;   // executable [va, va+raw) spans
    Img(const std::vector<uint8_t>& b, const std::vector<decpp::Sec>& s, uint64_t ib) : bytes(b), secs(s), base(ib) {
        for (auto& x : secs) if (x.chars & 0x20000000u) {
            uint32_t len = x.rawsize; if (x.vsize && x.vsize < len) len = x.vsize;
            if (len) exec.push_back({ x.va, x.va + len }); }
    }
    bool isExec(uint32_t r) const { for (auto& x : exec) if (r >= x.first && r < x.second) return true; return false; }
    // [r, end-of-exec-span) as a byte pointer, or null
    const uint8_t* at(uint32_t r, size_t& avail) const {
        for (auto& x : exec) if (r >= x.first && r < x.second) {
            long long o = decpp::rvaToOff(secs, r); if (o < 0) return nullptr;
            avail = (std::min)((size_t)(x.second - r), bytes.size() - (size_t)o);
            return &bytes[(size_t)o]; }
        return nullptr;
    }
};

// sorted, non-overlapping known ranges -> "is r inside one?" and "next start after r"
struct Ranges {
    std::vector<std::pair<uint32_t, uint32_t>> v;
    void finish() { std::sort(v.begin(), v.end()); }
    bool covered(uint32_t r) const {
        auto it = std::upper_bound(v.begin(), v.end(), std::make_pair(r, 0xFFFFFFFFu));
        if (it == v.begin()) return false; --it; return r >= it->first && r < it->second; }
    uint32_t nextStart(uint32_t r) const {
        auto it = std::upper_bound(v.begin(), v.end(), std::make_pair(r, 0xFFFFFFFFu));
        return it == v.end() ? 0xFFFFFFFFu : it->first; }
};

inline bool BadInsn(unsigned id) {
    switch (id) {
    case X86_INS_IN: case X86_INS_INSB: case X86_INS_INSD: case X86_INS_INSW:
    case X86_INS_OUT: case X86_INS_OUTSB: case X86_INS_OUTSD: case X86_INS_OUTSW:
    case X86_INS_HLT: case X86_INS_CLI: case X86_INS_STI: case X86_INS_IRET: case X86_INS_IRETD: case X86_INS_IRETQ:
    case X86_INS_LJMP: case X86_INS_LCALL: case X86_INS_INTO: case X86_INS_INT: case X86_INS_INT1:
    case X86_INS_RETF: case X86_INS_RETFQ: case X86_INS_LDS: case X86_INS_LES: case X86_INS_ARPL:
    case X86_INS_WAIT: case X86_INS_CLTS: case X86_INS_LMSW: case X86_INS_LGDT: case X86_INS_LIDT:
    case X86_INS_SYSEXIT: case X86_INS_SYSRET: case X86_INS_INVD: case X86_INS_WBINVD:
        return true;
    default: return false;
    }
}
inline bool IsJcc(unsigned id) {
    return id == X86_INS_JAE || id == X86_INS_JA || id == X86_INS_JBE || id == X86_INS_JB || id == X86_INS_JE ||
           id == X86_INS_JGE || id == X86_INS_JG || id == X86_INS_JLE || id == X86_INS_JL || id == X86_INS_JNE ||
           id == X86_INS_JNO || id == X86_INS_JNP || id == X86_INS_JNS || id == X86_INS_JO || id == X86_INS_JP ||
           id == X86_INS_JS || id == X86_INS_JRCXZ || id == X86_INS_JECXZ || id == X86_INS_LOOP ||
           id == X86_INS_LOOPE || id == X86_INS_LOOPNE;
}


// 64-bit GPR index 0..15 of any GPR width, -1 otherwise.
inline int GprIdx(unsigned r) {
    static const unsigned t[4][16] = {
        { X86_REG_RAX, X86_REG_RCX, X86_REG_RDX, X86_REG_RBX, X86_REG_RSP, X86_REG_RBP, X86_REG_RSI, X86_REG_RDI, X86_REG_R8, X86_REG_R9, X86_REG_R10, X86_REG_R11, X86_REG_R12, X86_REG_R13, X86_REG_R14, X86_REG_R15 },
        { X86_REG_EAX, X86_REG_ECX, X86_REG_EDX, X86_REG_EBX, X86_REG_ESP, X86_REG_EBP, X86_REG_ESI, X86_REG_EDI, X86_REG_R8D, X86_REG_R9D, X86_REG_R10D, X86_REG_R11D, X86_REG_R12D, X86_REG_R13D, X86_REG_R14D, X86_REG_R15D },
        { X86_REG_AX, X86_REG_CX, X86_REG_DX, X86_REG_BX, X86_REG_SP, X86_REG_BP, X86_REG_SI, X86_REG_DI, X86_REG_R8W, X86_REG_R9W, X86_REG_R10W, X86_REG_R11W, X86_REG_R12W, X86_REG_R13W, X86_REG_R14W, X86_REG_R15W },
        { X86_REG_AL, X86_REG_CL, X86_REG_DL, X86_REG_BL, X86_REG_SPL, X86_REG_BPL, X86_REG_SIL, X86_REG_DIL, X86_REG_R8B, X86_REG_R9B, X86_REG_R10B, X86_REG_R11B, X86_REG_R12B, X86_REG_R13B, X86_REG_R14B, X86_REG_R15B } };
    for (auto& row : t) for (int i = 0; i < 16; ++i) if (row[i] == r) return i;
    return -1;
}
struct RecInsn { unsigned id = 0; cs_x86 x{}; uint64_t addr = 0; uint16_t size = 0; };

// MSVC rva32 jump table at `jmp R` (`lea B,[base]` .. `[movzx I,byte [B2+J+M]]` ..
// `mov R32,[B2+I*4+T]` .. `add R,B` .. `jmp R`), from the straight-line run before the
// jmp. Targets are returned only when every entry lands in [start, limit) code.
inline bool DescentJumpTable(const Img& img, const std::vector<RecInsn>& run, const std::set<int>& baseRegs,
                             uint32_t start, uint32_t limit, std::vector<uint32_t>& out) {
    if (run.empty()) return false;
    const RecInsn& j = run.back();
    if (j.x.op_count != 1 || j.x.operands[0].type != X86_OP_REG) return false;
    int R = GprIdx(j.x.operands[0].reg); if (R < 0) return false;
    int k = (int)run.size() - 2, I = -1, J = -1; uint32_t T = 0, M = 0; int64_t bound = -1;
    bool add = false;
    for (; k >= 0; --k) { const cs_x86& x = run[k].x;
        if (run[k].id == X86_INS_ADD && x.op_count == 2 && x.operands[0].type == X86_OP_REG && x.operands[1].type == X86_OP_REG &&
            GprIdx(x.operands[0].reg) == R && baseRegs.count(GprIdx(x.operands[1].reg))) { add = true; --k; break; }
        if (x.op_count >= 1 && x.operands[0].type == X86_OP_REG && GprIdx(x.operands[0].reg) == R) return false; }
    if (!add) return false;
    for (; k >= 0; --k) { const cs_x86& x = run[k].x;
        if ((run[k].id == X86_INS_MOV || run[k].id == X86_INS_MOVSXD) && x.op_count == 2 && x.operands[0].type == X86_OP_REG &&
            GprIdx(x.operands[0].reg) == R && x.operands[1].type == X86_OP_MEM) {
            const x86_op_mem& m = x.operands[1].mem;
            if (m.scale != 4 || m.base == X86_REG_INVALID || !baseRegs.count(GprIdx(m.base)) || m.index == X86_REG_INVALID) return false;
            I = GprIdx(m.index); T = (uint32_t)m.disp; --k; break; } }
    if (I < 0) return false;
    for (int q = k; q >= 0; --q) { const cs_x86& x = run[q].x;   // optional byte map, then the bound
        if (!M && run[q].id == X86_INS_MOVZX && x.op_count == 2 && x.operands[0].type == X86_OP_REG && GprIdx(x.operands[0].reg) == I &&
            x.operands[1].type == X86_OP_MEM && x.operands[1].size == 1 && x.operands[1].mem.scale == 1) {
            const x86_op_mem& m = x.operands[1].mem;
            if (m.base != X86_REG_INVALID && baseRegs.count(GprIdx(m.base))) J = GprIdx(m.index); else J = GprIdx(m.base);
            M = (uint32_t)m.disp; continue; }
        if (run[q].id == X86_INS_JA && q > 0 && run[q - 1].id == X86_INS_CMP && run[q - 1].x.operands[1].type == X86_OP_IMM) {
            bound = run[q - 1].x.operands[1].imm; break; } }
    if (bound > 4096) return false;
    auto u = [&](uint32_t r, int n) -> int64_t { size_t av = 0; const uint8_t* p = nullptr;
        for (auto& sc : img.secs) { uint32_t len = sc.vsize ? sc.vsize : sc.rawsize; if (r >= sc.va && r + n <= sc.va + len) {
            long long o = decpp::rvaToOff(img.secs, r); if (o < 0 || (size_t)o + n > img.bytes.size()) return -1; p = &img.bytes[(size_t)o]; av = n; } }
        if (!p || !av) return -1; uint32_t v = 0; std::memcpy(&v, p, n); return v; };
    uint32_t nEnt = 0;
    if (M) { if (bound < 0) return false;
        for (int64_t i = 0; i <= bound; ++i) { int64_t b = u(M + (uint32_t)i, 1); if (b < 0) return false; nEnt = std::max<uint32_t>(nEnt, (uint32_t)b + 1); } }
    else nEnt = bound >= 0 ? (uint32_t)bound + 1 : 512;
    for (uint32_t i = 0; i < nEnt; ++i) {
        int64_t t = u(T + 4 * i, 4);
        if (t < 0 || !img.isExec((uint32_t)t) || (uint32_t)t < start) { if (bound < 0 && i > 0) break; return false; }
        // a bounded table is credible as a whole: an arm at or past `limit` (an arm something else also
        // references, already a start) is simply not followed; an unbounded one stops there
        if ((uint32_t)t >= limit) { if (bound < 0) { if (i > 0) break; return false; } if ((uint32_t)t - start > 0x10000) return false; continue; }
        out.push_back((uint32_t)t); }
    return !out.empty();
}

// Recursive descent from `start`, never entering `known` and never past `limit`.
// Returns false when the bytes do not look like a function (see the header rules).
struct DescentOut { uint32_t end = 0; std::vector<uint32_t> calls, tails, leas, jccs; };
// strict (gap sweep, nothing references the start): additionally reject opcode 0x00
// (`add r/m8,r8` -- what zero-padded and RVA-table bytes decode to; compilers almost
// never emit it).
inline bool Descend(csh h, const Img& img, const Ranges& known, uint32_t start, uint32_t limit, DescentOut& out, bool strict = false) {
    out = DescentOut(); out.end = start;
    std::vector<uint32_t> work{ start }; std::set<uint32_t> seen;
    bool sawTerm = false; size_t budget = 6000;
    cs_insn* in = cs_malloc(h);
    bool ok = true;
    std::vector<RecInsn> run; std::set<int> baseRegs; std::set<uint32_t> arms;
    while (!work.empty() && ok) {
        uint32_t a = work.back(); work.pop_back();
        run.clear();
        const bool armPath = arms.count(a) != 0;
        for (;;) {
            // ran into another function; a switch arm is best effort (the table is credible, the decode
            // of one arm running into a neighbour must not reject the whole function)
            if (a >= limit || (a != start && known.covered(a))) { if (!armPath) ok = false; break; }
            if (!seen.insert(a).second) break;
            if (!budget--) { ok = false; break; }
            size_t avail = 0; const uint8_t* p = img.at(a, avail);
            if (!p) { ok = false; break; }
            if (a == start && avail >= 2 && p[0] == 0 && p[1] == 0) { ok = false; break; }      // zero fill
            const uint8_t* q = p; size_t sz = (std::min)(avail, (size_t)16); uint64_t addr = img.base + a;
            if (!cs_disasm_iter(h, &q, &sz, &addr, in)) { ok = false; break; }
            if (BadInsn(in->id)) { ok = false; break; }
            if (strict && in->bytes[0] == 0x00) { ok = false; break; }
            uint32_t next = a + in->size;
            if (next > out.end) out.end = next;
            const cs_x86& x = in->detail->x86;
            if (run.size() >= 16) run.erase(run.begin());
            run.push_back(RecInsn{ in->id, x, in->address, in->size });
            auto immTgt = [&](uint32_t& t) -> bool {
                if (x.op_count >= 1 && x.operands[0].type == X86_OP_IMM) { t = (uint32_t)((uint64_t)x.operands[0].imm - img.base); return true; }
                return false; };
            for (int k = 0; k < x.op_count; ++k) {
                const cs_x86_op& o = x.operands[k];
                if (in->id == X86_INS_LEA && o.type == X86_OP_MEM && o.mem.base == X86_REG_RIP) {
                    uint32_t t = (uint32_t)(in->address + in->size + o.mem.disp - img.base);
                    if (img.isExec(t)) out.leas.push_back(t);
                    if (in->address + in->size + o.mem.disp == img.base && x.operands[0].type == X86_OP_REG) baseRegs.insert(GprIdx(x.operands[0].reg)); }
            }
            if (in->id == X86_INS_RET) { sawTerm = true; break; }
            if (in->id == X86_INS_INT3) {
                // `int3` is padding (ends the function) when more padding or an aligned start
                // follows; a lone `int3` followed by code is __debugbreak() inside the body.
                size_t av2 = 0; const uint8_t* nx = img.at(next, av2);
                if (!nx || !av2 || *nx == 0xCC || (next & 15) == 0) { sawTerm = true; break; }
                a = next; continue;
            }
            if (in->id == X86_INS_UD2) { sawTerm = true; break; }
            if (in->id == X86_INS_CALL) { uint32_t t; if (immTgt(t) && img.isExec(t)) out.calls.push_back(t); a = next; continue; }
            if (in->id == X86_INS_JMP) {
                uint32_t t;
                if (immTgt(t)) {
                    if (t >= start && t < limit && !known.covered(t)) { a = t; run.clear(); continue; }   // intra-function jump
                    if (img.isExec(t)) out.tails.push_back(t);
                } else {   // a switch: follow its jump table's cases
                    std::vector<uint32_t> cases;
                    if (DescentJumpTable(img, run, baseRegs, start, limit, cases))
                        for (uint32_t c : cases) if (!known.covered(c)) { work.push_back(c); arms.insert(c); }
                }
                sawTerm = true; break;                                                   // tail call / indirect jmp
            }
            if (IsJcc(in->id)) {
                uint32_t t;
                if (immTgt(t) && t >= start && t < limit && !known.covered(t)) work.push_back(t);
                else if (immTgt(t) && img.isExec(t)) out.jccs.push_back(t);
                a = next; continue;
            }
            a = next;
        }
    }
    cs_free(in, 1);
    return ok && sawTerm && out.end > start;
}

inline int Jobs() { unsigned hw = std::thread::hardware_concurrency(); int j = hw > 3 ? (int)hw - 2 : 1; return j > 16 ? 16 : j; }

template <class F> inline void ParallelFor(size_t n, F f) {
    std::atomic<size_t> next{ 0 };
    auto w = [&]() { csh h = 0; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) return;
        cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
        for (;;) { size_t i = next.fetch_add(1); if (i >= n) break; f(h, i); }
        cs_close(&h); };
    int J = Jobs(); if (n < 64) J = 1;
    if (J <= 1) { w(); return; }
    std::vector<std::thread> ts; for (int i = 0; i < J; ++i) ts.emplace_back(w); for (auto& t : ts) t.join();
}

// Linear decode of a known function: call / tail-jmp / lea-of-code targets.
inline void HarvestRefs(csh h, const Img& img, uint32_t b, uint32_t e, std::vector<std::pair<uint32_t, uint32_t>>& out) {
    size_t avail = 0; const uint8_t* p = img.at(b, avail); if (!p) return;
    size_t sz = (std::min)(avail, (size_t)(e - b)); uint64_t addr = img.base + b;
    cs_insn* in = cs_malloc(h);
    while (sz) {
        if (!cs_disasm_iter(h, &p, &sz, &addr, in)) { ++p; --sz; ++addr; continue; }
        const cs_x86& x = in->detail->x86;
        if ((in->id == X86_INS_CALL || in->id == X86_INS_JMP || IsJcc(in->id)) && x.op_count == 1 && x.operands[0].type == X86_OP_IMM) {
            uint32_t t = (uint32_t)((uint64_t)x.operands[0].imm - img.base);
            if (in->id == X86_INS_CALL) out.push_back({ t, DF_CALL });
            else if (t < b || t >= e) out.push_back({ t, (in->id == X86_INS_JMP ? DF_JMP : DF_JCC) | (t == e ? DF_CONT : 0u) });
        } else if (in->id == X86_INS_LEA && x.op_count == 2 && x.operands[1].type == X86_OP_MEM && x.operands[1].mem.base == X86_REG_RIP) {
            out.push_back({ (uint32_t)(in->address + in->size + x.operands[1].mem.disp - img.base), DF_LEA });
        }
    }
    cs_free(in, 1);
}

// The driver. `pdata` = coalesced .pdata functions; `exports` = export RVAs.
// Returns ONLY the newly discovered functions (never a .pdata one), sorted.
inline std::vector<Fn> Discover(const std::vector<uint8_t>& bytes, const std::vector<decpp::Sec>& secs, uint64_t base,
                                const std::vector<std::pair<uint32_t, uint32_t>>& pdata,
                                const std::vector<uint32_t>& exports) {
    Img img(bytes, secs, base);
    Ranges known; known.v = pdata; known.finish();
    std::map<uint32_t, uint32_t> cand;                     // rva -> provenance mask
    std::map<uint32_t, std::set<uint32_t>> jsrc;           // rva -> functions that jmp/jcc to it
    auto offer = [&](uint32_t t, uint32_t how) { if (img.isExec(t) && !known.covered(t)) cand[t] |= how; };

    // 1. references out of every .pdata function
    { std::vector<std::vector<std::pair<uint32_t, uint32_t>>> per(known.v.size());
      ParallelFor(known.v.size(), [&](csh h, size_t i) { HarvestRefs(h, img, known.v[i].first, known.v[i].second, per[i]); });
      for (size_t i = 0; i < per.size(); ++i) for (auto& r : per[i]) {
          offer(r.first, r.second);
          if (r.second & (DF_JMP | DF_JCC)) jsrc[r.first].insert(known.v[i].first); } }
    // 2. 8-byte code pointers in initialized, non-executable data (vtables, callback tables)
    for (auto& sc : secs) {
        if ((sc.chars & 0x20000000u) || !(sc.chars & 0x40u) || !sc.rawsize) continue;
        long long o = decpp::rvaToOff(secs, sc.va); if (o < 0) continue;
        size_t n = (std::min)((size_t)sc.rawsize, bytes.size() - (size_t)o);
        for (size_t i = 0; i + 8 <= n; i += 8) {
            uint64_t v; std::memcpy(&v, &bytes[(size_t)o + i], 8);
            if (v < base || v - base > 0xFFFFFFFFull) continue;
            offer((uint32_t)(v - base), DF_PTR);
        }
    }
    for (uint32_t x : exports) offer(x, DF_EXPORT);

    // 3. validate every referenced candidate (and harvest further references from the
    //    accepted ones: a leaf found by a call can itself tail-call another leaf)
    std::map<uint32_t, Fn> acc;                           // accepted: rva -> fn (end = descent extent)
    std::set<uint32_t> tried;
    for (int round = 0; round < 6; ++round) {
        std::vector<uint32_t> todo; for (auto& kv : cand) if (!tried.count(kv.first)) todo.push_back(kv.first);
        if (todo.empty()) break;
        for (uint32_t t : todo) tried.insert(t);
        std::vector<DescentOut> outs(todo.size()); std::vector<char> ok(todo.size(), 0);
        ParallelFor(todo.size(), [&](csh h, size_t i) {
            uint32_t lim = known.nextStart(todo[i]); if (lim - todo[i] > 0x10000) lim = todo[i] + 0x10000;
            ok[i] = Descend(h, img, known, todo[i], lim, outs[i]) ? 1 : 0; });
        for (size_t i = 0; i < todo.size(); ++i) {
            if (!ok[i]) continue;
            acc[todo[i]] = Fn{ todo[i], outs[i].end, cand[todo[i]] };
            for (uint32_t c : outs[i].calls) offer(c, DF_CALL);
            for (uint32_t c : outs[i].tails) { offer(c, DF_JMP); jsrc[c].insert(todo[i]); }
            for (uint32_t c : outs[i].jccs) { offer(c, DF_JCC); jsrc[c].insert(todo[i]); }
            for (uint32_t c : outs[i].leas) offer(c, DF_LEA);
        }
    }
    for (auto& kv : acc) kv.second.how = cand[kv.first];
    // Pieces of another function, not functions: code reached ONLY by jumps from one
    // function, either at its exact end (the body continues past its .pdata range:
    // hand-written thunks, `jmp short $+2; jmp rax`) or only by conditional jumps out
    // of it (an out-of-line block of that function). An unconditional jmp alone is a
    // tail call: kept a function.
    std::vector<uint32_t> jccOnly;   // reached only by conditional jumps from several functions: shared code, not a start
    for (auto& kv : acc) {
        Fn& f = kv.second;
        auto js = jsrc.find(f.b);
        if ((f.how & ~(DF_JCC | DF_CONT)) == 0 && (js == jsrc.end() || js->second.size() != 1)) { jccOnly.push_back(f.b); continue; }
        if (js == jsrc.end() || js->second.size() != 1) continue;
        if (f.how & ~(DF_JMP | DF_JCC | DF_CONT)) continue;
        if (f.how & DF_CONT) { f.how |= DF_EXTEND; f.parent = *js->second.begin(); }
        else if (f.how == DF_JCC) { f.how |= DF_CHUNK; f.parent = *js->second.begin(); }
    }
    for (uint32_t b : jccOnly) acc.erase(b);

    // 4. gap sweep: code between known functions that nothing visibly references
    {   Ranges k2 = known; for (auto& kv : acc) k2.v.push_back({ kv.second.b, kv.second.e }); k2.finish();
        std::vector<std::pair<uint32_t, uint32_t>> gaps;
        for (auto& ex : img.exec) {
            uint32_t pos = ex.first;
            auto it = std::lower_bound(k2.v.begin(), k2.v.end(), std::make_pair(ex.first, 0u));
            if (it != k2.v.begin()) { auto pv = it - 1; if (pv->second > pos) pos = pv->second; }
            for (; it != k2.v.end() && it->first < ex.second; ++it) {
                if (it->first > pos) gaps.push_back({ pos, it->first });
                if (it->second > pos) pos = it->second; }
            if (pos < ex.second) gaps.push_back({ pos, ex.second });
        }
        std::vector<std::vector<Fn>> per(gaps.size());
        ParallelFor(gaps.size(), [&](csh h, size_t gi) {
            uint32_t pos = gaps[gi].first, end = gaps[gi].second;
            while (pos < end) {
                size_t avail = 0; const uint8_t* p = img.at(pos, avail); if (!p) break;
                if (*p == 0xCC || *p == 0x90 || *p == 0x00) { ++pos; continue; }        // padding
                // a switch JUMP TABLE parked between functions: consecutive 4-byte RVAs into code
                { uint32_t pos2 = pos; int n = 0;
                  while (pos2 + 4 <= end) { size_t av = 0; const uint8_t* q = img.at(pos2, av); if (!q || av < 4) break;
                      uint32_t v; std::memcpy(&v, q, 4);
                      // entries point BACK into the switch's own function, just before the table
                      if (!img.isExec(v) || v >= pos || pos - v > 0x10000) break;
                      pos2 += 4; ++n; }
                  if (n >= 2) { pos = pos2; continue; } }
                DescentOut d;
                if (Descend(h, img, k2, pos, end, d, /*strict=*/true)) { per[gi].push_back(Fn{ pos, d.end, DF_GAP }); pos = d.end; continue; }
                // not code: skip to the next padding run, then past it
                while (pos < end) { size_t av = 0; const uint8_t* q = img.at(pos, av); if (!q || *q == 0xCC) break; ++pos; }
            }
        });
        for (auto& v : per) for (auto& f : v) { auto it = acc.find(f.b); if (it == acc.end()) acc[f.b] = f; else it->second.how |= DF_GAP; }
    }

    // 5. ends: never past the next start of ANY function
    //    A chunk / continuation is not a start that cuts a function: one that lies inside another
    //    function's body (a jcc into the middle of shared code, or a misdecode) is dropped instead.
    auto piece = [](const Fn& f) { return (f.how & (DF_CHUNK | DF_EXTEND)) != 0; };
    std::vector<uint32_t> allStarts; for (auto& r : known.v) allStarts.push_back(r.first);
    for (auto& kv : acc) if (!piece(kv.second)) allStarts.push_back(kv.first);
    std::sort(allStarts.begin(), allStarts.end());
    std::vector<Fn> res;
    for (auto& kv : acc) {
        Fn f = kv.second;
        auto it = std::upper_bound(allStarts.begin(), allStarts.end(), f.b);
        if (it != allStarts.end() && *it < f.e) f.e = *it;
        if (f.e > f.b) res.push_back(f);
    }
    {   Ranges body; for (auto& f : res) if (!piece(f)) body.v.push_back({ f.b, f.e }); body.finish();
        std::vector<Fn> kept; kept.reserve(res.size());
        for (auto& f : res) if (!piece(f) || !body.covered(f.b)) kept.push_back(f);
        res.swap(kept);
        // pieces end at the next piece too
        for (size_t i = 0; i + 1 < res.size(); ++i) if (piece(res[i]) && res[i + 1].b < res[i].e) res[i].e = res[i + 1].b;
    }
    // 6. SEH __except filter / handler funclets (__C_specific_handler scope tables): each is
    //    its OWN .pdata function, so we keep it standalone and addressable (as Ghidra does, e.g.
    //    $filt$/$fin$) and only record its scope-table owner as a `parent` link via DF_SEH (no
    //    DF_CHUNK). Folding them into the owner (as IDA renders them) silently removed real
    //    .pdata functions and made `func <funclet>` decompile the owner far away; standalone
    //    keeps every funclet reachable by entry/func/xref. (C++ catch / unwind funclets: unchanged.)
    {   size_t pdOff = 0, nent = 0;
        auto rd = [&](uint32_t r) -> uint32_t { long long o = decpp::rvaToOff(secs, r); uint32_t v = 0;
            if (o >= 0 && (size_t)o + 4 <= bytes.size()) std::memcpy(&v, &bytes[(size_t)o], 4); return v; };
        auto rb = [&](uint32_t r) -> uint8_t { long long o = decpp::rvaToOff(secs, r); return (o >= 0 && (size_t)o < bytes.size()) ? bytes[(size_t)o] : 0; };
        std::map<uint32_t, uint32_t> pend;   // pdata entry begin -> end
        if (decpp::pdataArray(bytes, secs, pdOff, nent)) {
            for (size_t i = 0; i < nent; ++i) { uint32_t b = 0, e = 0; std::memcpy(&b, &bytes[pdOff + i * 12], 4); std::memcpy(&e, &bytes[pdOff + i * 12 + 4], 4); pend[b] = e; }
            std::set<uint32_t> done;
            for (size_t i = 0; i < nent; ++i) {
                uint32_t b = 0, u = 0; std::memcpy(&b, &bytes[pdOff + i * 12], 4); std::memcpy(&u, &bytes[pdOff + i * 12 + 8], 4);
                uint8_t fl = rb(u) >> 3; if (!(fl & 3) || (fl & 4)) continue;
                auto ow = std::upper_bound(known.v.begin(), known.v.end(), std::make_pair(b, 0xFFFFFFFFu));
                if (ow == known.v.begin()) continue; --ow; if (b < ow->first || b >= ow->second) continue;
                uint32_t fb = ow->first, fe = ow->second;
                uint32_t ld = u + 4 + ((rb(u + 2) + 1u) & ~1u) * 2 + 4, n = rd(ld);
                if (n == 0 || n > 512) continue;
                bool scope = true;
                for (uint32_t k = 0; k < n && scope; ++k) { uint32_t sb = rd(ld + 4 + 16 * k), se = rd(ld + 8 + 16 * k);
                    if (!(sb >= fb && sb < se && se <= fe)) scope = false; }
                if (!scope) continue;
                for (uint32_t k = 0; k < n; ++k) for (uint32_t off : { 12u, 16u }) {
                    uint32_t h = rd(ld + off + 16 * k);
                    auto pe = pend.find(h);
                    if (h <= 1 || pe == pend.end() || (h >= fb && h < fe) || !done.insert(h).second) continue;
                    auto fk = std::lower_bound(known.v.begin(), known.v.end(), std::make_pair(h, 0u));
                    uint32_t he = (fk != known.v.end() && fk->first == h) ? fk->second : pe->second;
                    res.push_back(Fn{ h, he, DF_SEH, fb });   // DF_SEH only (no DF_CHUNK): keep the funclet as its own function, with `parent`=owner recorded for display
                }
            }
            std::sort(res.begin(), res.end(), [](const Fn& x, const Fn& y) { return x.b < y.b; });
        } }
    return res;
}

} // namespace nadisc
