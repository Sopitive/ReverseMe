#pragma once
#include "platform_compat.h"   // F1 shim: fixed-width ints + <cstdint>/<cstdio>/<cstring>/<cstdlib> (LLP64/wchar landmines)
#include "help/Help.h"   // UsageHint: usage errors exit 2 and point at `reverseme help <verb>`
// ---------------------------------------------------------------------------
// guards / whynot — PRECONDITION and SILENT-NO-OP analysis.
//
// The question this exists to answer is NOT "is F reachable" (that is `reach`,
// and it is a strictly weaker question). It is the expensive one:
//
//     "F is clearly present and reachable, it ran, every indicator said
//      success — so why did nothing happen?"
//
// The answer is almost always a quiet predicate: either upstream (a dominating
// branch turned the call into a road not taken) or inside F itself (a guard
// clause jumped straight to the epilogue). `guards` reports both:
//
//   1. CALL-SITE PRECONDITIONS. For each call site of the target, every
//      conditional branch that DOMINATES the call, with the direction it must
//      go, decoded from raw bytes and rendered as a field/global expression.
//      Only dominating branches are reported as MUST-hold; branches that merely
//      lie on some path are reported separately and never conflated.
//
//   2. SILENT NO-OP PATHS. Paths through the target itself from entry to a
//      return that perform no store and no call — i.e. "it ran and did nothing"
//      — each with the predicate chain that selects it and what that predicate
//      reads, so it can be checked at runtime.
//
// CORRECTNESS RULES enforced here, because a previous bug in the raw disasm
// path dropped `jne`/`jmp` instructions and INVERTED a control-flow reading:
//
//   * every instruction is decoded from raw bytes by recursive descent, and the
//     decode is AUDITED: counts of conditional / unconditional / indirect
//     branches and returns are printed, and any decode failure or unresolved
//     indirect branch is reported explicitly with its address. Truncation is
//     always announced with counts. Nothing is ever silently dropped.
//   * polarity is derived from the jcc condition code composed with whether the
//     edge that reaches the call is the TAKEN or the FALL-THROUGH edge. Both the
//     compare bytes and the branch bytes are printed so a human can check.
//   * a predicate whose flag source is not a recognised compare form, or whose
//     operand provenance cannot be established, prints `unknown` WITH THE
//     REASON. Nothing is invented.
//
// Included from Cli.cpp after ReachAnalysis.h (it reuses reachpp::Ctx so that
// call-site enumeration is identical to what `reach` reports — users pivot
// between these verbs constantly and inconsistency between them is a bug).
// ---------------------------------------------------------------------------

namespace guardpp {

// ===========================================================================
// 1. Instruction model — decoded once from raw bytes, kept in full.
// ===========================================================================

struct Op {
    int      type   = 0;          // X86_OP_*
    unsigned reg    = 0;
    int64_t  imm    = 0;
    unsigned mbase  = 0, midx = 0;
    int      mscale = 1;
    int64_t  mdisp  = 0;
    uint8_t  size   = 0;          // operand size in bytes
    uint8_t  access = 0;          // CS_AC_READ / CS_AC_WRITE
};

struct Ins {
    uint64_t addr = 0;
    uint8_t  size = 0;
    unsigned id   = 0;
    std::string mnem, opstr;
    std::vector<uint8_t> raw;
    std::vector<Op> ops;
    bool isCond = false, isUncondJmp = false, isCall = false, isRet = false, isIndirect = false;
    bool writesMemNonStack = false;      // a real store (not a stack spill)
    bool writesMemStack    = false;
    uint64_t target = 0;                 // immediate branch/call target (0 = none)
    bool hasTarget = false;
    // For a computed `jmp reg` whose MSVC RVA jump table was recovered: the concrete
    // case targets. Empty means the dispatch is genuinely unresolved, and the audit
    // says so rather than pretending the successors are known.
    std::vector<uint64_t> jtTargets;

    std::string text() const { return opstr.empty() ? mnem : mnem + " " + opstr; }
    std::string rawHex() const {
        std::string s;
        char b[8];
        for (size_t i = 0; i < raw.size(); ++i) { std::snprintf(b, sizeof b, "%02X", raw[i]); if (i) s += ' '; s += b; }
        return s;
    }
};

struct Block {
    uint64_t entry = 0;
    size_t first = 0, last = 0;          // inclusive instruction indices
    std::vector<int> succs;              // block indices
    int takenSucc = -1, fallSucc = -1;   // for conditional terminators
    bool condTerm = false;
    bool retTerm = false;
    bool indirectTerm = false;           // unresolved computed jump: successors UNKNOWN
    bool tailJmpTerm = false;            // jmp outside the function (tail call)
    uint64_t tailTarget = 0;
    bool hasWork = false;                // contains a real store or a call
};

// A bitset over blocks; small functions dominate the corpus so a word vector is plenty.
struct BitSet {
    std::vector<uint64_t> w;
    void init(size_t n, bool all) { w.assign((n + 63) / 64, all ? ~0ull : 0ull); }
    void set(size_t i) { w[i >> 6] |= (1ull << (i & 63)); }
    bool test(size_t i) const { return (w[i >> 6] >> (i & 63)) & 1ull; }
    // returns true if changed
    bool intersectWith(const BitSet& o) {
        bool ch = false;
        for (size_t i = 0; i < w.size(); ++i) { uint64_t v = w[i] & o.w[i]; if (v != w[i]) { w[i] = v; ch = true; } }
        return ch;
    }
    size_t count() const { size_t c = 0; for (uint64_t v : w) { while (v) { v &= v - 1; ++c; } } return c; }
};

// ---- decode audit: the anti-"silently dropped a branch" record ----
struct Audit {
    size_t insns = 0, cond = 0, uncond = 0, indirect = 0, calls = 0, rets = 0;
    size_t decodeFailures = 0;
    std::vector<uint64_t> failAddrs;
    std::vector<uint64_t> indirectAddrs;      // computed jumps: control flow beyond them is UNKNOWN
    std::vector<uint64_t> outOfRangeTargets;  // branch targets outside the function bounds
    size_t jumpTablesResolved = 0;            // computed jumps recovered to concrete targets
    size_t jumpTableTargets = 0;
    bool boundsFromPdata = false;
    bool hitInsnCap = false;
    // The requested address is INSIDE a larger .pdata function rather than at its start.
    // Analysis then covers only the tail from that address, so predicates established
    // earlier in the owner are invisible. Reporting this prevents a partial precondition
    // list being mistaken for a complete one.
    bool midFunction = false;
    uint32_t ownerFn = 0;
};

struct FnCfg {
    uint32_t rva = 0, lo = 0, hi = 0;
    std::string name;
    std::vector<Ins> ins;
    std::map<uint64_t, size_t> byAddr;
    std::vector<Block> blocks;
    std::map<uint64_t, int> blockOfEntry;
    std::vector<std::vector<int>> preds;
    std::vector<BitSet> dom;
    std::vector<int> domDepth;
    Audit audit;
    bool ok = false;
    std::string error;

    int blockContaining(uint64_t addr) const {
        for (size_t b = 0; b < blocks.size(); ++b) {
            const Block& B = blocks[b];
            if (addr >= ins[B.first].addr && addr <= ins[B.last].addr) {
                // must be an exact instruction boundary to be meaningful
                if (byAddr.count(addr)) return (int)b;
            }
        }
        return -1;
    }
};

// ===========================================================================
// 2. Recursive-descent decode from raw bytes.
// ===========================================================================

static bool IsCondJcc(unsigned id) {
    switch (id) {
        case X86_INS_JAE: case X86_INS_JA:  case X86_INS_JBE: case X86_INS_JB:
        case X86_INS_JE:  case X86_INS_JGE: case X86_INS_JG:  case X86_INS_JLE:
        case X86_INS_JL:  case X86_INS_JNE: case X86_INS_JNO: case X86_INS_JNP:
        case X86_INS_JNS: case X86_INS_JO:  case X86_INS_JP:  case X86_INS_JS:
        case X86_INS_JCXZ: case X86_INS_JECXZ: case X86_INS_JRCXZ:
        case X86_INS_LOOP: case X86_INS_LOOPE: case X86_INS_LOOPNE:
            return true;
        default: return false;
    }
}

static bool IsRetLike(unsigned id) {
    return id == X86_INS_RET || id == X86_INS_RETF || id == X86_INS_RETFQ ||
           id == X86_INS_IRET || id == X86_INS_IRETD || id == X86_INS_IRETQ;
}

// A hard stop: execution cannot fall through past these.
static bool IsTrap(unsigned id) {
    return id == X86_INS_UD2 || id == X86_INS_UD0 || id == X86_INS_UD1 || id == X86_INS_INT3;
}

static bool IsStackReg(unsigned r) { return r == X86_REG_RSP || r == X86_REG_ESP || r == X86_REG_RBP || r == X86_REG_EBP; }

// GP register file index (rax..r15), width-insensitive. Returns -1 for anything
// that is not a plain 64/32/16/8-bit GP register, and for AH/BH/CH/DH which
// alias a HIGH byte and must never be silently treated as the parent register.
static int GpIndex(unsigned r) {
    switch (r) {
        case X86_REG_RAX: case X86_REG_EAX: case X86_REG_AX: case X86_REG_AL: return 0;
        case X86_REG_RCX: case X86_REG_ECX: case X86_REG_CX: case X86_REG_CL: return 1;
        case X86_REG_RDX: case X86_REG_EDX: case X86_REG_DX: case X86_REG_DL: return 2;
        case X86_REG_RBX: case X86_REG_EBX: case X86_REG_BX: case X86_REG_BL: return 3;
        case X86_REG_RSP: case X86_REG_ESP: case X86_REG_SP: case X86_REG_SPL: return 4;
        case X86_REG_RBP: case X86_REG_EBP: case X86_REG_BP: case X86_REG_BPL: return 5;
        case X86_REG_RSI: case X86_REG_ESI: case X86_REG_SI: case X86_REG_SIL: return 6;
        case X86_REG_RDI: case X86_REG_EDI: case X86_REG_DI: case X86_REG_DIL: return 7;
        case X86_REG_R8:  case X86_REG_R8D:  case X86_REG_R8W:  case X86_REG_R8B:  return 8;
        case X86_REG_R9:  case X86_REG_R9D:  case X86_REG_R9W:  case X86_REG_R9B:  return 9;
        case X86_REG_R10: case X86_REG_R10D: case X86_REG_R10W: case X86_REG_R10B: return 10;
        case X86_REG_R11: case X86_REG_R11D: case X86_REG_R11W: case X86_REG_R11B: return 11;
        case X86_REG_R12: case X86_REG_R12D: case X86_REG_R12W: case X86_REG_R12B: return 12;
        case X86_REG_R13: case X86_REG_R13D: case X86_REG_R13W: case X86_REG_R13B: return 13;
        case X86_REG_R14: case X86_REG_R14D: case X86_REG_R14W: case X86_REG_R14B: return 14;
        case X86_REG_R15: case X86_REG_R15D: case X86_REG_R15W: case X86_REG_R15B: return 15;
        default: return -1;
    }
}

static const char* GpName64(int i) {
    static const char* n[16] = { "rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
                                 "r8","r9","r10","r11","r12","r13","r14","r15" };
    return (i >= 0 && i < 16) ? n[i] : "?";
}

// Recover an MSVC x64 RVA jump table for a computed `jmp reg`.
//
// The canonical shape, emitted for a dense switch, is
//     cmp   eax, N                      ; bound check
//     ja    default
//     lea   rBase, [rip-K]              ; or `mov ebx, imageBaseRva` style
//     mov   ecx, [rBase + rIdx*4 + TBL] ; TBL is an RVA of the table
//     add   rcx, rBase
//     jmp   rcx
// The table entries are 32-bit RVAs relative to the SAME base register, so the
// concrete case targets are base + entry. Recovering them turns a whole switch arm
// from "control flow past here is UNKNOWN" into real analysable blocks.
//
// This only reports targets that land inside the function bounds and decode as code.
// If the shape is not matched, NOTHING is returned and the caller reports the jump as
// unresolved — a wrong guess here would be worse than an honest gap.
static void ResolveJumpTable(const PeGeom& g, const std::vector<Ins>& sofar, uint32_t lo, uint32_t hi,
                             uint32_t bound, std::vector<uint64_t>& out) {
    // Walk back a few instructions from the jmp looking for the table load.
    int64_t tblDisp = -1;
    size_t scanned = 0;
    for (size_t i = sofar.size(); i-- > 0 && scanned < 12; ++scanned) {
        const Ins& I = sofar[i];
        if (I.id != X86_INS_MOV || I.ops.size() < 2) continue;
        const Op& src = I.ops[1];
        if (src.type != X86_OP_MEM) continue;
        if (src.midx == X86_REG_INVALID || src.mscale != 4) continue;   // [base + idx*4 + disp]
        if (src.mdisp <= 0) continue;
        tblDisp = src.mdisp;
        break;
    }
    if (tblDisp < 0) return;
    uint32_t tbl = (uint32_t)tblDisp;
    const ExSec* s = g.secOf(tbl);
    if (!s) return;
    // Entry count. The `cmp eax, N` bound gives N inclusive, so N+1 cases -- but MSVC
    // OMITS the bound check whenever it can prove the index is already in range (e.g.
    // `test eax,eax / je case0 ; dec eax ; jmp [tbl+eax*4]`). Requiring the `cmp` used to
    // make the whole dispatch unresolvable, which silently amputated the CFG: in
    // sub_1805220E0 that lost 7 of its call sites, and every verb built on this decoder
    // then reported them as "reachable only through an unrecovered computed branch".
    // So when there is no bound, PROBE and let entry validation decide the count.
    bool probing = (bound == 0);
    uint32_t count = probing ? 512u : bound + 1;
    if (count > 512) count = 512;
    for (uint32_t k = 0; k < count; ++k) {
        long long fo = g.fileOffOf(tbl + k * 4);
        if (fo < 0 || (size_t)fo + 4 > g.img.size()) break;
        uint32_t e; memcpy(&e, &g.img[(size_t)fo], 4);
        // Entries are RVAs relative to the module base in this idiom. Stop -- never
        // guess past -- the first entry that is not a plausible in-function target.
        if (e < lo || e >= hi) break;                  // outside the function: end of table
        if (tbl >= lo && tbl < hi && e >= tbl) break;  // ran into the table's own bytes
        out.push_back(g.base + e);
    }
    // A single lone plausible entry found without a bound is a coincidence, not a table.
    if (probing && out.size() < 2) out.clear();
}

// Decode a function by RECURSIVE DESCENT (never linear sweep past a terminator:
// that is how alignment padding and jump tables get decoded as instructions).
// Bounds come from .pdata where available; otherwise the next .pdata begin caps it.
static void DecodeFn(const PeGeom& g, uint32_t rva, FnCfg& fn, size_t insnCap = 20000) {
    fn.rva = rva;
    std::vector<decpp::Sec> ds;
    for (auto& s : g.secs) ds.push_back({ s.va, s.vs, s.rp, s.rs, s.ch });
    uint32_t lo = rva, hi = 0;
    if (decpp::pdataBounds(g.img, ds, rva, lo, hi)) {
        fn.audit.boundsFromPdata = true;
        if (lo != rva) {
            // Mid-function entry: analysis covers only [rva, hi), so anything the owner
            // established before rva is NOT visible. Say so rather than imply completeness.
            fn.audit.midFunction = true;
            fn.audit.ownerFn = lo;
            lo = rva;
        }
    } else {
        lo = rva;
        hi = decpp::nextPdataBegin(g.img, ds, rva, rva + 0x8000);
    }
    fn.lo = lo; fn.hi = hi;

    const ExSec* sec = g.secOf(rva);
    if (!sec || !(sec->ch & 0x20000000u)) { fn.error = "target rva is not in an executable section"; return; }

    csh h = 0;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) { fn.error = "capstone init failed"; return; }
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);

    std::set<uint64_t> seen;
    std::vector<uint64_t> work;
    work.push_back(g.base + rva);
    cs_insn* insn = cs_malloc(h);

    while (!work.empty()) {
        uint64_t va = work.back(); work.pop_back();
        for (;;) {
            if (seen.count(va)) break;
            uint32_t r = (uint32_t)(va - g.base);
            if (r < fn.lo || r >= fn.hi) break;
            long long fo = g.fileOffOf(r);
            if (fo < 0) { fn.audit.decodeFailures++; fn.audit.failAddrs.push_back(va); break; }
            if (fn.ins.size() >= insnCap) { fn.audit.hitInsnCap = true; break; }

            const uint8_t* code = g.img.data() + (size_t)fo;
            size_t left = g.img.size() - (size_t)fo;
            uint64_t addr = va;
            if (!cs_disasm_iter(h, &code, &left, &addr, insn)) {
                fn.audit.decodeFailures++; fn.audit.failAddrs.push_back(va); break;
            }
            seen.insert(va);

            Ins I;
            I.addr = insn->address; I.size = (uint8_t)insn->size; I.id = insn->id;
            I.mnem = insn->mnemonic; I.opstr = insn->op_str;
            I.raw.assign(insn->bytes, insn->bytes + insn->size);
            if (insn->detail) {
                cs_x86& d = insn->detail->x86;
                for (int k = 0; k < d.op_count; ++k) {
                    cs_x86_op& o = d.operands[k];
                    Op p;
                    p.type = o.type; p.size = (uint8_t)o.size; p.access = o.access;
                    if (o.type == X86_OP_REG) p.reg = o.reg;
                    else if (o.type == X86_OP_IMM) p.imm = o.imm;
                    else if (o.type == X86_OP_MEM) {
                        p.mbase = o.mem.base; p.midx = o.mem.index;
                        p.mscale = o.mem.scale; p.mdisp = o.mem.disp;
                        if (o.access & CS_AC_WRITE) {
                            if (IsStackReg(o.mem.base)) I.writesMemStack = true;
                            else I.writesMemNonStack = true;
                        }
                    }
                    I.ops.push_back(p);
                }
            }
            I.isCall = (insn->id == X86_INS_CALL);
            I.isRet  = IsRetLike(insn->id);
            I.isCond = IsCondJcc(insn->id);
            I.isUncondJmp = (insn->id == X86_INS_JMP);
            if ((I.isCall || I.isCond || I.isUncondJmp) && !I.ops.empty()) {
                if (I.ops[0].type == X86_OP_IMM) { I.target = (uint64_t)I.ops[0].imm; I.hasTarget = true; }
                else if (I.isCond || I.isUncondJmp) I.isIndirect = true;
            }
            // Computed jmp: try to recover the MSVC RVA jump table so the switch arms
            // become analysable instead of a blind spot. `bound` comes from the nearest
            // preceding `cmp <reg>, imm` that guards the dispatch.
            if (I.isUncondJmp && I.isIndirect) {
                uint32_t bound = 0;
                for (size_t k = fn.ins.size(); k-- > 0 && fn.ins.size() - k < 12; ) {
                    const Ins& P = fn.ins[k];
                    if (P.id == X86_INS_CMP && P.ops.size() >= 2 && P.ops[1].type == X86_OP_IMM &&
                        P.ops[1].imm > 0 && P.ops[1].imm < 512) { bound = (uint32_t)P.ops[1].imm; break; }
                }
                ResolveJumpTable(g, fn.ins, fn.lo, fn.hi, bound, I.jtTargets);
                std::sort(I.jtTargets.begin(), I.jtTargets.end());
                I.jtTargets.erase(std::unique(I.jtTargets.begin(), I.jtTargets.end()), I.jtTargets.end());
            }
            fn.ins.push_back(I);

            // ---- audit every control-flow instruction, without exception ----
            if (I.isCond) fn.audit.cond++;
            if (I.isUncondJmp) {
                if (I.isIndirect) {
                    if (I.jtTargets.empty()) { fn.audit.indirect++; fn.audit.indirectAddrs.push_back(I.addr); }
                    else { fn.audit.jumpTablesResolved++; fn.audit.jumpTableTargets += I.jtTargets.size(); }
                } else fn.audit.uncond++;
            }
            if (I.isCall) fn.audit.calls++;
            if (I.isRet) fn.audit.rets++;

            uint64_t next = I.addr + I.size;
            if (I.isRet || IsTrap(I.id)) break;
            if (I.isUncondJmp) {
                if (I.hasTarget) {
                    uint32_t tr = (uint32_t)(I.target - g.base);
                    if (tr >= fn.lo && tr < fn.hi) { va = I.target; continue; }
                    fn.audit.outOfRangeTargets.push_back(I.target);   // tail call
                } else if (!I.jtTargets.empty()) {
                    for (uint64_t t : I.jtTargets) work.push_back(t);  // recovered switch arms
                }
                break;   // indirect jmp with no recovered table: successors are UNKNOWN
            }
            if (I.isCond) {
                if (I.hasTarget) {
                    uint32_t tr = (uint32_t)(I.target - g.base);
                    if (tr >= fn.lo && tr < fn.hi) work.push_back(I.target);
                    else fn.audit.outOfRangeTargets.push_back(I.target);
                } else fn.audit.indirectAddrs.push_back(I.addr);
            }
            va = next;
        }
    }
    cs_free(insn, 1);
    cs_close(&h);

    fn.audit.insns = fn.ins.size();
    if (fn.ins.empty()) { fn.error = "no instructions decoded"; return; }

    std::sort(fn.ins.begin(), fn.ins.end(), [](const Ins& a, const Ins& b) { return a.addr < b.addr; });
    for (size_t i = 0; i < fn.ins.size(); ++i) fn.byAddr[fn.ins[i].addr] = i;

    // ---- leaders ----
    std::set<uint64_t> leaders;
    leaders.insert(fn.ins[0].addr);
    for (size_t i = 0; i < fn.ins.size(); ++i) {
        const Ins& I = fn.ins[i];
        bool term = I.isRet || I.isCond || I.isUncondJmp || IsTrap(I.id);
        if (I.hasTarget && (I.isCond || I.isUncondJmp) && fn.byAddr.count(I.target)) leaders.insert(I.target);
        for (uint64_t t : I.jtTargets) if (fn.byAddr.count(t)) leaders.insert(t);
        if (term && i + 1 < fn.ins.size()) leaders.insert(fn.ins[i + 1].addr);
        // a decoded gap (recursive descent skipped bytes) also starts a block
        if (i + 1 < fn.ins.size() && fn.ins[i].addr + fn.ins[i].size != fn.ins[i + 1].addr)
            leaders.insert(fn.ins[i + 1].addr);
    }

    // ---- blocks ----
    for (size_t i = 0; i < fn.ins.size(); ) {
        Block B; B.entry = fn.ins[i].addr; B.first = i;
        size_t j = i;
        for (;;) {
            const Ins& I = fn.ins[j];
            bool term = I.isRet || I.isCond || I.isUncondJmp || IsTrap(I.id);
            if (I.writesMemNonStack || I.isCall) B.hasWork = true;
            if (term) break;
            if (j + 1 >= fn.ins.size()) break;
            if (leaders.count(fn.ins[j + 1].addr)) break;
            ++j;
        }
        B.last = j;
        fn.blockOfEntry[B.entry] = (int)fn.blocks.size();
        fn.blocks.push_back(B);
        i = j + 1;
    }

    // ---- edges ----
    for (size_t b = 0; b < fn.blocks.size(); ++b) {
        Block& B = fn.blocks[b];
        const Ins& T = fn.ins[B.last];
        auto blockAt = [&](uint64_t a) -> int {
            auto it = fn.blockOfEntry.find(a);
            return it == fn.blockOfEntry.end() ? -1 : it->second;
        };
        if (T.isRet || IsTrap(T.id)) { B.retTerm = T.isRet; continue; }
        if (T.isUncondJmp) {
            if (T.hasTarget) {
                int s = blockAt(T.target);
                if (s >= 0) B.succs.push_back(s);
                else { B.tailJmpTerm = true; B.tailTarget = T.target; }
            } else if (!T.jtTargets.empty()) {
                // recovered switch: real successors, so this is NOT an unknown terminator
                for (uint64_t t : T.jtTargets) { int s = blockAt(t); if (s >= 0) B.succs.push_back(s); }
                std::sort(B.succs.begin(), B.succs.end());
                B.succs.erase(std::unique(B.succs.begin(), B.succs.end()), B.succs.end());
                if (B.succs.empty()) B.indirectTerm = true;
            } else B.indirectTerm = true;
            continue;
        }
        if (T.isCond) {
            B.condTerm = true;
            if (T.hasTarget) B.takenSucc = blockAt(T.target);
            else B.indirectTerm = true;
            if (B.last + 1 < fn.ins.size()) B.fallSucc = blockAt(fn.ins[B.last + 1].addr);
            if (B.takenSucc >= 0) B.succs.push_back(B.takenSucc);
            if (B.fallSucc >= 0 && B.fallSucc != B.takenSucc) B.succs.push_back(B.fallSucc);
            continue;
        }
        // fallthrough
        if (B.last + 1 < fn.ins.size()) {
            int s = blockAt(fn.ins[B.last + 1].addr);
            if (s >= 0) B.succs.push_back(s);
        }
    }

    fn.preds.assign(fn.blocks.size(), {});
    for (size_t b = 0; b < fn.blocks.size(); ++b)
        for (int s : fn.blocks[b].succs) fn.preds[s].push_back((int)b);

    // ---- dominators (iterative, over reverse postorder) ----
    size_t n = fn.blocks.size();
    std::vector<int> order; order.reserve(n);
    {
        std::vector<int> state(n, 0);
        std::vector<std::pair<int, size_t>> st;
        st.push_back({ 0, 0 }); state[0] = 1;
        std::vector<int> post;
        while (!st.empty()) {
            auto& top = st.back();
            if (top.second < fn.blocks[top.first].succs.size()) {
                int s = fn.blocks[top.first].succs[top.second++];
                if (!state[s]) { state[s] = 1; st.push_back({ s, 0 }); }
            } else { post.push_back(top.first); st.pop_back(); }
        }
        order.assign(post.rbegin(), post.rend());
    }
    std::vector<char> reach(n, 0);
    for (int b : order) reach[b] = 1;

    fn.dom.assign(n, {});
    for (size_t b = 0; b < n; ++b) fn.dom[b].init(n, reach[b] && b != 0);
    fn.dom[0].init(n, false); fn.dom[0].set(0);
    for (size_t b = 0; b < n; ++b) if (!reach[b]) { fn.dom[b].init(n, false); fn.dom[b].set(b); }

    bool changed = true;
    int guardIters = 0;
    while (changed && guardIters++ < 1000) {
        changed = false;
        for (int b : order) {
            if (b == 0) continue;
            BitSet nd; nd.init(n, true);
            bool any = false;
            for (int p : fn.preds[b]) {
                if (!reach[p]) continue;
                if (!any) { nd = fn.dom[p]; any = true; }
                else nd.intersectWith(fn.dom[p]);
            }
            if (!any) { nd.init(n, false); }
            nd.set(b);
            if (nd.w != fn.dom[b].w) { fn.dom[b] = nd; changed = true; }
        }
    }
    fn.domDepth.assign(n, 0);
    for (size_t b = 0; b < n; ++b) fn.domDepth[b] = (int)fn.dom[b].count();
    fn.ok = true;
}

// ===========================================================================
// 3. Operand / expression rendering with bounded backward provenance.
// ===========================================================================

struct Read {
    std::string kind;          // "field" | "global" | "stack" | "reg" | "imm"
    std::string baseReg;
    int64_t     off = 0;
    uint32_t    globalRva = 0;
    uint64_t    globalVa = 0;
    int         size = 0;
    std::string text;
};

struct ExprRes {
    std::string text;
    std::vector<Read> reads;
    bool exact = true;                 // false => widths/provenance approximated
    std::string note;
};

static std::string HexS(int64_t v) {
    char b[32];
    if (v < 0) std::snprintf(b, sizeof b, "-0x%llX", (unsigned long long)(-v));
    else std::snprintf(b, sizeof b, "0x%llX", (unsigned long long)v);
    return b;
}

static const char* RegName(csh h, unsigned r) { const char* n = cs_reg_name(h, r); return n ? n : "?"; }

// Render a memory operand. rip-relative resolves to `[base+0xRVA]` — deliberately
// the same shape `readstatic` / `fieldwrite` / `dataxref` take, so a predicate can
// be pasted straight into those verbs.
static ExprRes RenderMem(csh h, const PeGeom& g, const Ins& I, const Op& o) {
    ExprRes e;
    Read rd; rd.size = o.size;
    if (o.mbase == X86_REG_RIP) {
        uint64_t va = I.addr + I.size + (uint64_t)o.mdisp;
        uint32_t r = (uint32_t)(va - g.base);
        char b[64]; std::snprintf(b, sizeof b, "[base+0x%X]", r);
        e.text = b;
        rd.kind = "global"; rd.globalRva = r; rd.globalVa = va; rd.text = e.text;
        e.reads.push_back(rd);
        return e;
    }
    std::string s = "[";
    bool haveBase = (o.mbase != X86_REG_INVALID);
    if (haveBase) s += RegName(h, o.mbase);
    if (o.midx != X86_REG_INVALID) {
        if (haveBase) s += "+";
        s += RegName(h, o.midx);
        if (o.mscale > 1) s += "*" + std::to_string(o.mscale);
    }
    if (o.mdisp) { if (o.mdisp < 0) { s += "-0x"; char b[24]; std::snprintf(b, sizeof b, "%llX", (unsigned long long)(-o.mdisp)); s += b; } else { s += "+0x"; char b[24]; std::snprintf(b, sizeof b, "%llX", (unsigned long long)o.mdisp); s += b; } }
    else if (!haveBase && o.midx == X86_REG_INVALID) s += "0";
    s += "]";
    e.text = s;
    rd.kind = IsStackReg(o.mbase) ? "stack" : "field";
    rd.baseReg = haveBase ? RegName(h, o.mbase) : "";
    rd.off = o.mdisp;
    rd.text = s;
    e.reads.push_back(rd);
    return e;
}

// Find the instruction index that last defines GP register `gi`, searching
// backwards from `fromIdx-1` inside `blk`, then up SINGLE-predecessor chains only
// (a merge point makes the value path-dependent, and guessing there is exactly the
// kind of invention this tool must not do).
static bool FindDef(const FnCfg& fn, int blk, size_t fromIdx, int gi, int hops, size_t& outIdx, int& outBlk) {
    int b = blk;
    size_t i = fromIdx;
    for (int hop = 0; hop <= hops; ++hop) {
        const Block& B = fn.blocks[b];
        while (i > B.first) {
            --i;
            const Ins& I = fn.ins[i];
            for (const Op& o : I.ops)
                if (o.type == X86_OP_REG && (o.access & CS_AC_WRITE) && GpIndex(o.reg) == gi) {
                    outIdx = i; outBlk = b; return true;
                }
            // a call clobbers the volatile set; stop rather than reach past it
            if (I.isCall && (gi == 0 || gi == 1 || gi == 2 || gi == 8 || gi == 9 || gi == 10 || gi == 11)) return false;
        }
        if (i == B.first) {
            const Ins& I = fn.ins[i];
            bool def = false;
            for (const Op& o : I.ops)
                if (o.type == X86_OP_REG && (o.access & CS_AC_WRITE) && GpIndex(o.reg) == gi) def = true;
            if (def) { outIdx = i; outBlk = b; return true; }
        }
        if (fn.preds[b].size() != 1) return false;
        b = fn.preds[b][0];
        i = fn.blocks[b].last + 1;
    }
    return false;
}

static ExprRes ResolveOperand(csh h, const PeGeom& g, const FnCfg& fn, int blk, size_t idx, const Op& o, int depth);

// Resolve what a register HOLDS at instruction `idx` of block `blk`.
static ExprRes ResolveReg(csh h, const PeGeom& g, const FnCfg& fn, int blk, size_t idx, unsigned reg, uint8_t useSize, int depth) {
    ExprRes e;
    int gi = GpIndex(reg);
    if (gi < 0 || depth <= 0) {
        e.text = RegName(h, reg); e.exact = false;
        Read rd; rd.kind = "reg"; rd.text = e.text; e.reads.push_back(rd);
        if (depth <= 0) e.note = "provenance search depth exhausted";
        else e.note = "not a plain GP register (high-byte alias or non-GP)";
        return e;
    }
    size_t dIdx; int dBlk;
    if (!FindDef(fn, blk, idx, gi, 3, dIdx, dBlk)) {
        e.text = RegName(h, reg); e.exact = false;
        Read rd; rd.kind = "reg"; rd.text = e.text; e.reads.push_back(rd);
        e.note = "no single-path definition of " + std::string(GpName64(gi)) +
                 " inside the function (incoming argument, or value merges from several paths)";
        return e;
    }
    const Ins& D = fn.ins[dIdx];
    switch (D.id) {
        case X86_INS_MOV: case X86_INS_MOVZX: case X86_INS_MOVSX: case X86_INS_MOVSXD:
        case X86_INS_MOVABS: {
            if (D.ops.size() < 2) break;
            const Op& src = D.ops[1];
            if (src.type == X86_OP_MEM) {
                ExprRes m = RenderMem(h, g, D, src);
                if (useSize && src.size && useSize != src.size) {
                    m.exact = false;
                    char b[96]; std::snprintf(b, sizeof b, "loaded as %u byte(s), compared as %u", src.size, useSize);
                    m.note = b;
                }
                return m;
            }
            if (src.type == X86_OP_IMM) { e.text = HexS(src.imm); Read rd; rd.kind = "imm"; rd.text = e.text; e.reads.push_back(rd); return e; }
            if (src.type == X86_OP_REG) return ResolveReg(h, g, fn, dBlk, dIdx, src.reg, useSize, depth - 1);
            break;
        }
        case X86_INS_LEA: {
            if (D.ops.size() < 2 || D.ops[1].type != X86_OP_MEM) break;
            const Op& m = D.ops[1];
            if (m.mbase == X86_REG_RIP) { ExprRes r = RenderMem(h, g, D, m); r.text = "&" + r.text; return r; }
            std::string s;
            ExprRes bexp;
            if (m.mbase != X86_REG_INVALID) { bexp = ResolveReg(h, g, fn, dBlk, dIdx, m.mbase, 0, depth - 1); s = bexp.text; e.reads = bexp.reads; e.exact = bexp.exact; e.note = bexp.note; }
            if (m.midx != X86_REG_INVALID) {
                ExprRes ix = ResolveReg(h, g, fn, dBlk, dIdx, m.midx, 0, depth - 1);
                s += (s.empty() ? "" : " + ") + ix.text + (m.mscale > 1 ? "*" + std::to_string(m.mscale) : "");
                for (auto& r : ix.reads) e.reads.push_back(r);
                if (!ix.exact) e.exact = false;
            }
            if (m.mdisp) s += (m.mdisp < 0 ? " - " + HexS(-m.mdisp) : " + " + HexS(m.mdisp));
            e.text = "(" + s + ")";
            return e;
        }
        case X86_INS_XOR: {
            if (D.ops.size() >= 2 && D.ops[0].type == X86_OP_REG && D.ops[1].type == X86_OP_REG &&
                GpIndex(D.ops[0].reg) == GpIndex(D.ops[1].reg)) { e.text = "0"; Read rd; rd.kind = "imm"; rd.text = "0"; e.reads.push_back(rd); return e; }
            break;
        }
        case X86_INS_CALL: {
            char b[96];
            if (D.hasTarget) std::snprintf(b, sizeof b, "<retval of sub_%llX>", (unsigned long long)D.target);
            else std::snprintf(b, sizeof b, "<retval of indirect call @0x%llX>", (unsigned long long)D.addr);
            e.text = b; e.exact = false; e.note = "value is a call return; inspect that function";
            Read rd; rd.kind = "reg"; rd.text = b; e.reads.push_back(rd);
            return e;
        }
        default: break;
    }
    // Known def, but not a form we can faithfully render. Say so; do not guess.
    e.text = RegName(h, reg); e.exact = false;
    char b[160];
    std::snprintf(b, sizeof b, "defined at 0x%llX by `%s` (not a simple load/move; expression not reconstructed)",
                  (unsigned long long)D.addr, D.text().c_str());
    e.note = b;
    Read rd; rd.kind = "reg"; rd.text = e.text; e.reads.push_back(rd);
    return e;
}

static ExprRes ResolveOperand(csh h, const PeGeom& g, const FnCfg& fn, int blk, size_t idx, const Op& o, int depth) {
    if (o.type == X86_OP_MEM) return RenderMem(h, g, fn.ins[idx], o);
    if (o.type == X86_OP_IMM) { ExprRes e; e.text = HexS(o.imm); Read rd; rd.kind = "imm"; rd.text = e.text; e.reads.push_back(rd); return e; }
    if (o.type == X86_OP_REG) return ResolveReg(h, g, fn, blk, idx, o.reg, o.size, depth);
    ExprRes e; e.text = "?"; e.exact = false; e.note = "unsupported operand type"; return e;
}

// ===========================================================================
// 4. Predicate extraction: flag source + jcc + edge polarity.
// ===========================================================================

enum FlagCat { FC_NONE, FC_CMP, FC_TEST, FC_LOGIC, FC_ADD, FC_SUB, FC_INCDEC, FC_BT, FC_SHIFT, FC_FCMP, FC_OTHER };

static FlagCat FlagCategory(unsigned id) {
    switch (id) {
        case X86_INS_CMP: return FC_CMP;
        case X86_INS_TEST: return FC_TEST;
        case X86_INS_SUB: case X86_INS_SBB: case X86_INS_CMPXCHG: return FC_SUB;
        case X86_INS_AND: case X86_INS_OR: case X86_INS_XOR: return FC_LOGIC;
        case X86_INS_ADD: case X86_INS_ADC: return FC_ADD;
        case X86_INS_INC: case X86_INS_DEC: return FC_INCDEC;
        case X86_INS_BT: case X86_INS_BTS: case X86_INS_BTR: case X86_INS_BTC: return FC_BT;
        case X86_INS_SHL: case X86_INS_SHR: case X86_INS_SAR: case X86_INS_SAL: return FC_SHIFT;
        case X86_INS_UCOMISS: case X86_INS_UCOMISD: case X86_INS_COMISS: case X86_INS_COMISD:
        case X86_INS_VUCOMISS: case X86_INS_VUCOMISD: case X86_INS_VCOMISS: case X86_INS_VCOMISD:
            return FC_FCMP;
        // writes flags but not in a form we render — must be reported, never guessed
        case X86_INS_NEG: case X86_INS_MUL: case X86_INS_IMUL: case X86_INS_DIV: case X86_INS_IDIV:
        case X86_INS_ROL: case X86_INS_ROR: case X86_INS_RCL: case X86_INS_RCR:
        case X86_INS_SHLD: case X86_INS_SHRD: case X86_INS_XADD: case X86_INS_BSF: case X86_INS_BSR:
        case X86_INS_POPCNT: case X86_INS_LZCNT: case X86_INS_TZCNT: case X86_INS_PTEST: case X86_INS_VPTEST:
        case X86_INS_ANDN: case X86_INS_BLSI: case X86_INS_BLSMSK: case X86_INS_BLSR: case X86_INS_BZHI:
        case X86_INS_SCASB: case X86_INS_SCASW: case X86_INS_SCASD: case X86_INS_SCASQ:
        case X86_INS_CMPSB: case X86_INS_CMPSW: case X86_INS_CMPSD: case X86_INS_CMPSQ:
        case X86_INS_KORTESTB: case X86_INS_KORTESTW: case X86_INS_KORTESTD: case X86_INS_KORTESTQ:
            return FC_OTHER;
        default: return FC_NONE;
    }
}

// condition-code name for a jcc, and its negation
struct CC { const char* name; const char* neg; };
static bool JccCC(unsigned id, CC& out) {
    switch (id) {
        case X86_INS_JE:  out = { "e",  "ne" }; return true;
        case X86_INS_JNE: out = { "ne", "e"  }; return true;
        case X86_INS_JA:  out = { "a",  "be" }; return true;
        case X86_INS_JAE: out = { "ae", "b"  }; return true;
        case X86_INS_JB:  out = { "b",  "ae" }; return true;
        case X86_INS_JBE: out = { "be", "a"  }; return true;
        case X86_INS_JG:  out = { "g",  "le" }; return true;
        case X86_INS_JGE: out = { "ge", "l"  }; return true;
        case X86_INS_JL:  out = { "l",  "ge" }; return true;
        case X86_INS_JLE: out = { "le", "g"  }; return true;
        case X86_INS_JS:  out = { "s",  "ns" }; return true;
        case X86_INS_JNS: out = { "ns", "s"  }; return true;
        case X86_INS_JO:  out = { "o",  "no" }; return true;
        case X86_INS_JNO: out = { "no", "o"  }; return true;
        case X86_INS_JP:  out = { "p",  "np" }; return true;
        case X86_INS_JNP: out = { "np", "p"  }; return true;
        default: return false;
    }
}

static const char* CmpOpFor(const std::string& cc, bool& ok, bool& isSigned) {
    ok = true; isSigned = false;
    if (cc == "e")  return "==";
    if (cc == "ne") return "!=";
    if (cc == "a")  return ">";
    if (cc == "ae") return ">=";
    if (cc == "b")  return "<";
    if (cc == "be") return "<=";
    if (cc == "g")  { isSigned = true; return ">"; }
    if (cc == "ge") { isSigned = true; return ">="; }
    if (cc == "l")  { isSigned = true; return "<"; }
    if (cc == "le") { isSigned = true; return "<="; }
    ok = false; return "";
}

struct Predicate {
    uint64_t branchAddr = 0;        // the jcc
    uint64_t cmpAddr    = 0;        // the flag-setting instruction (0 if none found)
    std::string cmpText, branchText;
    std::string cmpRaw, branchRaw;  // RAW BYTES — the whole point of being checkable
    bool takenEdge = false;         // is the required edge the taken one?
    std::string expr;               // "[rdi+0x10] != 4"
    std::string how;                // "(cmp al,4 / je NOT taken)"
    bool known = false;
    std::string unknownReason;
    std::vector<Read> reads;
    bool approximate = false;
    std::string approxNote;
    uint64_t targetOfBranch = 0;
    bool signedCmp = false;
};

// Build the predicate for "the edge out of block `blk` that must be followed is
// `takenEdge`". This is where polarity lives; both bytes are recorded so the
// caller can print them and a human can verify against the disassembly.
static Predicate BuildPredicate(csh h, const PeGeom& g, const FnCfg& fn, int blk, bool takenEdge) {
    Predicate P;
    const Block& B = fn.blocks[blk];
    const Ins& J = fn.ins[B.last];
    P.branchAddr = J.addr; P.branchText = J.text(); P.branchRaw = J.rawHex();
    P.takenEdge = takenEdge;
    P.targetOfBranch = J.hasTarget ? J.target : 0;

    CC cc;
    if (!JccCC(J.id, cc)) {
        P.unknownReason = "branch `" + J.text() + "` is not a plain conditional jump "
                          "(loop/jcxz forms depend on rcx, not on a compare)";
        P.how = J.mnem + (takenEdge ? " taken" : " NOT taken");
        return P;
    }
    std::string useCC = takenEdge ? cc.name : cc.neg;

    // find the flag source: nearest preceding flag writer in this block, then up
    // single-predecessor chains (MSVC virtually always emits it adjacent).
    size_t i = B.last; int b = blk; int hops = 0;
    const Ins* C = nullptr; size_t cIdx = 0; int cBlk = blk;
    for (;;) {
        const Block& CB = fn.blocks[b];
        bool found = false;
        while (i > CB.first) {
            --i;
            FlagCat fc = FlagCategory(fn.ins[i].id);
            if (fc != FC_NONE) { C = &fn.ins[i]; cIdx = i; cBlk = b; found = true; break; }
        }
        if (found) break;
        if (i == CB.first) {
            FlagCat fc = FlagCategory(fn.ins[i].id);
            if (fc != FC_NONE) { C = &fn.ins[i]; cIdx = i; cBlk = b; break; }
        }
        if (++hops > 2 || fn.preds[b].size() != 1) break;
        b = fn.preds[b][0];
        i = fn.blocks[b].last + 1;
    }
    if (!C) {
        P.unknownReason = "no flag-setting instruction found on a single path before the branch "
                          "(flags set on a merged path; the condition is path-dependent)";
        P.how = J.mnem + std::string(takenEdge ? " taken" : " NOT taken");
        return P;
    }
    P.cmpAddr = C->addr; P.cmpText = C->text(); P.cmpRaw = C->rawHex();
    P.how = "(" + C->text() + " / " + J.mnem + (takenEdge ? " TAKEN" : " NOT taken") + ")";

    FlagCat fc = FlagCategory(C->id);
    auto opnd = [&](int k) { return ResolveOperand(h, g, fn, cBlk, cIdx, C->ops[k], 4); };
    auto absorb = [&](const ExprRes& e) {
        for (auto& r : e.reads) P.reads.push_back(r);
        if (!e.exact) {
            P.approximate = true;
            // same note from both operands of a `test r,r` is one fact, not two
            if (!e.note.empty() && P.approxNote.find(e.note) == std::string::npos) {
                if (!P.approxNote.empty()) P.approxNote += "; ";
                P.approxNote += e.note;
            }
        }
    };

    bool okOp = false, sgn = false;
    switch (fc) {
        case FC_CMP: case FC_SUB: {
            if (C->ops.size() < 2) break;
            ExprRes a = opnd(0), bb = opnd(1); absorb(a); absorb(bb);
            const char* op = CmpOpFor(useCC, okOp, sgn);
            if (okOp) { P.expr = a.text + " " + op + " " + bb.text; P.known = true; P.signedCmp = sgn; }
            else if (useCC == "s" || useCC == "ns") { P.expr = "(" + a.text + " - " + bb.text + ")" + (useCC == "s" ? " < 0" : " >= 0"); P.known = true; P.signedCmp = true; }
            else P.unknownReason = "condition `j" + useCC + "` after a compare tests a flag with no plain integer meaning (parity/overflow)";
            break;
        }
        case FC_TEST: {
            if (C->ops.size() < 2) break;
            ExprRes a = opnd(0), bb = opnd(1); absorb(a); absorb(bb);
            // test sets CF=OF=0, so ja == jne and jbe == je. Normalise.
            std::string cc2 = useCC; if (cc2 == "a") cc2 = "ne"; else if (cc2 == "be") cc2 = "e";
            bool same = (C->ops[0].type == X86_OP_REG && C->ops[1].type == X86_OP_REG &&
                         GpIndex(C->ops[0].reg) == GpIndex(C->ops[1].reg));
            std::string lhs = same ? a.text : ("(" + a.text + " & " + bb.text + ")");
            if      (cc2 == "e")  { P.expr = lhs + " == 0"; P.known = true; }
            else if (cc2 == "ne") { P.expr = lhs + " != 0"; P.known = true; }
            else if (cc2 == "s")  { P.expr = lhs + " < 0";  P.known = true; P.signedCmp = true; }
            else if (cc2 == "ns") { P.expr = lhs + " >= 0"; P.known = true; P.signedCmp = true; }
            else if (cc2 == "g")  { P.expr = lhs + " > 0";  P.known = true; P.signedCmp = true; }
            else if (cc2 == "le") { P.expr = lhs + " <= 0"; P.known = true; P.signedCmp = true; }
            else P.unknownReason = "condition `j" + useCC + "` after a test tests a flag with no plain meaning";
            break;
        }
        case FC_LOGIC: case FC_ADD: {
            if (C->ops.size() < 2) break;
            ExprRes a = opnd(0), bb = opnd(1); absorb(a); absorb(bb);
            const char* sym = (C->id == X86_INS_AND) ? " & " : (C->id == X86_INS_OR) ? " | " :
                              (C->id == X86_INS_XOR) ? " ^ " : " + ";
            std::string lhs = "(" + a.text + sym + bb.text + ")";
            std::string cc2 = useCC;
            if (C->id != X86_INS_ADD && C->id != X86_INS_ADC) { if (cc2 == "a") cc2 = "ne"; else if (cc2 == "be") cc2 = "e"; }
            if      (cc2 == "e")  { P.expr = lhs + " == 0"; P.known = true; }
            else if (cc2 == "ne") { P.expr = lhs + " != 0"; P.known = true; }
            else if (cc2 == "s")  { P.expr = lhs + " < 0";  P.known = true; P.signedCmp = true; }
            else if (cc2 == "ns") { P.expr = lhs + " >= 0"; P.known = true; P.signedCmp = true; }
            else P.unknownReason = "condition `j" + useCC + "` after `" + C->mnem + "` has no plain integer rendering";
            break;
        }
        case FC_INCDEC: {
            if (C->ops.empty()) break;
            ExprRes a = opnd(0); absorb(a);
            std::string lhs = "(" + a.text + (C->id == X86_INS_DEC ? " - 1" : " + 1") + ")";
            if      (useCC == "e")  { P.expr = lhs + " == 0"; P.known = true; }
            else if (useCC == "ne") { P.expr = lhs + " != 0"; P.known = true; }
            else if (useCC == "s")  { P.expr = lhs + " < 0";  P.known = true; P.signedCmp = true; }
            else if (useCC == "ns") { P.expr = lhs + " >= 0"; P.known = true; P.signedCmp = true; }
            else P.unknownReason = "condition `j" + useCC + "` after `" + C->mnem + "` has no plain rendering";
            break;
        }
        case FC_BT: {
            if (C->ops.size() < 2) break;
            ExprRes a = opnd(0), bb = opnd(1); absorb(a); absorb(bb);
            std::string lhs = "((" + a.text + " >> " + bb.text + ") & 1)";
            if      (useCC == "b" ) { P.expr = lhs + " == 1"; P.known = true; }
            else if (useCC == "ae") { P.expr = lhs + " == 0"; P.known = true; }
            else P.unknownReason = "condition `j" + useCC + "` after `bt` does not read CF";
            break;
        }
        case FC_SHIFT: {
            if (C->ops.size() < 2) break;
            ExprRes a = opnd(0), bb = opnd(1); absorb(a); absorb(bb);
            const char* sym = (C->id == X86_INS_SHL || C->id == X86_INS_SAL) ? " << " : " >> ";
            std::string lhs = "(" + a.text + sym + bb.text + ")";
            if      (useCC == "e")  { P.expr = lhs + " == 0"; P.known = true; }
            else if (useCC == "ne") { P.expr = lhs + " != 0"; P.known = true; }
            else P.unknownReason = "condition `j" + useCC + "` after a shift reads a flag with no plain rendering";
            break;
        }
        case FC_FCMP: {
            if (C->ops.size() < 2) break;
            ExprRes a = opnd(0), bb = opnd(1); absorb(a); absorb(bb);
            const char* op = CmpOpFor(useCC, okOp, sgn);
            if (okOp) { P.expr = a.text + " " + op + " " + bb.text + "  (float)"; P.known = true; P.approximate = true;
                        P.approxNote = "float compare: NaN makes the result unordered, which takes the `b/be/e`-style path"; }
            else if (useCC == "p")  { P.expr = "isnan(" + a.text + ") || isnan(" + bb.text + ")"; P.known = true; }
            else if (useCC == "np") { P.expr = "!isnan(" + a.text + ") && !isnan(" + bb.text + ")"; P.known = true; }
            else P.unknownReason = "condition `j" + useCC + "` after a float compare has no plain rendering";
            break;
        }
        case FC_OTHER:
            P.unknownReason = "flag source is `" + C->text() + "`, which is not a recognised compare form; "
                              "the condition is NOT guessed";
            break;
        default:
            P.unknownReason = "no recognised flag source";
            break;
    }
    if (!P.known && P.unknownReason.empty())
        P.unknownReason = "flag source `" + C->text() + "` has too few decoded operands to render";
    // De-duplicate reads: `test rdx,rdx` resolves both operands to the same load and
    // would otherwise print the same field twice, which reads like two separate reads.
    {
        std::vector<Read> uniq;
        for (const Read& r : P.reads) {
            bool dup = false;
            for (const Read& u : uniq)
                if (u.kind == r.kind && u.text == r.text && u.off == r.off &&
                    u.globalRva == r.globalRva && u.size == r.size) { dup = true; break; }
            if (!dup) uniq.push_back(r);
        }
        P.reads.swap(uniq);
    }
    return P;
}

// ===========================================================================
// 5. Call-site precondition chain (dominators).
// ===========================================================================

struct SiteGuards {
    uint32_t siteRva = 0;
    uint32_t fnRva   = 0;
    std::string fnName;
    std::string siteKind;              // "call" | "jmp"
    bool ok = false;
    std::string error;
    std::vector<Predicate> must;
    // dominating branches whose two edges BOTH reach the call: passed through but
    // not constraining. Reported separately so MUST and MAY are never conflated.
    std::vector<uint64_t> nonConstraining;
    size_t mayBranchCount = 0;         // conditionals elsewhere in the function
    Audit audit;
    bool siteDecoded = false;
    bool unreachableInCfg = false;
};

static SiteGuards GuardsForSite(csh h, const PeGeom& g, const reachpp::Ctx& rc, uint32_t siteRva, const char* kind) {
    SiteGuards S;
    S.siteRva = siteRva; S.siteKind = kind ? kind : "call";
    auto f = rc.containing(siteRva);
    uint32_t fnRva = f.first;
    if (!fnRva) {
        // fall back to .pdata: the analyzer's function list does not cover everything
        std::vector<decpp::Sec> ds; for (auto& s : g.secs) ds.push_back({ s.va, s.vs, s.rp, s.rs, s.ch });
        uint32_t lo, hi;
        if (decpp::pdataBounds(g.img, ds, siteRva, lo, hi)) fnRva = lo;
    }
    if (!fnRva) { S.error = "call site is not inside any known function (no analyzer range and no .pdata entry)"; return S; }
    S.fnRva = fnRva; S.fnName = rc.nameOf(fnRva);

    FnCfg fn;
    DecodeFn(g, fnRva, fn);
    S.audit = fn.audit;
    if (!fn.ok) { S.error = fn.error.empty() ? "CFG build failed" : fn.error; return S; }

    uint64_t siteVa = g.base + siteRva;
    if (!fn.byAddr.count(siteVa)) {
        S.error = "the call site was NOT reached by recursive-descent decode of " + S.fnName +
                  " — it is only reachable through a computed/indirect branch, so its preconditions are UNKNOWN";
        S.unreachableInCfg = true;
        return S;
    }
    S.siteDecoded = true;
    int B = fn.blockContaining(siteVa);
    if (B < 0) { S.error = "internal: no basic block contains the call site"; return S; }

    std::vector<std::pair<int, int>> doms;   // (domDepth, blockIdx)
    for (size_t d = 0; d < fn.blocks.size(); ++d) {
        if ((int)d == B) continue;
        if (!fn.dom[B].test(d)) continue;
        if (!fn.blocks[d].condTerm) continue;
        doms.push_back({ fn.domDepth[d], (int)d });
    }
    std::sort(doms.begin(), doms.end());     // shallow first => innermost last

    for (auto& pr : doms) {
        int d = pr.second;
        const Block& D = fn.blocks[d];
        int T = D.takenSucc, F = D.fallSucc;
        if (T >= 0 && T == F) continue;                       // jcc to the next instruction: no-op branch
        bool tDom = (T >= 0) && fn.dom[B].test(T);
        bool fDom = (F >= 0) && fn.dom[B].test(F);
        if (tDom && fDom) continue;                           // impossible unless T==F; be safe
        if (!tDom && !fDom) {
            // both edges can reach the call (or the branch escapes the function):
            // NOT a precondition. Record, never promote to MUST.
            S.nonConstraining.push_back(fn.ins[D.last].addr);
            continue;
        }
        S.must.push_back(BuildPredicate(h, g, fn, d, tDom));
    }
    for (auto& b : fn.blocks) if (b.condTerm) S.mayBranchCount++;
    S.mayBranchCount -= S.must.size() + S.nonConstraining.size();
    S.ok = true;
    return S;
}

// ===========================================================================
// 6. SILENT NO-OP PATHS inside the target itself.
// ===========================================================================

struct NoOpPath {
    std::vector<Predicate> chain;        // conditions taken along the path
    uint64_t retAddr = 0;
    std::string retValue;                // "0" / "1" / "" (unknown/void)
    bool viaTailJmp = false;
    uint64_t tailTarget = 0;
    size_t blockCount = 0;
};

// A guard clause that jumps STRAIGHT TO THE EPILOGUE: one edge of a conditional
// leads to a return doing no further work, while the other edge does work. This
// is the common shape of "it ran and did nothing" in real MSVC output, and it is
// detected independently of whether the PROLOGUE did work (a stack-probe or
// cookie call in the entry block must not mask a real early-out).
struct EarlyOut {
    Predicate cond;                      // predicate for the BAILING direction
    uint64_t retAddr = 0;
    std::string retValue;
    bool viaTailJmp = false;
    uint64_t tailTarget = 0;
    size_t skippedWorkBlocks = 0;        // work blocks the other edge can still reach
};

// Any conditional in the function whose predicate reads a struct field or a global,
// i.e. externally-observable state that decides control flow. Answers "what gates
// this function" even when the gate selects a value rather than returning — and,
// just as importantly, lets a reader see what is NOT gated on.
struct Gate {
    Predicate cond;                      // predicate for the TAKEN direction (canonical)
    bool isEarlyOut = false;
    // What the two edges do DIFFERENTLY. A predicate on its own only says "a path was
    // selected"; the question a reader actually has is "selected INSTEAD OF WHAT?".
    // These hold the direct call targets uniquely reachable from one edge, i.e. exactly
    // the effects the other edge suppresses.
    std::vector<uint64_t> onlyTaken, onlyFall;
    bool suppressTruncated = false;      // more than we print
};

// Direct call targets reachable from a block, following the intra-function CFG.
inline void CallTargetsReachable(const FnCfg& fn, int start, std::set<uint64_t>& out) {
    if (start < 0 || start >= (int)fn.blocks.size()) return;
    std::vector<char> seen(fn.blocks.size(), 0);
    std::vector<int> st;
    st.push_back(start); seen[start] = 1;
    while (!st.empty()) {
        int b = st.back(); st.pop_back();
        const Block& B = fn.blocks[b];
        for (size_t i = B.first; i <= B.last && i < fn.ins.size(); ++i) {
            const Ins& I = fn.ins[i];
            if (I.isCall && !I.ops.empty() && I.ops[0].type == X86_OP_IMM)
                out.insert((uint64_t)I.ops[0].imm);
        }
        for (int s : B.succs)
            if (s >= 0 && s < (int)fn.blocks.size() && !seen[s]) { seen[s] = 1; st.push_back(s); }
    }
}

struct NoOpReport {
    bool ok = false;
    std::string error;
    uint32_t rva = 0;
    std::string name;
    // A target with no .pdata entry that is only a handful of bytes is almost always
    // a stub, and the body the user meant is the adjacent real function. Saying so
    // prevents the silent wrong answer "this function has no guards" for a function
    // that was never the one being asked about.
    bool looksLikeStub = false;
    uint32_t nextRealFn = 0;
    std::vector<NoOpPath> paths;
    std::vector<EarlyOut> earlyOuts;
    std::vector<Gate> gates;
    size_t totalEarlyOuts = 0;
    size_t totalGates = 0;
    size_t totalNoOpExits = 0;           // before --max truncation
    bool entryHasWork = false;
    bool wholeFnIsNoOp = false;          // the function NEVER stores or calls at all
    Audit audit;
    std::vector<uint64_t> unknownExits;  // indirect terminators reached with no work
};

// Recover the return value if the epilogue plainly sets one.
static std::string ReturnValueOf(const FnCfg& fn, int blk) {
    for (size_t i = fn.blocks[blk].last + 1; i-- > fn.blocks[blk].first; ) {
        const Ins& I = fn.ins[i];
        if (I.ops.empty()) continue;
        if (I.ops[0].type != X86_OP_REG || GpIndex(I.ops[0].reg) != 0) {
            if (I.isCall) return "";
            continue;
        }
        if (I.id == X86_INS_XOR && I.ops.size() >= 2 && I.ops[1].type == X86_OP_REG && GpIndex(I.ops[1].reg) == 0) return "0";
        if ((I.id == X86_INS_MOV || I.id == X86_INS_MOVABS) && I.ops.size() >= 2 && I.ops[1].type == X86_OP_IMM) return HexS(I.ops[1].imm);
        return "";
    }
    return "";
}

// Find GUARD CLAUSES: conditional branches where one edge leads, without doing any
// further work, to a return — while the other edge does reach work. That is the
// textbook "if (!ok) return;" bail, and it is the shape that produces "it ran, it
// returned, and nothing happened".
//
// Also collects GATES: every conditional in the function whose predicate reads a
// struct field or a global, i.e. externally-observable state. Confirming the ABSENCE
// of a gate is as valuable as confirming its presence, so this list is exhaustive
// over the decoded CFG and its completeness is bounded only by the decode audit.
static void AnalyseEarlyOuts(csh h, const PeGeom& g, const FnCfg& fn, NoOpReport& R, size_t maxItems) {
    size_t n = fn.blocks.size();

    // canWork[b] = from block b, is any block that does work reachable?
    std::vector<char> canWork(n, 0);
    {
        // reverse reachability: iterate to fixpoint (cheap; CFGs here are small)
        for (size_t b = 0; b < n; ++b) canWork[b] = fn.blocks[b].hasWork ? 1 : 0;
        bool ch = true; int iter = 0;
        while (ch && iter++ < 1000) {
            ch = false;
            for (size_t b = 0; b < n; ++b) {
                if (canWork[b]) continue;
                for (int s : fn.blocks[b].succs) if (canWork[s]) { canWork[b] = 1; ch = true; break; }
            }
        }
    }
    // reachesReturnWithoutWork[b]
    std::vector<char> bails(n, 0);
    {
        for (size_t b = 0; b < n; ++b)
            if (!fn.blocks[b].hasWork && (fn.blocks[b].retTerm || fn.blocks[b].tailJmpTerm)) bails[b] = 1;
        bool ch = true; int iter = 0;
        while (ch && iter++ < 1000) {
            ch = false;
            for (size_t b = 0; b < n; ++b) {
                if (bails[b] || fn.blocks[b].hasWork) continue;
                for (int s : fn.blocks[b].succs) if (bails[s]) { bails[b] = 1; ch = true; break; }
            }
        }
    }
    // the return block a bail edge lands on (first one found walking work-free successors)
    auto bailExit = [&](int start, uint64_t& retAddr, std::string& retVal, bool& tail, uint64_t& tgt) -> bool {
        std::vector<char> seen(n, 0);
        std::vector<int> q{ start }; seen[start] = 1;
        for (size_t i = 0; i < q.size(); ++i) {
            int b = q[i];
            if (fn.blocks[b].hasWork) continue;
            if (fn.blocks[b].retTerm || fn.blocks[b].tailJmpTerm) {
                retAddr = fn.ins[fn.blocks[b].last].addr;
                tail = fn.blocks[b].tailJmpTerm; tgt = fn.blocks[b].tailTarget;
                retVal = fn.blocks[b].retTerm ? ReturnValueOf(fn, b) : "";
                return true;
            }
            for (int s : fn.blocks[b].succs) if (!seen[s]) { seen[s] = 1; q.push_back(s); }
        }
        return false;
    };

    for (size_t b = 0; b < n; ++b) {
        const Block& B = fn.blocks[b];
        if (!B.condTerm) continue;
        int T = B.takenSucc, F = B.fallSucc;
        if (T < 0 || F < 0 || T == F) continue;

        // ---- gate record (canonical: the TAKEN direction) ----
        Predicate canon = BuildPredicate(h, g, fn, (int)b, true);
        bool readsState = false;
        for (const Read& r : canon.reads) if (r.kind == "field" || r.kind == "global") readsState = true;

        bool takenBails = bails[T] && !canWork[T];
        bool fallBails  = bails[F] && !canWork[F];
        bool isEarly = false;
        if (takenBails != fallBails) {
            int bailSucc = takenBails ? T : F;
            int workSucc = takenBails ? F : T;
            if (canWork[workSucc]) {
                isEarly = true;
                if (R.totalEarlyOuts++ < maxItems) {
                    EarlyOut E;
                    E.cond = BuildPredicate(h, g, fn, (int)b, takenBails);   // the BAILING direction
                    bailExit(bailSucc, E.retAddr, E.retValue, E.viaTailJmp, E.tailTarget);
                    for (size_t k = 0; k < n; ++k) if (fn.blocks[k].hasWork) E.skippedWorkBlocks++;
                    R.earlyOuts.push_back(E);
                }
            }
        }
        if (readsState) {
            R.totalGates++;
            if (R.gates.size() < maxItems) {
                Gate G; G.cond = canon; G.isEarlyOut = isEarly;
                // Diff the two edges' reachable call sets. What one edge uniquely reaches is
                // what the other edge costs you -- this is the step between "a condition
                // exists" and "this condition is why nothing was transmitted".
                std::set<uint64_t> ct, cf;
                CallTargetsReachable(fn, T, ct);
                CallTargetsReachable(fn, F, cf);
                const size_t kMaxShow = 6;
                for (uint64_t a : ct) if (!cf.count(a)) {
                    if (G.onlyTaken.size() < kMaxShow) G.onlyTaken.push_back(a); else G.suppressTruncated = true; }
                for (uint64_t a : cf) if (!ct.count(a)) {
                    if (G.onlyFall.size() < kMaxShow) G.onlyFall.push_back(a); else G.suppressTruncated = true; }
                R.gates.push_back(G);
            }
        }
    }
}

static NoOpReport AnalyseNoOp(csh h, const PeGeom& g, const reachpp::Ctx& rc, uint32_t rva, size_t maxPaths) {
    NoOpReport R;
    R.rva = rva; R.name = rc.nameOf(rva);
    FnCfg fn;
    DecodeFn(g, rva, fn);
    R.audit = fn.audit;
    if (!fn.ok) { R.error = fn.error.empty() ? "CFG build failed" : fn.error; return R; }
    R.ok = true;

    // Stub detection: no .pdata coverage AND a tiny body. The real body the caller
    // almost certainly meant is the next .pdata function, so name it rather than
    // silently reporting "no guards" about a 12-byte stub.
    if (!fn.audit.boundsFromPdata && fn.ins.size() <= 8) {
        std::vector<decpp::Sec> ds;
        for (auto& s : g.secs) ds.push_back({ s.va, s.vs, s.rp, s.rs, s.ch });
        // NOTE: nextPdataBegin returns `fallback` when there is no later entry AND only
        // accepts candidates < fallback, so the fallback must be an upper bound, not 0.
        uint32_t nxt = decpp::nextPdataBegin(g.img, ds, rva, 0xFFFFFFFFu);
        if (nxt != 0xFFFFFFFFu && nxt > rva && nxt - rva <= 0x40) { R.looksLikeStub = true; R.nextRealFn = nxt; }
    }

    size_t n = fn.blocks.size();
    R.entryHasWork = fn.blocks[0].hasWork;
    bool anyWork = false;
    for (auto& b : fn.blocks) if (b.hasWork) anyWork = true;
    R.wholeFnIsNoOp = !anyWork;

    // BFS from entry over work-free blocks only.
    std::vector<int> parent(n, -2);
    std::vector<char> vis(n, 0);
    // NOTE: this whole-path search is deliberately kept separate from the EARLY-OUT
    // search below. A prologue that does work (stack probe, security cookie, a
    // logging call) makes every path "do something" in the trivial sense while the
    // function still bails before doing its ACTUAL job — so early-outs are found
    // regardless of what the entry block did.
    if (fn.blocks[0].hasWork) { AnalyseEarlyOuts(h, g, fn, R, maxPaths); return R; }
    std::vector<int> q; q.push_back(0); vis[0] = 1; parent[0] = -1;
    std::vector<int> exits;
    for (size_t qi = 0; qi < q.size(); ++qi) {
        int b = q[qi];
        const Block& B = fn.blocks[b];
        if (B.retTerm || B.tailJmpTerm) exits.push_back(b);
        if (B.indirectTerm) R.unknownExits.push_back(fn.ins[B.last].addr);
        for (int s : B.succs) {
            if (vis[s] || fn.blocks[s].hasWork) continue;
            vis[s] = 1; parent[s] = b; q.push_back(s);
        }
    }
    R.totalNoOpExits = exits.size();

    for (size_t e = 0; e < exits.size() && R.paths.size() < maxPaths; ++e) {
        int b = exits[e];
        std::vector<int> path;
        for (int cur = b; cur != -1; cur = parent[cur]) path.push_back(cur);
        std::reverse(path.begin(), path.end());
        NoOpPath P;
        P.blockCount = path.size();
        P.retAddr = fn.ins[fn.blocks[b].last].addr;
        P.viaTailJmp = fn.blocks[b].tailJmpTerm;
        P.tailTarget = fn.blocks[b].tailTarget;
        if (fn.blocks[b].retTerm) P.retValue = ReturnValueOf(fn, b);
        for (size_t i = 0; i + 1 < path.size(); ++i) {
            int from = path[i], to = path[i + 1];
            if (!fn.blocks[from].condTerm) continue;
            bool taken = (fn.blocks[from].takenSucc == to);
            if (!taken && fn.blocks[from].fallSucc != to) continue;      // shouldn't happen
            P.chain.push_back(BuildPredicate(h, g, fn, from, taken));
        }
        R.paths.push_back(P);
    }
    AnalyseEarlyOuts(h, g, fn, R, maxPaths);
    return R;
}

// ===========================================================================
// 7. Cross-function path composition (--from).
// ===========================================================================

struct Edge { uint32_t callerFn, siteRva, calleeFn; bool isJmp; };
struct CallPath { std::vector<Edge> edges; };

// Forward callee map, built once from the reach index so `guards` and `reach`
// agree on what a call site is.
static void BuildCalleeMap(const reachpp::Ctx& c, std::map<uint32_t, std::vector<Edge>>& out) {
    for (auto& d : c.direct) {
        auto f = c.containing(d.site);
        if (!f.first) continue;
        if (d.target == f.first) continue;                 // direct recursion edge to self: skip
        out[f.first].push_back({ f.first, d.site, d.target, d.isJmp });
    }
}

struct PathSearch {
    std::vector<CallPath> paths;
    size_t truncatedByMax = 0;
    size_t truncatedByDepth = 0;
    bool hitNodeCap = false;
};

static void FindPaths(const std::map<uint32_t, std::vector<Edge>>& cm, uint32_t from, uint32_t to,
                      int depth, size_t maxPaths, PathSearch& out) {
    std::vector<Edge> stack;
    std::set<uint32_t> onStack;
    size_t visits = 0;
    std::function<void(uint32_t, int)> dfs = [&](uint32_t cur, int d) {
        if (out.paths.size() >= maxPaths) return;
        if (++visits > 400000) { out.hitNodeCap = true; return; }
        auto it = cm.find(cur);
        if (it == cm.end()) return;
        if (d >= depth) { out.truncatedByDepth++; return; }
        onStack.insert(cur);
        for (const Edge& e : it->second) {
            if (out.paths.size() >= maxPaths) { out.truncatedByMax++; break; }
            stack.push_back(e);
            if (e.calleeFn == to) {
                CallPath p; p.edges = stack;
                out.paths.push_back(p);
            } else if (!onStack.count(e.calleeFn)) {
                dfs(e.calleeFn, d + 1);
            }
            stack.pop_back();
        }
        onStack.erase(cur);
    };
    dfs(from, 0);
}

// ===========================================================================
// 8. Printing.
// ===========================================================================

static void PrintAudit(const Audit& a, const char* what, const char* indent) {
    printf("%s// decode audit (%s): %zu insns, %zu conditional branch(es), %zu unconditional jmp(s), "
           "%zu indirect jmp(s), %zu call(s), %zu ret(s)%s\n",
           indent, what, a.insns, a.cond, a.uncond, a.indirect, a.calls, a.rets,
           a.boundsFromPdata ? ", bounds from .pdata" : ", bounds ESTIMATED (no .pdata entry)");
    if (a.jumpTablesResolved)
        printf("%s// %zu computed jump(s) RESOLVED via their MSVC RVA jump table to %zu concrete target(s); "
               "those switch arms ARE analysed.\n", indent, a.jumpTablesResolved, a.jumpTableTargets);
    if (a.midFunction)
        printf("%s// !! this address is INSIDE the .pdata function at +0x%X, not its entry. Only the tail\n"
               "%s// !! from here was analysed, so predicates the owner established EARLIER are NOT listed.\n"
               "%s// !! For the complete picture re-run against +0x%X.\n",
               indent, a.ownerFn, indent, indent, a.ownerFn);
    if (a.decodeFailures) {
        printf("%s// !! %zu instruction(s) FAILED to decode:", indent, a.decodeFailures);
        for (size_t i = 0; i < a.failAddrs.size() && i < 8; ++i) printf(" 0x%llX", (unsigned long long)a.failAddrs[i]);
        printf("%s — analysis below may be INCOMPLETE.\n", a.failAddrs.size() > 8 ? " ..." : "");
    }
    if (!a.indirectAddrs.empty()) {
        printf("%s// !! %zu computed/indirect jump(s) (switch or fn-ptr dispatch) at", indent, a.indirectAddrs.size());
        for (size_t i = 0; i < a.indirectAddrs.size() && i < 8; ++i) printf(" 0x%llX", (unsigned long long)a.indirectAddrs[i]);
        printf("%s — control flow past them is UNKNOWN, so blocks reachable only that way are not analysed.\n",
               a.indirectAddrs.size() > 8 ? " ..." : "");
    }
    if (a.hitInsnCap)
        printf("%s// !! instruction cap reached — the function was TRUNCATED and results are incomplete.\n", indent);
}

static void PrintPredicate(const Predicate& p, const char* indent, bool showReads) {
    uint64_t at = p.branchAddr;
    if (p.known) {
        printf("%s0x%-9llX %-46s %s\n", indent, (unsigned long long)at, p.expr.c_str(), p.how.c_str());
    } else {
        printf("%s0x%-9llX %-46s %s\n", indent, (unsigned long long)at, "unknown", p.how.c_str());
        printf("%s              why unknown: %s\n", indent, p.unknownReason.c_str());
    }
    printf("%s              raw: %s%s%s   -> branch target 0x%llX\n", indent,
           p.cmpRaw.empty() ? "(no compare found)" : p.cmpRaw.c_str(),
           p.cmpRaw.empty() ? "" : "  |  ", p.branchRaw.c_str(),
           (unsigned long long)p.targetOfBranch);
    if (p.approximate && !p.approxNote.empty())
        printf("%s              approximate: %s\n", indent, p.approxNote.c_str());
    if (!showReads) return;
    for (const Read& r : p.reads) {
        if (r.kind == "field")
            printf("%s              reads FIELD %s  (base %s, offset 0x%llX, size %d) — cross-check: fieldwrite/fieldread offset 0x%llX\n",
                   indent, r.text.c_str(), r.baseReg.c_str(), (unsigned long long)r.off, r.size, (unsigned long long)r.off);
        else if (r.kind == "global")
            printf("%s              reads GLOBAL rva 0x%X (VA 0x%llX, size %d) — cross-check: readstatic 0x%X / dataxref 0x%X\n",
                   indent, r.globalRva, (unsigned long long)r.globalVa, r.size, r.globalRva, r.globalRva);
        else if (r.kind == "stack")
            printf("%s              reads STACK slot %s (size %d)\n", indent, r.text.c_str(), r.size);
    }
}

static std::string JsonReads(const std::vector<Read>& reads) {
    std::ostringstream o; o << "[";
    for (size_t i = 0; i < reads.size(); ++i) {
        const Read& r = reads[i];
        o << (i ? "," : "") << "{\"kind\":\"" << r.kind << "\",\"text\":\"" << JsonEsc(r.text) << "\"";
        if (r.kind == "field" || r.kind == "stack") {
            char b[32]; std::snprintf(b, sizeof b, "0x%llX", (unsigned long long)r.off);
            o << ",\"base_reg\":\"" << JsonEsc(r.baseReg) << "\",\"offset\":\"" << b << "\"";
        } else if (r.kind == "global") {
            char b[32]; std::snprintf(b, sizeof b, "0x%X", r.globalRva);
            char v[32]; std::snprintf(v, sizeof v, "0x%llX", (unsigned long long)r.globalVa);
            o << ",\"rva\":\"" << b << "\",\"va\":\"" << v << "\"";
        }
        o << ",\"size\":" << r.size << "}";
    }
    o << "]";
    return o.str();
}

static std::string JsonPredicate(const Predicate& p) {
    std::ostringstream o;
    char b[32]; std::snprintf(b, sizeof b, "0x%llX", (unsigned long long)p.branchAddr);
    char c[32]; std::snprintf(c, sizeof c, "0x%llX", (unsigned long long)p.cmpAddr);
    char t[32]; std::snprintf(t, sizeof t, "0x%llX", (unsigned long long)p.targetOfBranch);
    o << "{\"at\":\"" << b << "\",\"known\":" << (p.known ? "true" : "false")
      << ",\"expr\":" << (p.known ? "\"" + JsonEsc(p.expr) + "\"" : "null")
      << ",\"unknown_reason\":" << (p.known ? "null" : "\"" + JsonEsc(p.unknownReason) + "\"")
      << ",\"edge\":\"" << (p.takenEdge ? "taken" : "fallthrough") << "\""
      << ",\"branch\":\"" << JsonEsc(p.branchText) << "\",\"branch_raw\":\"" << p.branchRaw << "\""
      << ",\"branch_target\":\"" << t << "\""
      << ",\"compare\":\"" << JsonEsc(p.cmpText) << "\",\"compare_at\":\"" << c << "\",\"compare_raw\":\"" << p.cmpRaw << "\""
      << ",\"signed\":" << (p.signedCmp ? "true" : "false")
      << ",\"approximate\":" << (p.approximate ? "true" : "false")
      << ",\"approximate_note\":\"" << JsonEsc(p.approxNote) << "\""
      << ",\"reads\":" << JsonReads(p.reads) << "}";
    return o.str();
}

static std::string JsonAudit(const Audit& a) {
    std::ostringstream o;
    o << "{\"insns\":" << a.insns << ",\"conditional_branches\":" << a.cond
      << ",\"unconditional_jmps\":" << a.uncond << ",\"indirect_jmps\":" << a.indirect
      << ",\"calls\":" << a.calls << ",\"rets\":" << a.rets
      << ",\"decode_failures\":" << a.decodeFailures
      << ",\"jump_tables_resolved\":" << a.jumpTablesResolved
      << ",\"jump_table_targets\":" << a.jumpTableTargets
      << ",\"bounds_from_pdata\":" << (a.boundsFromPdata ? "true" : "false")
      << ",\"mid_function\":" << (a.midFunction ? "true" : "false")
      << ",\"owner_fn\":" << (a.midFunction ? "\"0x" + [&]{ char b[16]; std::snprintf(b, sizeof b, "%X", a.ownerFn); return std::string(b); }() + "\"" : "null")
      << ",\"truncated\":" << (a.hitInsnCap ? "true" : "false")
      << ",\"indirect_jmp_addrs\":[";
    for (size_t i = 0; i < a.indirectAddrs.size(); ++i) { char b[32]; std::snprintf(b, sizeof b, "0x%llX", (unsigned long long)a.indirectAddrs[i]); o << (i ? "," : "") << "\"" << b << "\""; }
    o << "]}";
    return o.str();
}

static std::string JsonSiteGuards(const SiteGuards& s) {
    std::ostringstream o;
    char sb[32]; std::snprintf(sb, sizeof sb, "0x%X", s.siteRva);
    char fb[32]; std::snprintf(fb, sizeof fb, "0x%X", s.fnRva);
    o << "{\"site\":\"" << sb << "\",\"kind\":\"" << s.siteKind << "\",\"in\":\"" << JsonEsc(s.fnName)
      << "\",\"in_rva\":\"" << fb << "\",\"ok\":" << (s.ok ? "true" : "false");
    if (!s.ok) o << ",\"error\":\"" << JsonEsc(s.error) << "\"";
    o << ",\"must_hold\":[";
    for (size_t i = 0; i < s.must.size(); ++i) o << (i ? "," : "") << JsonPredicate(s.must[i]);
    o << "],\"non_constraining_dominating_branches\":[";
    for (size_t i = 0; i < s.nonConstraining.size(); ++i) { char b[32]; std::snprintf(b, sizeof b, "0x%llX", (unsigned long long)s.nonConstraining[i]); o << (i ? "," : "") << "\"" << b << "\""; }
    o << "],\"may_hold_branch_count\":" << s.mayBranchCount
      << ",\"audit\":" << JsonAudit(s.audit) << "}";
    return o.str();
}

}   // namespace guardpp

// ---------------------------------------------------------------------------
// guards <module> <target-fn> [--from <ancestor-fn>] [--depth N] [--max N]
//        [--no-noop] [--only-noop] [--dll <path>] [--json]
// ---------------------------------------------------------------------------
static int RunGuards(int argc, char** argv) {
    std::string dllOverride, fromTok;
    std::vector<std::string> pos;
    bool json = false, noNoop = false, onlyNoop = false;
    int depth = 6; int maxN = 12;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i];
        else if (a == "--json") json = true;
        else if (a == "--from" && i + 1 < argc) fromTok = argv[++i];
        else if (a == "--depth" && i + 1 < argc) depth = atoi(argv[++i]);
        else if (a == "--max" && i + 1 < argc) maxN = atoi(argv[++i]);
        else if (a == "--no-noop" || a == "--no-nop") noNoop = true;
        else if (a == "--only-noop" || a == "--noop-only") onlyNoop = true;
        else pos.push_back(a);
    }
    SplitCombinedModuleAddr(pos);   // accept `module+0xRVA` (the form `func` takes)
    if (pos.size() < 2) {
        std::cerr <<
            "usage: reverseme guards <module> <target-fn|rva> [--from <ancestor-fn|rva>]\n"
            "                            [--depth N] [--max N] [--no-noop] [--only-noop]\n"
            "                            [--dll <path>] [--json]\n"
            "\n"
            "Answers \"F ran but nothing happened - what quiet predicate stopped it?\".\n"
            "  (default)     for every call site of <target>, the conditional branches that\n"
            "                DOMINATE the call, i.e. every predicate that MUST hold to reach it,\n"
            "                innermost last, with the raw compare/branch bytes.\n"
            "  --from A      compose those preconditions along every call path A -> ... -> target.\n"
            "  SILENT NO-OP  paths through <target> itself that return without any store or call.\n"
            "aliases: whynot\n"
            "exit codes: 0 ok, 1 error, 3 target resolved but no call sites and no no-op paths\n";
        return rmhelp::UsageHint("guards");
    }

    reachpp::Ctx c;
    if (!LoadPeGeom(pos[0], dllOverride, c.g)) return 1;
    std::string err;
    if (!reachpp::BuildCtx(c, err)) { std::cerr << "[ERROR] " << err << "\n"; return 1; }

    uint32_t target = 0;
    if (!reachpp::ResolveTarget(c, pos[1], target, err)) { std::cerr << "[ERROR] " << err << "\n"; return 1; }
    uint32_t fromRva = 0;
    if (!fromTok.empty() && !reachpp::ResolveTarget(c, fromTok, fromRva, err)) { std::cerr << "[ERROR] --from: " << err << "\n"; return 1; }

    csh h = 0;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) { std::cerr << "[ERROR] capstone init failed\n"; return 1; }
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);

    const uint64_t base = c.g.base;
    std::string tname = c.nameOf(target);

    // ---------------- direct mode ----------------
    std::vector<guardpp::SiteGuards> siteResults;
    size_t totalSites = 0, shownSites = 0;
    // ---------------- --from mode ----------------
    guardpp::PathSearch ps;
    std::vector<std::vector<guardpp::SiteGuards>> pathBlocks;

    if (!onlyNoop) {
        if (fromRva) {
            std::map<uint32_t, std::vector<guardpp::Edge>> cm;
            guardpp::BuildCalleeMap(c, cm);
            guardpp::FindPaths(cm, fromRva, target, depth, (size_t)(maxN > 0 ? maxN : 1), ps);
            for (auto& p : ps.paths) {
                std::vector<guardpp::SiteGuards> blk;
                for (auto& e : p.edges)
                    blk.push_back(guardpp::GuardsForSite(h, c.g, c, e.siteRva, e.isJmp ? "jmp" : "call"));
                pathBlocks.push_back(blk);
            }
        } else {
            auto direct = reachpp::DirectTo(c, target);
            totalSites = direct.size();
            for (auto& d : direct) {
                if ((int)siteResults.size() >= maxN) break;
                siteResults.push_back(guardpp::GuardsForSite(h, c.g, c, d.site, d.isJmp ? "jmp" : "call"));
            }
            shownSites = siteResults.size();
        }
    }

    guardpp::NoOpReport nr;
    if (!noNoop) nr = guardpp::AnalyseNoOp(h, c.g, c, target, (size_t)(maxN > 0 ? maxN : 1));

    // ================= JSON =================
    if (json) {
        std::ostringstream o;
        char tb[32]; std::snprintf(tb, sizeof tb, "0x%X", target);
        char vb[32]; std::snprintf(vb, sizeof vb, "0x%llX", (unsigned long long)(base + target));
        o << "{\"module\":\"" << JsonEsc(c.g.moduleName) << "\",\"target\":\"" << tb << "\",\"target_va\":\"" << vb
          << "\",\"target_name\":\"" << JsonEsc(tname) << "\",\"image_base\":\"0x" << std::hex << base << std::dec << "\",";
        o << "\"mode\":\"" << (onlyNoop ? "noop-only" : (fromRva ? "from-ancestor" : "call-sites")) << "\",";
        if (fromRva) {
            char fb[32]; std::snprintf(fb, sizeof fb, "0x%X", fromRva);
            o << "\"from\":\"" << fb << "\",\"from_name\":\"" << JsonEsc(c.nameOf(fromRva))
              << "\",\"depth_limit\":" << depth << ",\"max_paths\":" << maxN
              << ",\"paths_found\":" << ps.paths.size()
              << ",\"truncated_by_max\":" << (ps.truncatedByMax ? "true" : "false")
              << ",\"truncated_by_depth\":" << ps.truncatedByDepth
              << ",\"search_node_cap_hit\":" << (ps.hitNodeCap ? "true" : "false")
              << ",\"paths\":[";
            for (size_t i = 0; i < pathBlocks.size(); ++i) {
                o << (i ? "," : "") << "{\"chain\":[";
                for (size_t k = 0; k < ps.paths[i].edges.size(); ++k) {
                    char a1[32]; std::snprintf(a1, sizeof a1, "0x%X", ps.paths[i].edges[k].callerFn);
                    char a2[32]; std::snprintf(a2, sizeof a2, "0x%X", ps.paths[i].edges[k].calleeFn);
                    o << (k ? "," : "") << "{\"caller\":\"" << a1 << "\",\"caller_name\":\"" << JsonEsc(c.nameOf(ps.paths[i].edges[k].callerFn))
                      << "\",\"callee\":\"" << a2 << "\",\"callee_name\":\"" << JsonEsc(c.nameOf(ps.paths[i].edges[k].calleeFn)) << "\"}";
                }
                o << "],\"steps\":[";
                for (size_t k = 0; k < pathBlocks[i].size(); ++k)
                    o << (k ? "," : "") << guardpp::JsonSiteGuards(pathBlocks[i][k]);
                o << "]}";
            }
            o << "],";
        } else if (!onlyNoop) {
            o << "\"call_sites_total\":" << totalSites << ",\"call_sites_shown\":" << shownSites
              << ",\"truncated\":" << (totalSites > shownSites ? "true" : "false") << ",\"call_sites\":[";
            for (size_t i = 0; i < siteResults.size(); ++i) o << (i ? "," : "") << guardpp::JsonSiteGuards(siteResults[i]);
            o << "],";
        }
        o << "\"silent_noop\":";
        if (noNoop) o << "null";
        else {
            o << "{\"ok\":" << (nr.ok ? "true" : "false");
            if (!nr.ok) o << ",\"error\":\"" << JsonEsc(nr.error) << "\"";
            { char sb2[32]; std::snprintf(sb2, sizeof sb2, "0x%X", nr.nextRealFn);
              o << ",\"looks_like_stub\":" << (nr.looksLikeStub ? "true" : "false")
                << ",\"real_body_probably_at\":" << (nr.looksLikeStub ? "\"" + std::string(sb2) + "\"" : "null"); }
            o << ",\"whole_function_is_noop\":" << (nr.wholeFnIsNoOp ? "true" : "false")
              << ",\"entry_block_does_work\":" << (nr.entryHasWork ? "true" : "false")
              << ",\"paths_total\":" << nr.totalNoOpExits << ",\"paths_shown\":" << nr.paths.size()
              << ",\"truncated\":" << (nr.totalNoOpExits > nr.paths.size() ? "true" : "false")
              << ",\"audit\":" << guardpp::JsonAudit(nr.audit) << ",\"paths\":[";
            for (size_t i = 0; i < nr.paths.size(); ++i) {
                char rb[32]; std::snprintf(rb, sizeof rb, "0x%llX", (unsigned long long)nr.paths[i].retAddr);
                o << (i ? "," : "") << "{\"exit_at\":\"" << rb << "\",\"exit_kind\":\""
                  << (nr.paths[i].viaTailJmp ? "tail-jmp" : "ret") << "\",\"returns\":\""
                  << JsonEsc(nr.paths[i].retValue) << "\",\"predicates\":[";
                for (size_t k = 0; k < nr.paths[i].chain.size(); ++k)
                    o << (k ? "," : "") << guardpp::JsonPredicate(nr.paths[i].chain[k]);
                o << "]}";
            }
            o << "],\"unknown_exits\":[";
            for (size_t i = 0; i < nr.unknownExits.size(); ++i) { char b[32]; std::snprintf(b, sizeof b, "0x%llX", (unsigned long long)nr.unknownExits[i]); o << (i ? "," : "") << "\"" << b << "\""; }
            o << "],\"early_outs_total\":" << nr.totalEarlyOuts << ",\"early_outs_shown\":" << nr.earlyOuts.size()
              << ",\"early_outs_truncated\":" << (nr.totalEarlyOuts > nr.earlyOuts.size() ? "true" : "false")
              << ",\"early_outs\":[";
            for (size_t i = 0; i < nr.earlyOuts.size(); ++i) {
                const guardpp::EarlyOut& E = nr.earlyOuts[i];
                char rb[32]; std::snprintf(rb, sizeof rb, "0x%llX", (unsigned long long)E.retAddr);
                o << (i ? "," : "") << "{\"exit_at\":\"" << rb << "\",\"exit_kind\":\""
                  << (E.viaTailJmp ? "tail-jmp" : "ret") << "\",\"returns\":\"" << JsonEsc(E.retValue)
                  << "\",\"bails_when\":" << guardpp::JsonPredicate(E.cond) << "}";
            }
            o << "],\"gates_total\":" << nr.totalGates << ",\"gates_shown\":" << nr.gates.size()
              << ",\"gates_truncated\":" << (nr.totalGates > nr.gates.size() ? "true" : "false")
              << ",\"gates\":[";
            for (size_t i = 0; i < nr.gates.size(); ++i)
                o << (i ? "," : "") << "{\"is_early_out\":" << (nr.gates[i].isEarlyOut ? "true" : "false")
                  << ",\"when_taken\":" << guardpp::JsonPredicate(nr.gates[i].cond) << "}";
            o << "]}";
        }
        o << "}";
        printf("%s\n", o.str().c_str());
        cs_close(&h);
        return 0;
    }

    // ================= human =================
    printf("// guards %s  target %s  +0x%X (VA 0x%llX)\n", c.g.moduleName.c_str(), tname.c_str(), target,
           (unsigned long long)(base + target));
    printf("// addresses below are RVAs unless noted; image base 0x%llX\n", (unsigned long long)base);
    printf("// MUST-hold = the branch DOMINATES the call, so the predicate is required on EVERY path.\n");

    auto printSite = [&](const guardpp::SiteGuards& s, const char* indent) {
        printf("\n%scall site 0x%X in %s+0x%X (%s) requires:\n", indent, s.siteRva, s.fnName.c_str(),
               s.siteRva - s.fnRva, s.siteKind.c_str());
        if (!s.ok) {
            printf("%s  UNKNOWN: %s\n", indent, s.error.c_str());
            guardpp::PrintAudit(s.audit, s.fnName.c_str(), (std::string(indent) + "  ").c_str());
            return;
        }
        if (s.must.empty())
            printf("%s  (nothing) — no dominating conditional branch: the call is UNCONDITIONAL within %s.\n",
                   indent, s.fnName.c_str());
        for (auto& p : s.must) guardpp::PrintPredicate(p, (std::string(indent) + "  ").c_str(), true);
        if (!s.nonConstraining.empty()) {
            printf("%s  non-constraining dominating branches (BOTH directions reach the call — NOT preconditions): %zu",
                   indent, s.nonConstraining.size());
            for (size_t i = 0; i < s.nonConstraining.size() && i < 12; ++i) printf(" 0x%llX", (unsigned long long)s.nonConstraining[i]);
            printf("%s\n", s.nonConstraining.size() > 12 ? " ..." : "");
        }
        if (s.mayBranchCount)
            printf("%s  MAY-hold: %zu further conditional branch(es) exist in %s that do not dominate this call; "
                   "they are NOT preconditions and are deliberately not listed as such.\n",
                   indent, s.mayBranchCount, s.fnName.c_str());
        guardpp::PrintAudit(s.audit, s.fnName.c_str(), (std::string(indent) + "  ").c_str());
    };

    if (onlyNoop) {
        // skip precondition sections
    } else if (fromRva) {
        printf("\n=== PRECONDITION CHAINS from %s+0x%X down to %s ===\n", c.nameOf(fromRva).c_str(), fromRva, tname.c_str());
        if (ps.paths.empty()) {
            printf("no direct call path found from %s to %s within depth %d.\n", c.nameOf(fromRva).c_str(), tname.c_str(), depth);
            printf("//   This does NOT prove there is none: paths through vtable / fn-ptr dispatch are invisible\n"
                   "//   to a direct-call search. Run `reach %s` to see indirect entry points.\n", pos[1].c_str());
        }
        for (size_t i = 0; i < pathBlocks.size(); ++i) {
            printf("\n--- path %zu/%zu: ", i + 1, pathBlocks.size());
            printf("%s", c.nameOf(fromRva).c_str());
            for (auto& e : ps.paths[i].edges) printf(" -> %s", c.nameOf(e.calleeFn).c_str());
            printf(" ---\n");
            size_t totalMust = 0, totalUnknown = 0;
            for (auto& s : pathBlocks[i]) { totalMust += s.must.size(); for (auto& p : s.must) if (!p.known) totalUnknown++; }
            printf("    %zu MUST-hold predicate(s) composed along this path", totalMust);
            if (totalUnknown) printf(" (%zu of them UNKNOWN — see reasons)", totalUnknown);
            printf("\n");
            for (auto& s : pathBlocks[i]) printSite(s, "    ");
        }
        if (ps.truncatedByMax || ps.paths.size() >= (size_t)maxN)
            printf("\n// TRUNCATED: stopped at --max %d path(s). More call paths exist. Raise --max to see them.\n", maxN);
        if (ps.truncatedByDepth)
            printf("// TRUNCATED: %zu branch(es) of the search hit the --depth %d limit and were not expanded.\n",
                   ps.truncatedByDepth, depth);
        if (ps.hitNodeCap)
            printf("// TRUNCATED: path search node cap reached; results are a SUBSET of all paths.\n");
    } else {
        printf("\n=== CALL-SITE PRECONDITIONS (%zu direct call/jmp site(s)) ===\n", totalSites);
        if (totalSites == 0)
            printf("no DIRECT call sites. The function may still be dispatched indirectly — run\n"
                   "  reach %s %s\n"
                   "to check vtable / fn-ptr tables before concluding anything.\n", pos[0].c_str(), pos[1].c_str());
        for (auto& s : siteResults) printSite(s, "");
        if (totalSites > shownSites)
            printf("\n// TRUNCATED: showing %zu of %zu call site(s) (--max %d). %zu site(s) NOT shown.\n",
                   shownSites, totalSites, maxN, totalSites - shownSites);
    }

    if (!noNoop) {
        printf("\n=== SILENT NO-OP PATHS in %s+0x%X ===\n", tname.c_str(), target);
        if (nr.looksLikeStub)
            printf("!! %s+0x%X has NO .pdata entry and is only %zu instruction(s) long: it is a STUB,\n"
                   "!! not a function body. The real body is almost certainly +0x%X — re-run:\n"
                   "!!     guards %s 0x%X\n"
                   "!! Everything below describes the STUB, so \"no guards here\" says nothing about the body.\n",
                   tname.c_str(), target, nr.audit.insns, nr.nextRealFn, pos[0].c_str(), nr.nextRealFn);
        printf("// a path from entry to a return that performs NO store to non-stack memory and NO call:\n"
               "// i.e. exactly the \"it ran, it returned, nothing happened\" symptom.\n");
        if (!nr.ok) {
            printf("UNKNOWN: %s\n", nr.error.c_str());
        } else if (nr.wholeFnIsNoOp) {
            printf("!! THE WHOLE FUNCTION IS A NO-OP: it contains no store to non-stack memory and no call at all.\n");
            guardpp::PrintAudit(nr.audit, tname.c_str(), "  ");
        } else if (nr.entryHasWork) {
            printf("NONE. The entry block itself stores or calls, so there is no guard clause that can skip\n"
                   "all work — every execution of this function does something before it can return.\n");
            guardpp::PrintAudit(nr.audit, tname.c_str(), "  ");
        } else if (nr.paths.empty()) {
            printf("NONE. Every path from entry to a return passes through a block that stores or calls.\n");
            guardpp::PrintAudit(nr.audit, tname.c_str(), "  ");
        } else {
            for (size_t i = 0; i < nr.paths.size(); ++i) {
                const guardpp::NoOpPath& p = nr.paths[i];
                printf("\n  no-op path %zu: %s at 0x%llX", i + 1,
                       p.viaTailJmp ? "tail-jmp out" : "returns", (unsigned long long)p.retAddr);
                if (p.viaTailJmp) printf(" -> 0x%llX", (unsigned long long)p.tailTarget);
                if (!p.retValue.empty()) printf("   return value = %s", p.retValue.c_str());
                printf("\n");
                if (p.chain.empty())
                    printf("    (no predicate) — this path is UNCONDITIONAL: the function can reach this return\n"
                           "    without doing any work on every call.\n");
                else
                    printf("    triggered when ALL of the following hold (innermost last):\n");
                for (auto& pr : p.chain) guardpp::PrintPredicate(pr, "      ", true);
            }
            if (nr.totalNoOpExits > nr.paths.size())
                printf("\n// TRUNCATED: showing %zu of %zu no-op exit(s) (--max %d).\n",
                       nr.paths.size(), nr.totalNoOpExits, maxN);
            guardpp::PrintAudit(nr.audit, tname.c_str(), "  ");
        }
        if (!nr.unknownExits.empty()) {
            printf("  !! %zu computed jump(s) reachable without doing work:", nr.unknownExits.size());
            for (size_t i = 0; i < nr.unknownExits.size() && i < 8; ++i) printf(" 0x%llX", (unsigned long long)nr.unknownExits[i]);
            printf("\n  There may be further no-op exits beyond them that this analysis CANNOT see.\n");
        }

        // ---- guard clauses that jump straight to the epilogue ----
        printf("\n--- EARLY-OUT GUARD CLAUSES (bail straight to the epilogue) ---\n");
        printf("// one edge returns without doing the work, the other edge does it. This is found\n"
               "// independently of the prologue, so a stack probe / cookie call cannot mask it.\n");
        if (!nr.ok) printf("UNKNOWN: %s\n", nr.error.c_str());
        else if (nr.earlyOuts.empty())
            printf("NONE. No conditional in %s sends control to a return that skips all remaining work.\n", tname.c_str());
        else {
            for (size_t i = 0; i < nr.earlyOuts.size(); ++i) {
                const guardpp::EarlyOut& E = nr.earlyOuts[i];
                printf("\n  early-out %zu: bails to %s at 0x%llX", i + 1,
                       E.viaTailJmp ? "a tail-jmp" : "a return", (unsigned long long)E.retAddr);
                if (E.viaTailJmp) printf(" -> 0x%llX", (unsigned long long)E.tailTarget);
                if (!E.retValue.empty()) printf("   return value = %s", E.retValue.c_str());
                printf("\n    bails when:\n");
                guardpp::PrintPredicate(E.cond, "      ", true);
            }
            if (nr.totalEarlyOuts > nr.earlyOuts.size())
                printf("\n// TRUNCATED: showing %zu of %zu early-out(s) (--max %d).\n",
                       nr.earlyOuts.size(), nr.totalEarlyOuts, maxN);
        }

        // ---- what state actually gates this function ----
        printf("\n--- WHAT GATES %s (conditionals reading a struct field or a global) ---\n", tname.c_str());
        // The exhaustiveness claim is only true when we actually reached all of the
        // function. An UNRESOLVED computed jump means whole blocks were never decoded:
        // on sub_18019DF80 the entire identity-compare chain hangs off one such jump,
        // and claiming "not present in this function" about code we never looked at is
        // the worst thing this verb can do -- it converts a gap into a false negative
        // that a reader has no way to detect.
        if (nr.audit.indirectAddrs.empty())
            printf("// exhaustive over the decoded CFG: if a condition you expected is NOT listed here,\n"
                   "// it is not present in this function. Confirming absence is a result, not a gap.\n");
        else {
            printf("// *** NOT EXHAUSTIVE: %zu computed jump(s) were not resolved, so blocks reachable only\n"
                   "// *** through them were never decoded. Conditions absent from this list may simply be in\n"
                   "// *** code we did not reach. Unresolved at:", nr.audit.indirectAddrs.size());
            size_t shown = nr.audit.indirectAddrs.size() < 6 ? nr.audit.indirectAddrs.size() : 6;
            for (size_t k = 0; k < shown; ++k) printf(" 0x%llX", (unsigned long long)nr.audit.indirectAddrs[k]);
            if (shown < nr.audit.indirectAddrs.size()) printf(" …+%zu more", nr.audit.indirectAddrs.size() - shown);
            printf("\n// *** `func <addr>` resolves jump tables; cross-check there before concluding absence.\n");
        }
        if (!nr.ok) printf("UNKNOWN: %s\n", nr.error.c_str());
        else if (nr.gates.empty())
            printf("NONE. No conditional in %s branches on a struct field or a global; every branch\n"
                   "here tests a register-local or call-returned value.\n", tname.c_str());
        else {
            for (auto& G : nr.gates) {
                printf("  %s\n", G.isEarlyOut ? "[EARLY-OUT]" : "[selects a path]");
                guardpp::PrintPredicate(G.cond, "      ", true);
                // A predicate alone answers "was a path selected". This answers "INSTEAD OF WHAT",
                // which is the question a reader actually has: a gate that skips the one call that
                // puts bytes on the wire is the difference between "it ran" and "it did nothing".
                if (!G.onlyTaken.empty() || !G.onlyFall.empty()) {
                    if (!G.onlyFall.empty()) {
                        printf("      >> when TAKEN this SKIPS %zu call(s) the other edge makes:",
                               G.onlyFall.size());
                        for (uint64_t a : G.onlyFall) printf(" %s", c.nameOf((uint32_t)(a - c.g.base)).c_str());
                        printf("\n");
                    }
                    if (!G.onlyTaken.empty()) {
                        printf("      >> when NOT taken this SKIPS %zu call(s) the taken edge makes:",
                               G.onlyTaken.size());
                        for (uint64_t a : G.onlyTaken) printf(" %s", c.nameOf((uint32_t)(a - c.g.base)).c_str());
                        printf("\n");
                    }
                    if (G.suppressTruncated) printf("      >> (list truncated)\n");
                }
            }
            if (nr.totalGates > nr.gates.size())
                printf("// TRUNCATED: showing %zu of %zu state-reading conditional(s) (--max %d).\n",
                       nr.gates.size(), nr.totalGates, maxN);
        }
    }

    printf("\n// polarity check: for each predicate the raw bytes of BOTH the compare and the branch are\n"
           "// printed above. `NOT taken` means the fall-through edge is the one that reaches the call.\n");
    cs_close(&h);
    if (!onlyNoop && !fromRva && totalSites == 0 && (noNoop || (nr.paths.empty() && nr.earlyOuts.empty()))) return 3;
    return 0;
}
