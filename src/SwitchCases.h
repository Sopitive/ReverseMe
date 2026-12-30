#pragma once
#include "platform_compat.h"   // F1 shim: fixed-width ints + <cstdint>/<cstdio>/<cstring>/<cstdlib> (LLP64/wchar landmines)
#include "help/Help.h"   // UsageHint: usage errors exit 2 and point at `reverseme help <verb>`
// ---------------------------------------------------------------------------
// SwitchCases.h  --  `cases`: a dispatcher's case -> handler map.
//
// `func` renders switches, but three things it does NOT give you, and all three
// were hand-extracted with a throwaway Python slicer during the message-dispatcher
// work:
//
//   1. the ARM ADDRESS RANGE, so you can go read/patch/breakpoint just that arm;
//   2. the CALLEES that arm reaches, which is what actually identifies a handler;
//   3. the arm -> SWITCHED-VALUE mapping. MSVC biases the index (`lea eax,[rbx-2]`
//      then a 46-entry table) so "case 0" in a listing is wire value 2. Printing
//      the raw table index as if it were the case value is the single most
//      dangerous thing this verb could do, so the bias is recovered explicitly
//      and, when it cannot be, the values are printed as INDICES and labelled.
//
// Correctness posture, same as the rest of the tool:
//   * the jump table is read TWICE, by two independent readers -- PeGeom::fileOffOf
//     (what the CFG/dataxref path uses) and the byte-at-a-time section walk that
//     `readstatic` uses -- and any disagreement is REPORTED, not averaged away.
//   * an entry that does not land inside the function is not silently dropped:
//     the table is truncated there and the count actually validated is printed
//     next to the count the `cmp`-bound implied.
//   * an indirect jump whose idiom is not recognised is listed as UNRESOLVED with
//     the reason. It is never omitted, because an omitted dispatch reads as "this
//     function has no switch".
//
// Included from Cli.cpp AFTER GuardAnalysis.h / PathAnalysis.h.
// ---------------------------------------------------------------------------

namespace swpp {

struct CallInArm { uint64_t at = 0; uint64_t target = 0; std::string name; bool indirect = false; std::string text; };

struct Arm {
    int64_t  caseValue = 0;      // switched value (index + bias) -- meaningful only if biasKnown
    uint32_t index = 0;          // raw table index
    uint64_t start = 0, end = 0; // [start, end) contiguous arm body
    size_t   insns = 0;
    std::string exitKind;        // "jmp" | "ret" | "fallthrough" | "conditional" | "indirect" | "not decoded"
    uint64_t exitTarget = 0;
    std::vector<CallInArm> calls;
    bool decoded = false;        // the arm start was reached by the recursive-descent decode
};

struct Dispatch {
    uint64_t jmpAt = 0;
    std::string jmpText, jmpRaw;
    bool recognised = false;
    std::string unrecognisedWhy;

    // table geometry
    uint32_t tableRva = 0;
    int      entrySize = 4;
    bool     baseRelative = true;        // entries are RVAs added to the image base
    uint32_t byteTableRva = 0;           // two-level MSVC: index -> byte -> table slot
    bool     twoLevel = false;
    uint32_t boundImm = 0;               // from `cmp idx, N`
    bool     haveBound = false;
    uint64_t boundAt = 0;
    std::string boundText;
    uint64_t defaultTarget = 0;
    uint32_t entriesFromBound = 0;
    uint32_t entriesValidated = 0;
    uint32_t ceilingRva = 0;             // where the table CANNOT extend past
    std::string ceilingWhy;              // why it stops there
    std::string countEvidence;           // how the entry count was established

    // index / bias
    std::string indexReg;
    bool     biasKnown = false;
    int64_t  bias = 0;                   // caseValue = index + bias
    std::string biasEvidence;
    uint64_t biasAt = 0;
    std::string indexExpr;               // what the switched value is read FROM, when recoverable

    // table read cross-check
    bool     readersAgree = true;
    size_t   readerMismatches = 0;
    size_t   bytesCompared = 0;
    bool     tableInBss = false;

    std::vector<uint32_t> rawIndexToSlot;   // two-level byte table, when present
    std::vector<Arm> arms;
    // several case indices commonly share one target
    std::map<uint64_t, std::vector<int64_t>> sharedTargets;   // target -> case values (or indices)
};

// --- the two readers, kept deliberately separate ---------------------------
// A: what the CFG / dataxref / jump-table paths use.
static bool ReadGeom(const PeGeom& g, uint32_t rva, void* dst, size_t n) {
    long long fo = g.fileOffOf(rva);
    if (fo < 0 || (size_t)fo + n > g.img.size()) return false;
    memcpy(dst, &g.img[(size_t)fo], n);
    return true;
}
// B: byte-at-a-time through the section table, zero-filling anything past raw data.
//    This is exactly what `readstatic` does, transcribed rather than shared, so the
//    comparison below is a genuine second opinion and not the same code twice.
static bool ReadStaticStyle(const PeGeom& g, uint32_t rva, uint8_t* dst, size_t n, bool& anyRaw) {
    anyRaw = false;
    for (size_t i = 0; i < n; ++i) {
        uint32_t r = rva + (uint32_t)i;
        const ExSec* s = nullptr;
        for (auto& sec : g.secs)
            if (r >= sec.va && r < sec.va + (std::max)(sec.vs, sec.rs)) { s = &sec; break; }
        if (s && (r - s->va) < s->rs && (size_t)s->rp + (r - s->va) < g.img.size()) {
            dst[i] = g.img[s->rp + (r - s->va)]; anyRaw = true;
        } else dst[i] = 0;
    }
    return true;
}

static bool IsWidthExt(unsigned id) {
    return id == X86_INS_CDQE || id == X86_INS_CDQ || id == X86_INS_CWDE ||
           id == X86_INS_CWD  || id == X86_INS_CQO;
}

// Recover the index bias: caseValue = tableIndex + bias.
// MSVC normalises `switch (v)` with a non-zero lowest case by emitting
// `lea eax,[v-LOW]` (or `sub eax,LOW`) before the bound check, so the table index
// is v-LOW and the true case value is index+LOW.
static void RecoverBias(csh h, const PeGeom& g, const guardpp::FnCfg& fn, size_t fromIdx,
                        int idxGp, Dispatch& D) {
    int64_t bias = 0;
    int steps = 0;
    for (size_t i = fromIdx; i-- > 0 && steps < 48; ++steps) {
        const guardpp::Ins& I = fn.ins[i];
        if (IsWidthExt(I.id)) continue;                     // cdqe/movsxd widening: value unchanged
        bool writes = false;
        for (const guardpp::Op& o : I.ops)
            if (o.type == X86_OP_REG && (o.access & CS_AC_WRITE) && guardpp::GpIndex(o.reg) == idxGp) { writes = true; break; }
        if (!writes) continue;
        if (I.id == X86_INS_LEA && I.ops.size() >= 2 && I.ops[1].type == X86_OP_MEM &&
            I.ops[1].midx == X86_REG_INVALID && I.ops[1].mbase != X86_REG_RIP &&
            I.ops[1].mbase != X86_REG_INVALID) {
            D.bias = bias - I.ops[1].mdisp;
            D.biasKnown = true; D.biasAt = I.addr;
            D.biasEvidence = I.text();
            D.indexExpr = guardpp::RegName(h, I.ops[1].mbase);
            return;
        }
        if (I.id == X86_INS_SUB && I.ops.size() >= 2 && I.ops[1].type == X86_OP_IMM) { bias += I.ops[1].imm; continue; }
        if (I.id == X86_INS_ADD && I.ops.size() >= 2 && I.ops[1].type == X86_OP_IMM) { bias -= I.ops[1].imm; continue; }
        if (I.id == X86_INS_MOV || I.id == X86_INS_MOVZX || I.id == X86_INS_MOVSX || I.id == X86_INS_MOVSXD) {
            if (I.ops.size() >= 2) {
                D.bias = bias; D.biasKnown = true; D.biasAt = I.addr; D.biasEvidence = I.text();
                if (I.ops[1].type == X86_OP_MEM) D.indexExpr = guardpp::RenderMem(h, g, I, I.ops[1]).text;
                else if (I.ops[1].type == X86_OP_REG) D.indexExpr = guardpp::RegName(h, I.ops[1].reg);
                return;
            }
        }
        // Some other definition of the index register: we can no longer claim a bias.
        D.biasKnown = false;
        char b[224];
        std::snprintf(b, sizeof b, "index register last defined at 0x%llX by `%s`, which is not a recognised "
                                   "normalisation form -- the bias is NOT guessed",
                      (unsigned long long)I.addr, I.text().c_str());
        D.biasEvidence = b;
        return;
    }
    D.biasKnown = false;
    D.biasEvidence = "no definition of the index register found within 48 instructions before the dispatch";
}

// `cmp idx, N` immediately followed by `ja/jae` is the MSVC range check; N+1 is the
// entry count and the branch target is `default:`.
static void RecoverBound(const guardpp::FnCfg& fn, size_t fromIdx, int idxGp, Dispatch& D) {
    int steps = 0;
    for (size_t i = fromIdx; i-- > 0 && steps < 48; ++steps) {
        const guardpp::Ins& I = fn.ins[i];
        if (I.id != X86_INS_CMP || I.ops.size() < 2) continue;
        if (I.ops[0].type != X86_OP_REG || I.ops[1].type != X86_OP_IMM) continue;
        if (guardpp::GpIndex(I.ops[0].reg) != idxGp) continue;
        if (I.ops[1].imm < 0 || I.ops[1].imm > 4096) continue;
        D.haveBound = true; D.boundImm = (uint32_t)I.ops[1].imm;
        D.boundAt = I.addr; D.boundText = I.text();
        D.entriesFromBound = D.boundImm + 1;
        if (i + 1 < fn.ins.size()) {
            const guardpp::Ins& J = fn.ins[i + 1];
            if ((J.id == X86_INS_JA || J.id == X86_INS_JAE) && J.hasTarget) {
                D.defaultTarget = J.target;
                D.boundText += " / " + J.text();
            }
        }
        return;
    }
}

// Recognise the MSVC image-base-relative dispatch and fill in the geometry.
//   lea  rB,[rip-K]                 ; rB = image base
//   [movzx rI, byte [rB+rV+BYTETBL] ; two-level only]
//   mov  eJ,[rB + rI*4 + TABLE]
//   add  rJ, rB
//   jmp  rJ
static void RecogniseDispatch(csh h, const PeGeom& g, const guardpp::FnCfg& fn, size_t jmpIdx, Dispatch& D) {
    const guardpp::Ins& J = fn.ins[jmpIdx];
    D.jmpAt = J.addr; D.jmpText = J.text(); D.jmpRaw = J.rawHex();

    if (J.ops.empty()) { D.unrecognisedWhy = "the jump has no decoded operand"; return; }

    // ---- form 2: jmp qword [idx*8 + TABLE]  (absolute 64-bit table) ----
    if (J.ops[0].type == X86_OP_MEM) {
        const guardpp::Op& m = J.ops[0];
        if (m.midx != X86_REG_INVALID && m.mscale == 8 && m.mdisp > 0 && m.mbase == X86_REG_INVALID) {
            D.recognised = true; D.baseRelative = false; D.entrySize = 8;
            D.tableRva = (uint32_t)m.mdisp;
            D.indexReg = guardpp::RegName(h, m.midx);
            int gp = guardpp::GpIndex(m.midx);
            if (gp >= 0) { RecoverBound(fn, jmpIdx, gp, D); RecoverBias(h, g, fn, jmpIdx, gp, D); }
            return;
        }
        D.unrecognisedWhy = "indirect jump through memory `" + J.text() +
                            "` is not a dense jump table (looks like a function-pointer / vtable dispatch); "
                            "its targets are NOT enumerable from these bytes";
        return;
    }
    if (J.ops[0].type != X86_OP_REG) { D.unrecognisedWhy = "indirect jump operand is neither a register nor memory"; return; }

    int jmpGp = guardpp::GpIndex(J.ops[0].reg);
    if (jmpGp < 0) { D.unrecognisedWhy = "jump register is not a plain GP register"; return; }

    // walk back for `add jmpReg, baseReg` then `mov jmpReg32, [baseReg + idx*4 + TABLE]`
    int baseGp = -1; unsigned baseReg = 0;
    size_t movIdx = (size_t)-1;
    int steps = 0;
    for (size_t i = jmpIdx; i-- > 0 && steps < 16; ++steps) {
        const guardpp::Ins& I = fn.ins[i];
        if (baseGp < 0) {
            if (I.id == X86_INS_ADD && I.ops.size() >= 2 &&
                I.ops[0].type == X86_OP_REG && guardpp::GpIndex(I.ops[0].reg) == jmpGp &&
                I.ops[1].type == X86_OP_REG) {
                baseReg = I.ops[1].reg; baseGp = guardpp::GpIndex(I.ops[1].reg);
            }
            continue;
        }
        if ((I.id == X86_INS_MOV || I.id == X86_INS_MOVSXD) && I.ops.size() >= 2 &&
            I.ops[0].type == X86_OP_REG && guardpp::GpIndex(I.ops[0].reg) == jmpGp &&
            I.ops[1].type == X86_OP_MEM &&
            guardpp::GpIndex(I.ops[1].mbase) == baseGp &&
            I.ops[1].midx != X86_REG_INVALID && I.ops[1].mscale == 4 && I.ops[1].mdisp > 0) {
            movIdx = i; break;
        }
    }
    if (movIdx == (size_t)-1) {
        D.unrecognisedWhy = "no MSVC jump-table idiom (`mov r32,[base+idx*4+TABLE]` / `add r,base` / `jmp r`) "
                            "in the 16 instructions before the jump -- this is most likely a function-pointer "
                            "or vtable dispatch, whose targets are not statically enumerable";
        return;
    }

    // confirm the base register really holds the image base
    bool baseOk = false; uint64_t baseAt = 0;
    for (size_t i = 0; i < jmpIdx; ++i) {
        const guardpp::Ins& I = fn.ins[i];
        if (I.id != X86_INS_LEA || I.ops.size() < 2) continue;
        if (I.ops[0].type != X86_OP_REG || guardpp::GpIndex(I.ops[0].reg) != baseGp) continue;
        if (I.ops[1].type != X86_OP_MEM || I.ops[1].mbase != X86_REG_RIP) continue;
        if (I.addr + I.size + (uint64_t)I.ops[1].mdisp == g.base) { baseOk = true; baseAt = I.addr; }
    }
    (void)baseReg;

    const guardpp::Ins& M = fn.ins[movIdx];
    D.tableRva = (uint32_t)M.ops[1].mdisp;
    D.entrySize = 4; D.baseRelative = true;
    D.indexReg = guardpp::RegName(h, M.ops[1].midx);
    int idxGp = guardpp::GpIndex(M.ops[1].midx);

    if (!baseOk) {
        // The displacement is only an RVA if the base register is the image base. Without
        // that proof the "table" address is a guess, and a guessed table is worse than none.
        D.unrecognisedWhy = "found `mov r32,[base+idx*4+0x" + [&]{ char b[16]; std::snprintf(b, sizeof b, "%X", D.tableRva); return std::string(b); }() +
                            "]` but could NOT prove the base register holds the image base "
                            "(no `lea base,[rip-K]` resolving to it earlier in the function), so the table "
                            "address is not established and no cases are reported";
        return;
    }
    (void)baseAt;

    // ---- two-level: idx came from a byte table ----
    if (idxGp >= 0) {
        int steps2 = 0;
        for (size_t i = movIdx; i-- > 0 && steps2 < 12; ++steps2) {
            const guardpp::Ins& I = fn.ins[i];
            bool defsIdx = false;
            for (const guardpp::Op& o : I.ops)
                if (o.type == X86_OP_REG && (o.access & CS_AC_WRITE) && guardpp::GpIndex(o.reg) == idxGp) { defsIdx = true; break; }
            if (!defsIdx) continue;
            if (I.id == X86_INS_MOVZX && I.ops.size() >= 2 && I.ops[1].type == X86_OP_MEM &&
                I.ops[1].size == 1 && guardpp::GpIndex(I.ops[1].mbase) == baseGp &&
                I.ops[1].midx != X86_REG_INVALID && I.ops[1].mdisp > 0) {
                D.twoLevel = true;
                D.byteTableRva = (uint32_t)I.ops[1].mdisp;
                D.indexReg = guardpp::RegName(h, I.ops[1].midx);
                idxGp = guardpp::GpIndex(I.ops[1].midx);
            }
            break;
        }
    }

    D.recognised = true;
    if (idxGp >= 0) {
        RecoverBound(fn, movIdx, idxGp, D);
        RecoverBias(h, g, fn, D.haveBound && D.boundAt ? fn.byAddr.at(D.boundAt) : movIdx, idxGp, D);
    }
}

// Where can a table NOT extend past? MSVC packs a function's tables back to back at
// the end of its body, so probing an unbounded table walks straight into the NEXT
// one and reports twice the entries with a straight face. That is the single most
// dangerous error this verb can make, so every OTHER table start in the same function
// is a hard ceiling, as is the end of the function.
static uint32_t CeilingFor(uint32_t rva, const std::vector<uint32_t>& others, uint32_t fnHi,
                           std::string& why) {
    uint32_t c = fnHi; why = "end of the function";
    for (uint32_t o : others) {
        if (o <= rva || o >= c) continue;
        c = o;
        char b[96]; std::snprintf(b, sizeof b, "the next jump table in this function, at +0x%X", o);
        why = b;
    }
    return c;
}

// Read the table(s) and build the index -> target map, cross-checking the readers.
static void ReadTable(const PeGeom& g, const guardpp::FnCfg& fn,
                      const std::vector<uint32_t>& otherTables, Dispatch& D,
                      std::vector<uint64_t>& targetOfIndex) {
    D.ceilingRva = CeilingFor(D.tableRva, otherTables, fn.hi, D.ceilingWhy);
    uint32_t roomEntries = (D.ceilingRva > D.tableRva) ? (D.ceilingRva - D.tableRva) / (uint32_t)D.entrySize : 0;

    uint32_t count;
    if (D.haveBound) {
        count = D.entriesFromBound;
        D.countEvidence = "the `cmp` range check";
    } else {
        count = roomEntries;
        if (count > 512) count = 512;
        char b[256];
        std::snprintf(b, sizeof b, "NO range check exists, so the count is bounded only by %s (+0x%X) and by "
                                   "entry validation -- it is NOT verified",
                      D.ceilingWhy.c_str(), D.ceilingRva);
        D.countEvidence = b;
    }
    if (count > 1024) count = 1024;

    // two-level byte table first (its own ceiling)
    if (D.twoLevel) {
        std::string bwhy;
        uint32_t bceil = CeilingFor(D.byteTableRva, otherTables, fn.hi, bwhy);
        uint32_t bcount = count;
        if (D.byteTableRva + bcount > bceil) bcount = (bceil > D.byteTableRva) ? bceil - D.byteTableRva : 0;
        std::vector<uint8_t> a(bcount), b(bcount);
        bool anyRaw = false;
        bool okA = bcount && ReadGeom(g, D.byteTableRva, a.data(), bcount);
        if (bcount) ReadStaticStyle(g, D.byteTableRva, b.data(), bcount, anyRaw);
        if (!okA) D.tableInBss = true;
        for (uint32_t i = 0; i < bcount; ++i) { ++D.bytesCompared; if (a[i] != b[i]) { ++D.readerMismatches; D.readersAgree = false; } }
        D.rawIndexToSlot.assign(a.begin(), a.end());
        if (count > bcount) count = bcount;
    }

    uint32_t slots = count;
    if (D.twoLevel) {
        slots = 0;
        for (uint32_t v : D.rawIndexToSlot) if (v + 1 > slots) slots = v + 1;
        if (!slots) slots = 1;
    }
    if (slots > roomEntries) slots = roomEntries;      // never read past the ceiling
    if (!slots) { D.entriesValidated = 0; targetOfIndex.clear(); return; }

    std::vector<uint64_t> slotTarget(slots, 0);
    std::vector<char> slotValid(slots, 0);
    size_t width = (size_t)D.entrySize;
    std::vector<uint8_t> ba(slots * width), bb(slots * width);
    bool anyRaw = false;
    bool okA = ReadGeom(g, D.tableRva, ba.data(), ba.size());
    ReadStaticStyle(g, D.tableRva, bb.data(), bb.size(), anyRaw);
    if (!okA) D.tableInBss = true;
    const std::vector<uint8_t>& tb = okA ? ba : bb;

    uint32_t lastSlot = 0;
    for (uint32_t s = 0; s < slots; ++s) {
        uint64_t tgt = 0;
        if (D.baseRelative) { int32_t e = 0; memcpy(&e, &tb[s * 4], 4); tgt = g.base + (uint64_t)(int64_t)e; }
        else { uint64_t q = 0; memcpy(&q, &tb[s * 8], 8); tgt = q; }
        uint32_t tr = (tgt >= g.base) ? (uint32_t)(tgt - g.base) : 0xFFFFFFFFu;
        // A real arm lands inside the function and before the table itself.
        if (tgt < g.base || tr < fn.lo || tr >= fn.hi || (D.tableRva && tr >= D.tableRva)) break;
        slotTarget[s] = tgt; slotValid[s] = 1; lastSlot = s + 1;
    }

    targetOfIndex.assign(count, 0);
    uint32_t valid = 0;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t s = D.twoLevel ? (i < D.rawIndexToSlot.size() ? D.rawIndexToSlot[i] : 0xFFFFFFFFu) : i;
        if (s >= slots || !slotValid[s]) break;
        targetOfIndex[i] = slotTarget[s];
        ++valid;
    }
    targetOfIndex.resize(valid);
    D.entriesValidated = valid;
    // Report the cross-check over the bytes we actually CONSUMED, not over the probe window:
    // "compared 256 bytes" when only 48 were table bytes overstates the check.
    for (size_t i = 0; i < (size_t)lastSlot * width && i < ba.size(); ++i) {
        ++D.bytesCompared; if (ba[i] != bb[i]) { ++D.readerMismatches; D.readersAgree = false; }
    }
}

static void BuildArms(const guardpp::FnCfg& fn, const reachpp::Ctx& rc, uint64_t base,
                      const std::vector<uint64_t>& targetOfIndex, Dispatch& D) {
    std::set<uint64_t> armStarts(targetOfIndex.begin(), targetOfIndex.end());
    if (D.defaultTarget) armStarts.insert(D.defaultTarget);

    for (uint32_t i = 0; i < targetOfIndex.size(); ++i) {
        Arm A;
        A.index = i;
        A.caseValue = D.biasKnown ? (int64_t)i + D.bias : (int64_t)i;
        A.start = targetOfIndex[i];
        auto it = fn.byAddr.find(A.start);
        if (it == fn.byAddr.end()) {
            A.exitKind = "not decoded";
            A.end = A.start;
            D.arms.push_back(A);
            D.sharedTargets[A.start].push_back(A.caseValue);
            continue;
        }
        A.decoded = true;
        size_t k = it->second;
        uint64_t end = A.start;
        for (;;) {
            const guardpp::Ins& I = fn.ins[k];
            if (I.addr != A.start && armStarts.count(I.addr)) { A.exitKind = "fallthrough"; A.exitTarget = I.addr; break; }
            end = I.addr + I.size;
            ++A.insns;
            if (I.isCall) {
                CallInArm c; c.at = I.addr; c.text = I.text();
                if (I.hasTarget) { c.target = I.target; c.name = rc.nameOf((uint32_t)(I.target - base)); }
                else c.indirect = true;
                A.calls.push_back(c);
            }
            if (I.isRet) { A.exitKind = "ret"; break; }
            if (I.isUncondJmp) {
                if (I.hasTarget) { A.exitKind = "jmp"; A.exitTarget = I.target; }
                else A.exitKind = "indirect";
                break;
            }
            if (I.isCond) { A.exitKind = "conditional"; A.exitTarget = I.hasTarget ? I.target : 0; break; }
            if (k + 1 >= fn.ins.size()) { A.exitKind = "end of decode"; break; }
            if (fn.ins[k + 1].addr != I.addr + I.size) { A.exitKind = "decode gap"; break; }
            ++k;
        }
        A.end = end;
        D.arms.push_back(A);
        D.sharedTargets[A.start].push_back(A.caseValue);
    }
}

static std::string JsonDispatch(const Dispatch& D, uint64_t base) {
    std::ostringstream o;
    auto hx = [](uint64_t v) { char b[32]; std::snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return std::string(b); };
    o << "{\"jmp_at\":\"" << hx(D.jmpAt) << "\",\"jmp\":\"" << JsonEsc(D.jmpText) << "\",\"jmp_raw\":\"" << D.jmpRaw << "\""
      << ",\"recognised\":" << (D.recognised ? "true" : "false");
    if (!D.recognised) { o << ",\"why\":\"" << JsonEsc(D.unrecognisedWhy) << "\"}"; return o.str(); }
    o << ",\"table_rva\":\"" << hx(D.tableRva) << "\",\"entry_size\":" << D.entrySize
      << ",\"entries_base_relative\":" << (D.baseRelative ? "true" : "false")
      << ",\"two_level\":" << (D.twoLevel ? "true" : "false")
      << ",\"byte_table_rva\":" << (D.twoLevel ? "\"" + hx(D.byteTableRva) + "\"" : "null")
      << ",\"bound\":" << (D.haveBound ? std::to_string(D.boundImm) : "null")
      << ",\"bound_at\":" << (D.haveBound ? "\"" + hx(D.boundAt) + "\"" : "null")
      << ",\"bound_text\":\"" << JsonEsc(D.boundText) << "\""
      << ",\"entries_from_bound\":" << D.entriesFromBound
      << ",\"entries_validated\":" << D.entriesValidated
      << ",\"entry_count_verified\":" << (D.haveBound ? "true" : "false")
      << ",\"entry_count_evidence\":\"" << JsonEsc(D.countEvidence) << "\""
      << ",\"table_ceiling_rva\":\"" << hx(D.ceilingRva) << "\",\"table_ceiling_why\":\"" << JsonEsc(D.ceilingWhy) << "\""
      << ",\"default_target\":" << (D.defaultTarget ? "\"" + hx(D.defaultTarget) + "\"" : "null")
      << ",\"index_register\":\"" << D.indexReg << "\""
      << ",\"bias_known\":" << (D.biasKnown ? "true" : "false")
      << ",\"bias\":" << (D.biasKnown ? std::to_string(D.bias) : "null")
      << ",\"bias_evidence\":\"" << JsonEsc(D.biasEvidence) << "\""
      << ",\"index_expr\":\"" << JsonEsc(D.indexExpr) << "\""
      << ",\"table_readers_agree\":" << (D.readersAgree ? "true" : "false")
      << ",\"table_reader_mismatched_bytes\":" << D.readerMismatches
      << ",\"table_bytes_compared\":" << D.bytesCompared
      << ",\"arms\":[";
    for (size_t i = 0; i < D.arms.size(); ++i) {
        const Arm& A = D.arms[i];
        o << (i ? "," : "") << "{\"case\":" << A.caseValue << ",\"index\":" << A.index
          << ",\"case_is_index_only\":" << (D.biasKnown ? "false" : "true")
          << ",\"start\":\"" << hx(A.start) << "\",\"start_rva\":\"" << hx(A.start - base) << "\""
          << ",\"end\":\"" << hx(A.end) << "\",\"insns\":" << A.insns
          << ",\"decoded\":" << (A.decoded ? "true" : "false")
          << ",\"exit\":\"" << A.exitKind << "\""
          << ",\"exit_target\":" << (A.exitTarget ? "\"" + hx(A.exitTarget) + "\"" : "null")
          << ",\"calls\":[";
        for (size_t k = 0; k < A.calls.size(); ++k)
            o << (k ? "," : "") << "{\"at\":\"" << hx(A.calls[k].at) << "\",\"target\":"
              << (A.calls[k].indirect ? "null" : "\"" + hx(A.calls[k].target) + "\"")
              << ",\"name\":\"" << JsonEsc(A.calls[k].name) << "\",\"indirect\":"
              << (A.calls[k].indirect ? "true" : "false") << ",\"text\":\"" << JsonEsc(A.calls[k].text) << "\"}";
        o << "]}";
    }
    o << "]}";
    return o.str();
}

}   // namespace swpp

// ---------------------------------------------------------------------------
// cases <module> <fn|rva> [--max-arms N] [--dll <path>] [--json]
// ---------------------------------------------------------------------------
static int RunCases(int argc, char** argv) {
    std::string dllOverride; std::vector<std::string> pos;
    bool json = false; int maxArms = 0;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i];
        else if (a == "--json") json = true;
        else if ((a == "--max-arms" || a == "--max") && i + 1 < argc) maxArms = atoi(argv[++i]);
        else pos.push_back(a);
    }
    SplitCombinedModuleAddr(pos);   // accept `module+0xRVA` (the form `func` takes)
    if (pos.size() < 2) {
        std::cerr <<
            "usage: reverseme cases <module> <fn|rva> [--max-arms N] [--dll <path>] [--json]\n"
            "\n"
            "A dispatcher's case -> handler map: for every switch in <fn>,\n"
            "  case VALUE -> arm START..END -> the calls that arm makes.\n"
            "The index BIAS is recovered (MSVC emits `lea eax,[v-LOW]`, so table index 0 is case LOW);\n"
            "when it cannot be recovered the column is printed as a raw INDEX and labelled as such.\n"
            "Two-level MSVC tables (byte index -> 4-byte RVA table) are followed.\n"
            "The table is read by TWO independent readers (the CFG reader and readstatic's byte walk)\n"
            "and any disagreement is reported. An unrecognised indirect jump is listed as UNRESOLVED,\n"
            "never omitted.\n"
            "aliases: switch, arms\n"
            "exit codes: 0 ok, 1 error, 3 function decoded but contains no indirect dispatch\n";
        return rmhelp::UsageHint("cases");
    }

    reachpp::Ctx c;
    if (!LoadPeGeom(pos[0], dllOverride, c.g)) return 1;
    std::string err;
    if (!reachpp::BuildCtx(c, err)) { std::cerr << "[ERROR] " << err << "\n"; return 1; }
    uint32_t target = 0;
    if (!reachpp::ResolveTarget(c, pos[1], target, err)) { std::cerr << "[ERROR] " << err << "\n"; return 1; }

    pathpp::OwnerInfo ow = pathpp::OwnerOf(c.g, c, target);
    uint32_t fnRva = ow.fnRva ? ow.fnRva : target;

    csh h = 0;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) { std::cerr << "[ERROR] capstone init failed\n"; return 1; }
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);

    guardpp::FnCfg fn;
    guardpp::DecodeFn(c.g, fnRva, fn);
    if (!fn.ok) {
        std::cerr << "[ERROR] " << (fn.error.empty() ? "CFG build failed" : fn.error) << "\n";
        cs_close(&h); return 1;
    }
    const uint64_t base = c.g.base;
    std::string fname = c.nameOf(fnRva);

    // TWO passes on purpose. A function's jump tables sit back-to-back at the end of its
    // body, so an unbounded table probed on its own runs into its neighbour and reports
    // double the entries. Recognise every dispatch FIRST, so each table knows where the
    // next one starts and can be truncated there.
    std::vector<swpp::Dispatch> ds;
    for (size_t i = 0; i < fn.ins.size(); ++i) {
        const guardpp::Ins& I = fn.ins[i];
        if (!I.isUncondJmp || !I.isIndirect) continue;
        swpp::Dispatch D;
        swpp::RecogniseDispatch(h, c.g, fn, i, D);
        ds.push_back(D);
    }
    std::vector<uint32_t> tableRvas;
    for (auto& D : ds) {
        if (!D.recognised) continue;
        if (D.tableRva) tableRvas.push_back(D.tableRva);
        if (D.twoLevel && D.byteTableRva) tableRvas.push_back(D.byteTableRva);
    }
    for (auto& D : ds) {
        if (!D.recognised) continue;
        std::vector<uint32_t> others;
        for (uint32_t r : tableRvas) if (r != D.tableRva && r != D.byteTableRva) others.push_back(r);
        std::vector<uint64_t> tgt;
        swpp::ReadTable(c.g, fn, others, D, tgt);
        swpp::BuildArms(fn, c, base, tgt, D);
    }

    if (json) {
        std::ostringstream o;
        char fb[32]; std::snprintf(fb, sizeof fb, "0x%X", fnRva);
        o << "{\"module\":\"" << JsonEsc(c.g.moduleName) << "\",\"function\":\"" << JsonEsc(fname)
          << "\",\"function_rva\":\"" << fb << "\",\"image_base\":\"0x" << std::hex << base << std::dec << "\""
          << ",\"owner_resolved_by\":\"" << JsonEsc(ow.how) << "\""
          << ",\"dispatches\":[";
        for (size_t i = 0; i < ds.size(); ++i) o << (i ? "," : "") << swpp::JsonDispatch(ds[i], base);
        o << "],\"audit\":" << guardpp::JsonAudit(fn.audit) << "}";
        printf("%s\n", o.str().c_str());
        cs_close(&h);
        return ds.empty() ? 3 : 0;
    }

    printf("// cases %s  %s +0x%X (VA 0x%llX)   bounds +0x%X..+0x%X\n", c.g.moduleName.c_str(), fname.c_str(),
           fnRva, (unsigned long long)(base + fnRva), fn.lo, fn.hi);
    printf("// %zu indirect dispatch(es) in the decoded body\n", ds.size());
    if (ds.empty()) {
        printf("\nno indirect jump in %s: it contains no jump-table switch (a chain of `cmp`/`je` is a switch in\n"
               "source but not in the machine code, and is not what this verb reports).\n", fname.c_str());
        guardpp::PrintAudit(fn.audit, fname.c_str(), "");
        cs_close(&h);
        return 3;
    }

    int n = 0;
    for (auto& D : ds) {
        printf("\n=== dispatch #%d  `%s` @ 0x%llX (+0x%llX)   raw: %s\n", ++n, D.jmpText.c_str(),
               (unsigned long long)D.jmpAt, (unsigned long long)(D.jmpAt - base), D.jmpRaw.c_str());
        if (!D.recognised) {
            printf("  UNRESOLVED: %s\n", D.unrecognisedWhy.c_str());
            continue;
        }
        printf("  index register : %s\n", D.indexReg.c_str());
        if (!D.indexExpr.empty())
            printf("  switched value : %s\n", D.indexExpr.c_str());
        if (D.biasKnown)
            printf("  bias           : case value = table index %s%lld   (from `%s` @ 0x%llX)\n",
                   D.bias >= 0 ? "+ " : "- ", (long long)(D.bias >= 0 ? D.bias : -D.bias),
                   D.biasEvidence.c_str(), (unsigned long long)D.biasAt);
        else
            printf("  bias           : UNKNOWN -- %s.\n"
                   "                   The `case` column below is therefore the RAW TABLE INDEX, not the switched value.\n",
                   D.biasEvidence.c_str());
        if (D.haveBound)
            printf("  bound          : `%s` @ 0x%llX  -> %u entries (index 0..%u)%s\n",
                   D.boundText.c_str(), (unsigned long long)D.boundAt, D.entriesFromBound, D.boundImm,
                   D.defaultTarget ? "" : "  (no `ja` after the compare: default target unknown)");
        else
            printf("  bound          : NOT FOUND -- no `cmp <index>, N` before the dispatch (MSVC omits it when it\n"
                   "                   can already prove the index is in range). The entry count is therefore\n"
                   "                   UNVERIFIED: %s.\n", D.countEvidence.c_str());
        if (D.defaultTarget)
            printf("  default        : 0x%llX (+0x%llX)\n", (unsigned long long)D.defaultTarget,
                   (unsigned long long)(D.defaultTarget - base));
        if (D.twoLevel)
            printf("  byte index tbl : +0x%X  (two-level MSVC: index -> byte -> slot)\n", D.byteTableRva);
        printf("  jump table     : +0x%X, %u-byte %s entries\n", D.tableRva, (unsigned)D.entrySize,
               D.baseRelative ? "image-base-relative RVA" : "absolute VA");
        printf("  entries        : %u validated%s\n", D.entriesValidated,
               D.haveBound ? (D.entriesValidated == D.entriesFromBound ? "  (matches the compare bound)"
                                                                       : "  !! DISAGREES with the compare bound above")
                           : "  (UNVERIFIED -- see `bound` above)");
        printf("  table extent   : +0x%X .. +0x%X, capped by %s\n", D.tableRva,
               D.tableRva + D.entriesValidated * (uint32_t)D.entrySize, D.ceilingWhy.c_str());
        if (D.haveBound && D.entriesValidated != D.entriesFromBound)
            printf("  !! the `cmp` implies %u entries but only %u land inside the function; the table is reported\n"
                   "  !! truncated at the first entry that does not, because inventing the rest would be a guess.\n",
                   D.entriesFromBound, D.entriesValidated);
        printf("  table read     : two independent readers compared %zu byte(s) -- %s%s\n", D.bytesCompared,
               D.readersAgree ? "IDENTICAL" : "DISAGREE",
               D.readersAgree ? "" : " !! the table bytes below are NOT trustworthy");
        if (!D.readersAgree)
            printf("  !! %zu byte(s) differ between PeGeom::fileOffOf and the readstatic-style section walk.\n",
                   D.readerMismatches);
        if (D.tableInBss)
            printf("  !! the table address has no on-disk bytes (BSS / past raw data); values are load-time only.\n");

        printf("\n  %-14s %-8s %-24s %s\n", "case", "index", "arm", "exit");
        size_t shown = 0;
        for (auto& A : D.arms) {
            if (maxArms > 0 && (int)shown >= maxArms) break;
            ++shown;
            char cv[32];
            if (D.biasKnown) std::snprintf(cv, sizeof cv, "0x%llX", (unsigned long long)A.caseValue);
            else             std::snprintf(cv, sizeof cv, "[idx %u]", A.index);
            char rng[48];
            std::snprintf(rng, sizeof rng, "+0x%llX..+0x%llX", (unsigned long long)(A.start - base),
                          (unsigned long long)(A.end - base));
            char ex[64] = "";
            if (A.exitTarget) std::snprintf(ex, sizeof ex, "%s -> +0x%llX", A.exitKind.c_str(), (unsigned long long)(A.exitTarget - base));
            else              std::snprintf(ex, sizeof ex, "%s", A.exitKind.c_str());
            printf("  %-14s %-8u %-24s %s  (%zu insns)\n", cv, A.index, rng, ex, A.insns);
            for (auto& cl : A.calls) {
                if (cl.indirect) printf("        call +0x%llX  INDIRECT `%s` (target not statically known)\n",
                                        (unsigned long long)(cl.at - base), cl.text.c_str());
                else printf("        call +0x%llX  -> %s (+0x%llX)\n", (unsigned long long)(cl.at - base),
                            cl.name.c_str(), (unsigned long long)(cl.target - base));
            }
            if (!A.decoded)
                printf("        !! this arm's start was not reached by the decode; its body is NOT analysed.\n");
        }
        if (maxArms > 0 && D.arms.size() > shown)
            printf("  ... %zu more arm(s) not shown (--max-arms %d); the TOTAL is %zu.\n",
                   D.arms.size() - shown, maxArms, D.arms.size());

        size_t sharedGroups = 0;
        for (auto& kv : D.sharedTargets) if (kv.second.size() > 1) ++sharedGroups;
        if (sharedGroups) {
            printf("\n  %zu target(s) are shared by more than one case (identical handler bodies):\n", sharedGroups);
            size_t p = 0;
            for (auto& kv : D.sharedTargets) {
                if (kv.second.size() < 2) continue;
                if (++p > 16) { printf("    ... (%zu shared group(s) in total)\n", sharedGroups); break; }
                printf("    +0x%llX  <-  ", (unsigned long long)(kv.first - base));
                for (size_t i = 0; i < kv.second.size(); ++i) {
                    if (D.biasKnown) printf("%s0x%llX", i ? ", " : "", (unsigned long long)kv.second[i]);
                    else             printf("%sidx %lld", i ? ", " : "", (long long)kv.second[i]);
                }
                printf("\n");
            }
        }
    }
    printf("\n");
    guardpp::PrintAudit(fn.audit, fname.c_str(), "");
    cs_close(&h);
    return 0;
}
