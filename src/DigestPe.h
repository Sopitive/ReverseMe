#pragma once
#include "platform_compat.h"
// ============================================================================
//  DigestPe.h — glue between the CLI's already-loaded PE image and digestx::Env.
// ----------------------------------------------------------------------------
//  Two jobs beyond plumbing:
//
//   * a STRUCTURAL vtable test that doesn't depend on RTTI. FindVtables misses
//     real vtables whose RTTI is absent or atypical, and a digest that quietly
//     failed to recognise a vtable would report `(unresolved)` for a dispatch it
//     could actually have resolved. So: a target in a non-executable data
//     section whose first qword is a code pointer counts as vtable-like, and
//     RTTI names are used only to LABEL what we already found.
//
//   * a lazily-built CONSTRUCTOR INDEX mapping a singleton global -> the vtable
//     installed on the object stored into it. This is resolution route (2) in
//     the digest spec: the object comes from a known global/static whose vtable
//     is written elsewhere. It sweeps every .pdata function once and is only
//     built when a vcall actually needs it, so the common case pays nothing.
//
//  Both are deliberately conservative. When neither route pins a vtable the
//  answer is "unresolved", which is a legitimate and required answer here — a
//  guessed vtable would silently produce a wrong call target, and this codebase
//  has already been burned by tools that preferred a confident wrong answer.
// ============================================================================

#include <cstdint>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <utility>
#include <functional>

#include <capstone/capstone.h>
#include "DigestAnalysis.h"

// Section shape mirrors Cli.cpp's ExSec (va/rs/rp/ch/vs + name).
template <typename SecT>
class DigestPeT {
public:
    DigestPeT(const std::vector<uint8_t>& image, const std::vector<SecT>& sections, uint64_t imageBase)
        : img(image), secs(sections), base(imageBase) {
        ok = (cs_open(CS_ARCH_X86, CS_MODE_64, &cs) == CS_ERR_OK);
        if (ok) cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON);
    }
    ~DigestPeT() { if (ok) cs_close(&cs); }
    DigestPeT(const DigestPeT&) = delete;
    DigestPeT& operator=(const DigestPeT&) = delete;

    bool ok = false;
    csh  cs = 0;
    std::set<uint32_t> fnStarts;                       // known .pdata function starts
    std::map<uint32_t, std::string> rttiVtables;       // vtable rva -> RTTI type name
    const std::map<uint32_t, std::string>* strAt = nullptr;   // rva -> string
    // IAT slot rva -> "module!Api". Populated by the caller from the analyzed
    // import table; see Env::importAt for why this beats reading the slot.
    // Lookup is by CONTAINING SLOT rather than exact key, because the analyzer
    // records the import's hint/name pointer rather than the qword slot the
    // `call [rip+X]` actually reads; an exact-match map silently matched
    // nothing and every OS/CRT call came out "unresolved".
    std::map<uint32_t, std::string> imports;
    std::string ImportAt(uint32_t r) const {
        auto it = imports.find(r);
        return it == imports.end() ? std::string() : it->second;
    }
    std::function<std::string(uint32_t)> nameFn;

    const SecT* SecOf(uint32_t r) const {
        for (auto& s : secs) { uint32_t vs = s.vs > s.rs ? s.vs : s.rs; if (r >= s.va && r < s.va + vs) return &s; }
        return nullptr;
    }
    bool RdByte(uint32_t r, uint8_t& b) const {
        const SecT* s = SecOf(r); if (!s || (r - s->va) >= s->rs) return false;
        size_t o = (size_t)s->rp + (r - s->va); if (o >= img.size()) return false;
        b = img[o]; return true;
    }
    bool RdQword(uint32_t r, uint64_t& q) const {
        q = 0; for (int i = 0; i < 8; ++i) { uint8_t b; if (!RdByte(r + i, b)) return false; q |= (uint64_t)b << (8 * i); }
        return true;
    }
    bool IsExec(uint32_t r) const { const SecT* s = SecOf(r); return s && (s->ch & 0x20000000u) != 0; }
    bool InImage(uint32_t r) const { return SecOf(r) != nullptr; }

    // Structural vtable test (see header comment): data section + slot0 is code.
    bool IsVtableLike(uint32_t t) const {
        if (rttiVtables.count(t)) return true;
        const SecT* s = SecOf(t); if (!s || (s->ch & 0x20000000u)) return false;
        uint64_t q; if (!RdQword(t, q) || q < base) return false;
        return IsExec((uint32_t)(q - base));
    }

    // methodRva -> EVERY (vtable, slot) it occupies. Lets a function that IS a
    // virtual method resolve dispatches on its own `this` — but only when there
    // is exactly one home, which the caller decides.
    void VtableSlotsOfMethod(uint32_t fn, std::vector<std::pair<uint32_t, uint32_t>>& out) {
        BuildIndex();
        auto range = methodToVt.equal_range(fn);
        for (auto it = range.first; it != range.second; ++it) out.push_back(it->second);
    }
    // global holding an object pointer -> that object's vtable (0 == unknown).
    uint32_t VtableOfGlobal(uint32_t g) {
        BuildIndex();
        auto it = vtOfGlobal.find(g); if (it != vtOfGlobal.end()) return it->second;
        return 0;
    }

    digestx::Env Env() {
        digestx::Env e;
        e.base   = base;
        e.cs     = cs;
        e.rdByte = [this](uint32_t r, uint8_t& b) { return RdByte(r, b); };
        e.isExec = [this](uint32_t r) { return IsExec(r); };
        e.inImage= [this](uint32_t r) { return InImage(r); };
        e.isFnStart = [this](uint32_t r) { return fnStarts.count(r) != 0; };
        e.nameOf = [this](uint32_t r) { return nameFn ? nameFn(r) : std::string(); };
        e.strAt  = [this](uint32_t r) -> std::string {
            if (!strAt) return std::string();
            auto it = strAt->find(r); return it == strAt->end() ? std::string() : it->second; };
        e.isVtable = [this](uint32_t r) { return IsVtableLike(r); };
        e.importAt = [this](uint32_t r) -> std::string {
            auto it = imports.find(r); return it == imports.end() ? std::string() : it->second; };
        e.vtableSlotsOfMethod = [this](uint32_t fn, std::vector<std::pair<uint32_t, uint32_t>>& o) { VtableSlotsOfMethod(fn, o); };
        e.vtableOfGlobal = [this](uint32_t g) { return VtableOfGlobal(g); };
        return e;
    }

    // Function ranges to sweep for the constructor index. Set by the caller
    // (from NativeAnalyze::Report::functions) before any lazy index build.
    std::vector<std::pair<uint32_t, uint32_t>> fnRanges;

private:
    const std::vector<uint8_t>& img;
    const std::vector<SecT>&    secs;
    uint64_t base;
    bool indexed = false;
    std::map<uint32_t, uint32_t> vtOfGlobal;                        // G -> vtable
    std::multimap<uint32_t, std::pair<uint32_t, uint32_t>> methodToVt;   // fn -> {vt, slot}, may be many
    std::set<uint32_t> allVtables;

    // One sweep of every function: for each `mov [rip+G], reg` store, remember
    // the vtable most recently installed at [obj+0]. That maps a singleton
    // global to the concrete type stored into it. Only the PRIMARY install
    // (a vtable written to offset 0 of an object) is used; the weaker
    // "nearest preceding lea" heuristic is deliberately NOT used here, because
    // a wrong vtable is worse than an honest "unresolved".
    void BuildIndex() {
        if (indexed) return; indexed = true;
        if (!ok) return;
        cs_insn* scratch = cs_malloc(cs); if (!scratch) return;
        std::vector<uint8_t> cb;
        for (auto& fr : fnRanges) {
            uint32_t s = fr.first, e = fr.second;
            if (e <= s) continue; uint32_t len = e - s; if (len > 0x20000) len = 0x20000;
            cb.assign(len, 0);
            for (uint32_t k = 0; k < len; ++k) { uint8_t b; if (RdByte(s + k, b)) cb[k] = b; }
            const uint8_t* p = cb.data(); size_t sz = cb.size(); uint64_t addr = base + s;
            int64_t regVt[16]; for (int i = 0; i < 16; ++i) regVt[i] = -1;
            int64_t lastPrimary = -1;
            while (cs_disasm_iter(cs, &p, &sz, &addr, scratch)) {
                const cs_x86& x = scratch->detail->x86;
                if (scratch->id == X86_INS_LEA && x.op_count >= 2 &&
                    x.operands[0].type == X86_OP_REG && x.operands[1].type == X86_OP_MEM &&
                    x.operands[1].mem.base == X86_REG_RIP && x.operands[1].mem.index == X86_REG_INVALID) {
                    uint32_t t = (uint32_t)((scratch->address + scratch->size + x.operands[1].mem.disp) - base);
                    int di = digestx::Gp(x.operands[0].reg);
                    bool vt = IsVtableLike(t);
                    if (di >= 0) regVt[di] = vt ? (int64_t)t : -1;
                    if (vt) allVtables.insert(t);
                    continue;
                }
                if (scratch->id == X86_INS_MOV && x.op_count >= 2) {
                    const cs_x86_op& o0 = x.operands[0]; const cs_x86_op& o1 = x.operands[1];
                    if (o0.type == X86_OP_MEM && o0.mem.index == X86_REG_INVALID && o1.type == X86_OP_REG) {
                        int si = digestx::Gp(o1.reg);
                        if (o0.mem.base == X86_REG_RIP) {
                            uint32_t g = (uint32_t)((scratch->address + scratch->size + o0.mem.disp) - base);
                            if (lastPrimary >= 0 && !vtOfGlobal.count(g)) vtOfGlobal[g] = (uint32_t)lastPrimary;
                        } else if (o0.mem.disp == 0 && si >= 0 && regVt[si] >= 0) {
                            lastPrimary = regVt[si];              // vtable installed at [obj+0]
                        }
                    } else if (o0.type == X86_OP_REG) {
                        int di = digestx::Gp(o0.reg);
                        if (di >= 0) { int sj = (o1.type == X86_OP_REG) ? digestx::Gp(o1.reg) : -1;
                                       regVt[di] = (sj >= 0) ? regVt[sj] : -1; }
                    }
                    continue;
                }
                if (scratch->id == X86_INS_CALL) { for (int k : { 0,1,2,8,9,10,11 }) regVt[k] = -1; continue; }
                for (uint8_t i = 0; i < x.op_count; ++i)
                    if (x.operands[i].type == X86_OP_REG && (x.operands[i].access & CS_AC_WRITE)) {
                        int wi = digestx::Gp(x.operands[i].reg); if (wi >= 0) regVt[wi] = -1; }
            }
        }
        cs_free(scratch, 1);
        // Reverse map method -> {vtable, slot}: read each vtable's slots until a
        // non-code qword. ALL homes are recorded (multimap): a thunk really does
        // appear in many tables, and keeping only the first would let a caller
        // treat an ambiguous `this` as if its type were known.
        for (auto& kv : rttiVtables) allVtables.insert(kv.first);
        for (uint32_t vt : allVtables)
            for (uint32_t s = 0; s < 0x600; s += 8) {
                uint64_t q; if (!RdQword(vt + s, q) || q < base) break;
                uint32_t f = (uint32_t)(q - base); if (!IsExec(f)) break;
                methodToVt.emplace(f, std::make_pair(vt, s));
            }
    }
};
