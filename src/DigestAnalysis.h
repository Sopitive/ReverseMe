#pragma once
#include "platform_compat.h"
// ============================================================================
//  DigestAnalysis.h — the neighbourhood MAP behind `ReverseMe.exe digest`.
// ----------------------------------------------------------------------------
//  `digest` exists to let a human/agent orient around a function without hand
//  decoding it. That only works if the two load-bearing facts survive:
//
//    (1) WHICH struct offsets a function touches (not "9 fields"). Real work on
//        these binaries is built out of things like session+0x42B0, +0x4330,
//        comp+0x80 — the OFFSETS are the value. So we emit a per-object field
//        map: offset, read/write, access size, hit count, stored constants,
//        compared immediates.
//    (2) WHICH vtable slots get dispatched (not "+55 indirect"). Every
//        `call [reg+disp]` is reported as `vt+0xdisp` against the object it
//        dispatched on, and resolved to a concrete target when the vtable can
//        be pinned statically.
//
//  CORRECTNESS RULES (this repo has been burned by both):
//    * Everything is decoded from the RAW BYTES with a recursive walk that
//      follows branches; a dropped `jne` once made a control-flow map read
//      exactly backwards. Instructions are never silently skipped: unresolved
//      indirect jumps, undecoded byte ranges and every display cap are
//      reported with counts.
//    * No invented data. "unresolved" is a legitimate, REQUIRED answer; we
//      never guess a vtable we cannot pin.
//
//  The analysis is a small abstract interpreter over the reconstructed CFG:
//  each GP register holds a SET (cap 4) of abstract values, merged at block
//  joins and iterated to a fixpoint. The set-valued domain is what lets a
//  three-way immediate ladder show up as `edx=1|3|6` at the single call site
//  the three paths converge on.
// ============================================================================

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <functional>
#include <algorithm>

#include <capstone/capstone.h>

namespace digestx {

// ---------------------------------------------------------------- utilities

// Map every GP sub-register (al/ax/eax/rax/…) onto one of 16 64-bit slots, so
// `mov edx, r8d` and `cmp al, 4` participate in the same dataflow as their
// 64-bit parents. Non-GP registers return -1 and are ignored by the tracker.
inline int Gp(x86_reg r) {
    switch (r) {
    case X86_REG_RAX: case X86_REG_EAX: case X86_REG_AX: case X86_REG_AL: case X86_REG_AH: return 0;
    case X86_REG_RCX: case X86_REG_ECX: case X86_REG_CX: case X86_REG_CL: case X86_REG_CH: return 1;
    case X86_REG_RDX: case X86_REG_EDX: case X86_REG_DX: case X86_REG_DL: case X86_REG_DH: return 2;
    case X86_REG_RBX: case X86_REG_EBX: case X86_REG_BX: case X86_REG_BL: case X86_REG_BH: return 3;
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
inline const char* GpName(int i) {
    static const char* n[16] = { "RAX","RCX","RDX","RBX","RSP","RBP","RSI","RDI",
                                 "R8","R9","R10","R11","R12","R13","R14","R15" };
    return (i >= 0 && i < 16) ? n[i] : "?";
}
inline std::string Hex(int64_t v) {
    char b[32];
    if (v < 0) snprintf(b, sizeof b, "-0x%llX", (unsigned long long)(-v));
    else       snprintf(b, sizeof b, "0x%llX", (unsigned long long)v);
    return b;
}
// One-letter access width, so a field line stays scannable: b/w/d/q, o=16B, y=32B.
inline char SizeLetter(uint32_t sz) {
    switch (sz) { case 1: return 'b'; case 2: return 'w'; case 4: return 'd';
                  case 8: return 'q'; case 16: return 'o'; case 32: return 'y'; default: return '?'; }
}

// ------------------------------------------------------------ abstract value

enum class AK : uint8_t {
    Const = 0,   // a literal integer
    Addr,        // an absolute image address (RVA) — string/global/vtable/function
    Obj,         // a POINTER to trackedObject[obj] + off
    Field,       // the VALUE loaded out of trackedObject[obj] + off
    VtPtr,       // the qword loaded from obj+0: the object's VTABLE POINTER.
                 // Its numeric value is unknown unless the vtable is pinned, but
                 // knowing WHICH object it came from is what turns an anonymous
                 // `call [rax+0x90]` into `call vt+0x90 on obj11` — the dispatch
                 // object is most of the information even when the table is not.
    Frame,       // a stack address: canonical frame base + `off`. Tracked so a
                 // SPILL/RELOAD round-trips. MSVC spills a live pointer to
                 // [rsp+N] constantly; without this the reload reads as unknown,
                 // the value merges to TOP at the next join, and every field and
                 // dispatch after that point silently drops off the map.
};

struct AV {
    AK       k    = AK::Const;
    int64_t  c    = 0;      // Const: value.  Addr: the RVA.
    int      obj  = -1;     // Obj/Field: object id
    int64_t  off  = 0;      // Obj/Field: byte offset into that object
    uint32_t vt   = 0;      // Addr: this address IS a vtable (nonzero => the vtable RVA)
    bool operator<(const AV& o) const {
        if (k != o.k) return k < o.k;
        if (c != o.c) return c < o.c;
        if (obj != o.obj) return obj < o.obj;
        if (off != o.off) return off < o.off;
        return vt < o.vt;
    }
    bool operator==(const AV& o) const { return !(*this < o) && !(o < *this); }
};

// A register's value: a small SET. Empty == TOP (unknown). Capping at kMaxAV
// keeps the lattice height finite so the fixpoint terminates quickly, and an
// over-cap merge degrades honestly to "unknown" instead of to a wrong answer.
static const size_t kMaxAV = 4;
typedef std::vector<AV> AVSet;

inline void AvAdd(AVSet& s, const AV& v) {
    if (s.size() > kMaxAV) return;                   // already TOP
    for (auto& e : s) if (e == v) return;
    s.push_back(v);
    if (s.size() > kMaxAV) s.clear();                // overflow -> TOP
}
inline AVSet AvMerge(const AVSet& a, const AVSet& b) {
    if (a.empty() || b.empty()) return AVSet();      // TOP absorbs
    AVSet o = a; for (auto& v : b) AvAdd(o, v);
    return o;
}
inline bool AvEq(const AVSet& a, const AVSet& b) {
    if (a.size() != b.size()) return false;
    AVSet x = a, y = b; std::sort(x.begin(), x.end()); std::sort(y.begin(), y.end());
    return x == y;
}

struct RegState {
    AVSet r[16];
    // Spilled values, keyed by canonical frame offset (see AK::Frame). Bounded
    // so a function with a huge frame cannot blow the state up; when the bound
    // is hit we stop remembering NEW slots rather than evicting arbitrary ones.
    std::map<int64_t, AVSet> stack;
    // rva of the instruction that last defined each register with an UNKNOWN
    // value. This is the identity we hang an "unknown object" on: two uses of
    // RDI reached from the same defining instruction are the same object, and a
    // reload of RDI from somewhere else is a DIFFERENT object. Keying anonymous
    // objects on the register alone would silently conflate unrelated pointers.
    // 0 = live-in (entry), kMergedDef = reached from several defs.
    uint32_t def[16] = { 0 };
    bool operator==(const RegState& o) const {
        for (int i = 0; i < 16; ++i) if (!AvEq(r[i], o.r[i]) || def[i] != o.def[i]) return false;
        if (stack.size() != o.stack.size()) return false;
        for (auto& kv : stack) { auto it = o.stack.find(kv.first);
            if (it == o.stack.end() || !AvEq(kv.second, it->second)) return false; }
        return true;
    }
};
static const uint32_t kMergedDef = 0xFFFFFFFFu;
static const size_t   kMaxStackSlots = 128;

// ------------------------------------------------------------------- results

// How many distinct (site, mnemonic) pairs a field remembers before it starts
// counting instead of listing. The overflow is COUNTED and printed, because a
// rollup that quietly drops the fourth writer is the exact failure this verb
// exists to avoid.
static const size_t kMaxFieldSites = 12;

struct FieldAcc {
    int64_t  off = 0;
    uint32_t maxSize = 0;                 // widest access seen (0 == only lea'd)
    uint32_t reads = 0, writes = 0, leas = 0;
    std::set<int64_t>     storedConst;    // `mov [o+off], 5`
    std::set<std::string> storedSym;      // `mov [o+off], &"session-size"` / &sub_X
    std::set<int64_t>     cmpImm;         // `cmp [o+off], 4` (incl. via a loaded reg)
    std::set<int64_t>     testImm;        // `test [o+off], 1`
    std::set<std::string> passedTo;       // callee(s) this field's ADDRESS was handed to
    uint32_t firstSite = 0;
    // ---- provenance, for the cross-function `--group-by field` rollup -------
    // WHICH instruction touched the offset, not just how many did. `bts` vs
    // `mov` is the difference between "this field is a bitmask" and "this field
    // is a scalar", and that distinction is load-bearing.
    std::map<uint32_t, std::string> wSiteOp, rSiteOp;   // rva -> mnemonic
    uint32_t wSiteMore = 0, rSiteMore = 0;              // distinct sites beyond the cap
    bool     feedsCmp = false;            // the loaded value reached a cmp/test
    // Bit/arith operations applied to the LOADED VALUE in a register before it
    // is stored back. MSVC compiles `x |= 1<<n` on a 4-byte field as
    // `mov eax,[o+0x30] / bts eax,r14d / mov [o+0x30],eax`: every memory
    // operand there is a plain `mov`, so a mnemonic-only view calls the field a
    // scalar. Reporting the register-side op is what actually identifies the
    // BITMASK, and it is a fact we observed rather than a guess.
    std::map<uint32_t, std::string> viaRegOp;           // op rva -> mnemonic
    uint32_t viaRegMore = 0;
    void noteSite(uint32_t rva, const char* mn, bool write) {
        auto& m = write ? wSiteOp : rSiteOp;
        auto& more = write ? wSiteMore : rSiteMore;
        if (m.count(rva)) return;
        if (m.size() >= kMaxFieldSites) { ++more; return; }
        m[rva] = mn;
    }
};

// ---------------------------------------------------------------------------
//  PROJECTABLE FACTS (`--select`) and the material for `--group-by`.
//  Each of these is a fact the caller may want ON ITS OWN, out of a cluster of
//  functions, without the other 900 lines. They are all recorded from the same
//  decoded-and-interpreted stream as the field map, so a fact that appears here
//  is one the analyzer genuinely saw — never a byte-scan guess.
// ---------------------------------------------------------------------------

// A compared / stored / passed immediate, attributed to whatever gives it
// meaning. `cmp al,4` is only interesting once you know `al` came from
// `obj0+0x10`; `mov edx,6` is only interesting once you know it lands in
// `sub_1804C13E0(rdx)`.
struct ImmFact {
    uint32_t    site = 0;
    int64_t     value = 0;
    std::string op;                       // cmp | test | store | arg | mov | and | or | ...
    std::string ctx;                      // "obj0.0x10" | "sub_1804C13E0(rdx)" | "EDX"
    uint32_t    count = 1;
};

// An absolute / rip-relative DATA reference.
struct GlobalRef {
    uint32_t site = 0, rva = 0, size = 0;
    bool     r = false, w = false, lea = false;
    std::string sym;                      // vtbl_X / fn name / "" when just an address
    uint32_t count = 1;
};

// A string reference seen on a DECODED path (as opposed to the byte scan,
// which cannot say which instruction referenced it).
struct StrRef { uint32_t site = 0, rva = 0; std::string value; uint32_t count = 1; };

// A conditional branch and the instruction that actually set its flags. A
// predicate without its compare is not a predicate, it is a rumour.
struct BranchFact {
    uint32_t    site = 0, target = 0;
    std::string cc;                       // "jne"
    std::string pred;                     // "test [obj7+0x4330], 1"  ("" == flag setter not found)
    uint32_t    predSite = 0;
};

// Every DIRECT call site (the deduped `dcalls` only carries the ones whose
// arguments resolved, so it is not a call inventory).
struct CallFact { uint32_t site = 0, target = 0; uint32_t count = 1; };

struct TrackedObj {
    int         id = 0;
    int         parent = -1;              // derived-from object (pointer chase)
    int64_t     parentOff = 0;
    int         paramIdx = 0;             // 1..4 when rooted at a parameter register
    uint32_t    globalRva = 0;            // nonzero when rooted at [rip+G]
    uint32_t    defSite = 0;              // rva of the instruction that produced it
    int         defReg = -1;
    uint32_t    vt = 0;                   // pinned vtable RVA (0 == unknown)
    std::string vtHow;                    // provenance of `vt`, for honest reporting
    std::set<int> regs;                   // registers observed holding it at offset 0
    std::map<int64_t, FieldAcc> fields;
    uint32_t    accessCount = 0;
    std::string label;                    // provenance label, filled by Analyze
};

struct VCallSite {
    uint32_t site = 0;
    int      obj = -1;                    // dispatch object (-1 == not tracked)
    int64_t  objOff = 0;
    int      baseReg = -1;                // the register the call indirected through
    uint32_t slot = 0;                    // vt+slot
    uint32_t vt = 0;                      // pinned vtable, 0 == unresolved
    uint32_t target = 0;                  // resolved callee RVA, 0 == unresolved
    std::string importName;               // resolved IMPORT ("module!Api"), when applicable
    bool     ripAbs = false;              // `call [rip+X]` (import / fnptr global)
    uint32_t ripRva = 0;
    uint32_t count = 1;                   // identical (obj,slot) sites collapsed
    bool resolved() const { return target != 0 || !importName.empty(); }
};

struct DCallSite {
    uint32_t site = 0, target = 0;
    std::vector<std::string> args;        // "rcx=obj3+0x42B0", "edx=1|3|6", …
    uint32_t count = 1;
};

struct VtSlot { uint32_t off = 0, target = 0; std::string summary; };
struct VtDump {
    uint32_t rva = 0;
    std::string how;                      // why we believe this vtable applies
    std::vector<VtSlot> slots;
    uint32_t totalSlots = 0;              // before capping
    bool     capped = false;
};

struct Result {
    uint32_t fnStart = 0, fnEnd = 0;      // fnEnd = highest decoded byte (exclusive)
    uint32_t pdataEnd = 0;                // authoritative extent, when known
    // decode accounting — every one of these is printed, never swallowed
    uint32_t insnCount = 0, blockCount = 0, decodedBytes = 0;
    uint32_t unresolvedIndirectJmp = 0;
    uint32_t jumpTablesResolved = 0, jumpTableTargets = 0;
    uint32_t undecodedBytes = 0;
    // Bytes that WERE decoded but whose block the dataflow never reached (only
    // entered through an unresolved indirect branch). Their fields and calls are
    // therefore absent from the map, and saying so is the whole point.
    uint32_t unmappedBytes = 0;
    bool     hitInsnCap = false;
    bool     fixpointCapped = false;
    std::vector<TrackedObj> objs;
    std::vector<VCallSite>  vcalls;       // deduped, ordered by first site
    std::vector<DCallSite>  dcalls;       // deduped, only "interesting" ones
    std::vector<VtDump>     vtables;
    // ---- projectable fact streams (`--select`) ------------------------------
    // Collected only when Options::wantFacts is set, so the default path pays
    // nothing. Each is deduped by (site,…) with an honest count, and each is
    // recorded on the FINAL sweep only, like every other fact here.
    std::vector<ImmFact>    imms;
    std::vector<GlobalRef>  globals;
    std::vector<StrRef>     strRefs;
    std::vector<BranchFact> branches;
    std::vector<CallFact>   calls;
    // Conditional branches the decode saw but whose flag-setting instruction we
    // could not attribute. Printed, never hidden: a branch list that silently
    // omits the branches it did not understand reads as a complete inventory.
    uint32_t branchesNoPred = 0;
    // Distinct direct call targets, collected from the DECODED instruction
    // stream. The byte-scanning callee finder used elsewhere counts any E8-
    // shaped byte pair, which over data-heavy functions invents hundreds of
    // "calls" that do not exist; a header claiming 745 indirect calls above an
    // empty indirect-call section is exactly the kind of quiet lie this verb
    // must not tell.
    std::set<uint32_t> directCallees;
    std::set<uint32_t> tailCallees;       // subset of directCallees reached by `jmp`, not `call`
    uint32_t directCallSites = 0;
    uint32_t indirectCallSites = 0;
    // Every (vtable, slot) this function occupies. A method can legitimately sit
    // in SEVERAL vtables (shared base implementation, or the same thunk reused);
    // reporting only the first would hide the table the caller actually cares
    // about, so all homes are listed. Empty == this fn is not a known method.
    std::vector<std::pair<uint32_t, uint32_t>> ownSlots;
};

// --------------------------------------------------------------- environment

struct Env {
    uint64_t base = 0;
    csh      cs   = 0;
    std::function<bool(uint32_t, uint8_t&)> rdByte;      // read 1 byte at rva
    std::function<bool(uint32_t)>           isExec;      // rva in an executable section
    std::function<bool(uint32_t)>           inImage;     // rva maps into some section
    std::function<bool(uint32_t)>           isFnStart;   // rva is a known function start
    std::function<std::string(uint32_t)>    nameOf;      // best name for a function rva
    std::function<std::string(uint32_t)>    strAt;       // "" when not a known string
    std::function<bool(uint32_t)>           isVtable;    // rva looks like / is a vtable
    // IAT slot rva -> "module!Api", "" when the address is not an import slot.
    // On disk the IAT still holds hint/name RVAs, not code addresses, so a
    // `call [rip+IAT]` must be named through the import directory; reading the
    // slot as a pointer would either fail or, worse, point at unrelated data.
    std::function<std::string(uint32_t)>    importAt;
    // Every (vtable, slot) pair whose slot holds methodRva. A shared thunk really
    // does live in many vtables; reporting one and dropping the rest would make a
    // dispatch look resolvable when it is genuinely ambiguous.
    std::function<void(uint32_t, std::vector<std::pair<uint32_t, uint32_t>>&)> vtableSlotsOfMethod;
    // globalRva (a pointer-sized slot holding an object) -> that object's vtable, 0 == unknown.
    // Implemented lazily by the caller: it is only invoked when a vcall actually needs it.
    std::function<uint32_t(uint32_t)>       vtableOfGlobal;
};

struct Options {
    bool fullLists = false;
    bool wantVtables = false;
    // Collect the projectable fact streams (imms/globals/strings/branches/calls).
    // Off by default so the classic report costs exactly what it used to.
    bool wantFacts = false;
    uint32_t maxInsn = 60000;
    uint32_t maxBytes = 0x40000;
    uint32_t maxVtSlots = 40;
};

// ============================================================================
//  Analyzer
// ----------------------------------------------------------------------------
//  Env/Options are held BY VALUE. They are cheap (a handful of std::function
//  and PODs) and callers naturally build them inline; holding references here
//  made it trivially easy to bind a temporary and read freed memory.
// ============================================================================
class Analyzer {
public:
    Analyzer(const Env& env, const Options& opt) : E(env), O(opt) {}

    bool Run(uint32_t fnStart, uint32_t hardEnd, Result& out);

private:
    const Env E; const Options O;

    // ---- decoded instruction store (deep copies; cs_disasm_iter reuses buffers) ----
    struct DIns { cs_insn ins; cs_detail det; };
    std::map<uint32_t, DIns> code;        // rva -> instruction
    uint32_t fnStart = 0, hardEnd = 0;

    // ---- CFG ----
    std::map<uint32_t, std::vector<uint32_t>> succ, pred;
    std::vector<uint32_t> blockOrder;                 // block entries, ascending
    std::map<uint32_t, std::vector<uint32_t>> blockIns;   // block entry -> instruction rvas
    std::map<uint32_t, std::vector<uint32_t>> bSucc, bPred;

    // ---- objects ----
    std::vector<TrackedObj> objs;
    std::map<std::pair<int, int64_t>, int> derivedIdx;    // (parent, off) -> obj
    std::map<std::pair<int, uint32_t>, int> anonIdx;      // (reg, defSite) -> obj
    std::map<uint32_t, int> globalIdx;                    // G rva         -> obj

    Result* R = nullptr;
    // The interpreter runs several sweeps to reach a fixpoint; only the LAST
    // sweep records, so hit counts are per-instruction and not per-sweep.
    bool record = false;

    // ---- decode ---------------------------------------------------------
    bool decodeReachable();
    bool findTableRef(uint32_t jmpRva, uint32_t& tableOut, int64_t& boundOut);
    bool readJumpTable(uint32_t table, int64_t cmpBound, uint32_t limit, std::vector<uint32_t>& targets);
    void buildBlocks();

    // ---- abstract interpretation ---------------------------------------
    void interpret();
    void step(uint32_t rva, const cs_insn& in, RegState& st);
    void stepCore(uint32_t rva, const cs_insn& in, RegState& st);

    // ---- helpers --------------------------------------------------------
    int  newObj();
    int  derivedObj(int parent, int64_t off, uint32_t site);
    int  anonObj(int reg, uint32_t site);
    int  globalObj(uint32_t g, uint32_t site);
    FieldAcc& field(int obj, int64_t off, uint32_t site);
    // Resolve a memory operand to the objects it addresses. Returns the list of
    // (obj, offset) it may denote; also reports a flat Addr when it resolves to
    // an absolute image address instead.
    void memTargets(const cs_insn& in, const cs_x86_op& op, const RegState& st,
                    std::vector<std::pair<int, int64_t>>& outObjs,
                    bool& outAbs, uint32_t& outAbsRva, bool createAnon);
    bool frameSlot(const cs_x86_op& op, const RegState& st, int64_t& outOff);
    std::string symFor(uint32_t rva);
    std::string avStr(const AVSet& s);
    void recordVCall(uint32_t site, const cs_x86_op& op, const RegState& st);
    void recordDCall(uint32_t site, uint32_t target, const RegState& st);
    // ---- projectable fact recorders (no-ops unless O.wantFacts && record) ----
    void noteImm(uint32_t site, int64_t v, const char* op, const std::string& ctx);
    void noteGlobal(uint32_t site, uint32_t rva, uint32_t sz, bool r, bool w, bool lea);
    void collectFacts();                  // branches + calls, from the decoded stream
    void pinVtables();
    void labelObjects();
    void dumpVtables();
    std::string tinyBody(uint32_t rva);
};

// ---------------------------------------------------------------- objects

inline int Analyzer::newObj() { TrackedObj o; o.id = (int)objs.size(); objs.push_back(o); return o.id; }

inline int Analyzer::derivedObj(int parent, int64_t off, uint32_t site) {
    auto key = std::make_pair(parent, off);
    auto it = derivedIdx.find(key); if (it != derivedIdx.end()) return it->second;
    int id = newObj(); objs[id].parent = parent; objs[id].parentOff = off; objs[id].defSite = site;
    derivedIdx[key] = id; return id;
}
inline int Analyzer::anonObj(int reg, uint32_t defSite) {
    auto key = std::make_pair(reg, defSite);
    auto it = anonIdx.find(key); if (it != anonIdx.end()) return it->second;
    int id = newObj(); objs[id].defSite = defSite; objs[id].defReg = reg;
    anonIdx[key] = id; return id;
}
inline int Analyzer::globalObj(uint32_t g, uint32_t site) {
    auto it = globalIdx.find(g); if (it != globalIdx.end()) return it->second;
    int id = newObj(); objs[id].globalRva = g; objs[id].defSite = site;
    globalIdx[g] = id; return id;
}
inline FieldAcc& Analyzer::field(int obj, int64_t off, uint32_t site) {
    // Only the FINAL fixpoint sweep records, so a hit count is "how many
    // instructions touch this offset", never "how many sweeps ran".
    if (!record) { static FieldAcc sink; sink = FieldAcc(); return sink; }
    auto& m = objs[obj].fields; auto it = m.find(off);
    if (it == m.end()) { FieldAcc f; f.off = off; f.firstSite = site; it = m.emplace(off, f).first; }
    objs[obj].accessCount++;
    return it->second;
}

// ------------------------------------------------------------- decode pass

inline bool Analyzer::decodeReachable() {
    cs_insn* scratch = cs_malloc(E.cs);
    if (!scratch) return false;
    std::vector<uint32_t> wl{ fnStart };
    std::set<uint32_t> queued{ fnStart };
    uint32_t maxSeen = fnStart;
    // Jump tables found but not yet bounded: jmpRva -> {table, cmpBound}.
    std::map<uint32_t, std::pair<uint32_t, int64_t>> pendingTables;
    std::set<uint32_t> unresolvedJmps, resolvedJmps;

    // ROUND LOOP. Each round drains the worklist; then any jump table we found
    // is bounded by the next table's address and its cases are pushed, which can
    // uncover further code (and further tables), so we go round again. Iterating
    // to a fixpoint is what lets tables bound each other regardless of the order
    // the decode happened to meet them.
  for (int round = 0; ; ++round) {
    while (!wl.empty()) {
        uint32_t rva = wl.back(); wl.pop_back();
        while (true) {
            if (rva < fnStart || rva >= hardEnd) break;
            if (code.count(rva)) break;
            if (code.size() >= O.maxInsn) { R->hitInsnCap = true; break; }

            uint8_t buf[16]; size_t got = 0;
            for (; got < 16; ++got) { uint8_t b; if (!E.rdByte(rva + (uint32_t)got, b)) break; buf[got] = b; }
            if (got < 1) break;
            const uint8_t* p = buf; size_t sz = got; uint64_t addr = E.base + rva;
            if (!cs_disasm_iter(E.cs, &p, &sz, &addr, scratch)) break;

            DIns d; memcpy(&d.ins, scratch, sizeof(cs_insn));
            memcpy(&d.det, scratch->detail, sizeof(cs_detail));
            d.ins.detail = nullptr;                     // fixed up after insertion
            auto ins = code.emplace(rva, d);
            ins.first->second.ins.detail = &ins.first->second.det;

            const cs_insn& I = ins.first->second.ins;
            const cs_x86& x = I.detail->x86;
            uint32_t next = rva + I.size;
            if (rva + I.size > maxSeen) maxSeen = rva + I.size;

            bool isRet  = (I.id == X86_INS_RET || I.id == X86_INS_RETF || I.id == X86_INS_IRET ||
                           I.id == X86_INS_UD2 || I.id == X86_INS_INT3);
            bool isJmp  = (I.id == X86_INS_JMP);
            bool isCond = (I.id >= X86_INS_JAE && I.id <= X86_INS_JS && I.id != X86_INS_JMP);
            bool isCall = (I.id == X86_INS_CALL);

            auto push = [&](uint32_t t) {
                if (t < fnStart || t >= hardEnd) return;
                succ[rva].push_back(t); pred[t].push_back(rva);
                if (!code.count(t) && queued.insert(t).second) wl.push_back(t);
            };

            if (isRet) break;
            if (isJmp || isCond) {
                if (x.op_count >= 1 && x.operands[0].type == X86_OP_IMM) {
                    int64_t t64 = x.operands[0].imm - (int64_t)E.base;
                    if (t64 >= (int64_t)fnStart && t64 < (int64_t)hardEnd) push((uint32_t)t64);
                    else if (isJmp) { /* tail call out of range — chain ends here, recorded as a call */ }
                } else if (isJmp) {
                    // Indirect jmp: switch dispatch. We can find the TABLE now
                    // but not always its length, so defer resolution to the
                    // outer round (below), which knows every table's address and
                    // can therefore bound each one by the next.
                    uint32_t tbl = 0; int64_t bound = -1;
                    if (findTableRef(rva, tbl, bound)) pendingTables[rva] = { tbl, bound };
                    else unresolvedJmps.insert(rva);
                }
                if (isCond) { push(next); rva = next; continue; }   // fall-through edge
                break;                                             // unconditional: chain ends
            }
            // Everything else (incl. CALL) falls through to the next instruction.
            // The fall-through EDGE must be recorded even though the decoder just
            // walks on: block successors are derived from these edges, and without
            // them every straight-line block looked unreachable to the dataflow
            // pass, which then silently mapped almost nothing.
            push(next);
            rva = next;
        }
    }

    // ---- bound each pending table by the NEXT table's address ----
    // Tables are contiguous, so the smallest table address strictly greater than
    // this one is where this one ends. `limit` also falls back to the decoded
    // extent, and `readJumpTable` still rejects anything whose entries leave the
    // function, so a mis-sized table becomes "unresolved" and never a wrong CFG.
    if (pendingTables.empty()) break;
    std::set<uint32_t> tableAddrs;
    for (auto& kv : pendingTables) tableAddrs.insert(kv.second.first);
    bool progressed = false;
    for (auto it2 = pendingTables.begin(); it2 != pendingTables.end(); ) {
        uint32_t jmp = it2->first, tbl = it2->second.first; int64_t bound = it2->second.second;
        auto nx = tableAddrs.upper_bound(tbl);
        uint32_t limit = (nx != tableAddrs.end()) ? *nx : hardEnd;
        std::vector<uint32_t> tg;
        if (readJumpTable(tbl, bound, limit, tg)) {
            resolvedJmps.insert(jmp);
            R->jumpTableTargets += (uint32_t)tg.size();
            for (uint32_t t : tg) {
                succ[jmp].push_back(t); pred[t].push_back(jmp);
                if (!code.count(t) && queued.insert(t).second) { wl.push_back(t); progressed = true; }
            }
        } else unresolvedJmps.insert(jmp);
        it2 = pendingTables.erase(it2);
    }
    if (!progressed && wl.empty()) break;
    if (round > 16) break;                 // safety net; the accounting below stays honest
  }
    cs_free(scratch, 1);
    R->jumpTablesResolved = (uint32_t)resolvedJmps.size();
    R->unresolvedIndirectJmp = (uint32_t)unresolvedJmps.size();

    R->insnCount = (uint32_t)code.size();
    uint32_t bytes = 0; for (auto& kv : code) bytes += kv.second.ins.size;
    R->decodedBytes = bytes;
    R->fnEnd = maxSeen;
    return !code.empty();
}

// MSVC image-base-relative dispatch:
//     mov  tmp32,[base + idx*4 + TABLE] ; base == image base, table of 4-byte RVAs
//     add  tmp, base
//     jmp  tmp
//
// The hard part is the ENTRY COUNT. These tables sit back-to-back at the end of
// .text, so a naive "read until an entry looks wrong" walk runs off the end of
// table 1 into table 2 and invents case edges that do not exist. Phantom edges
// are not harmless: they merge unrelated register states and silently erase real
// field accesses from the map. Two bounds, in order of trustworthiness:
//
//   1. the `cmp idx, N` guard MSVC emits before the `ja default` — exact;
//   2. otherwise the start of the NEXT table in the function. Every table's
//      address is discovered from its own lookup instruction, so once the decode
//      has seen them all, table K simply ends where table K+1 begins. This is why
//      resolution is deferred to a second phase (see decodeReachable).
//
// With neither bound available we report the jmp as UNRESOLVED. Guessing a count
// would corrupt the CFG, and an admitted gap is worth more than a wrong map.
inline bool Analyzer::findTableRef(uint32_t jmpRva, uint32_t& tableOut, int64_t& boundOut) {
    tableOut = 0; boundOut = -1;
    auto it = code.find(jmpRva); if (it == code.end()) return false;
    const cs_x86& jx = it->second.ins.detail->x86;
    if (jx.op_count < 1 || jx.operands[0].type != X86_OP_REG) return false;
    int jmpReg = Gp(jx.operands[0].reg); if (jmpReg < 0) return false;

    int addBase = -1; int64_t tableDisp = -1; int steps = 0;
    uint32_t cur = jmpRva;
    while (steps++ < 24) {
        auto pit = code.lower_bound(cur);
        if (pit == code.begin()) break;
        --pit;
        if (pit->first + pit->second.ins.size != cur) break;   // not contiguous: give up
        cur = pit->first;
        const cs_insn& P = pit->second.ins; const cs_x86& px = P.detail->x86;
        if (addBase < 0 && P.id == X86_INS_ADD && px.op_count == 2 &&
            px.operands[0].type == X86_OP_REG && Gp(px.operands[0].reg) == jmpReg &&
            px.operands[1].type == X86_OP_REG) { addBase = Gp(px.operands[1].reg); continue; }
        if (addBase >= 0 && tableDisp < 0 && (P.id == X86_INS_MOV || P.id == X86_INS_MOVSXD) &&
            px.op_count == 2 && px.operands[0].type == X86_OP_REG && Gp(px.operands[0].reg) == jmpReg &&
            px.operands[1].type == X86_OP_MEM &&
            Gp(px.operands[1].mem.base) == addBase &&
            px.operands[1].mem.index != X86_REG_INVALID) { tableDisp = px.operands[1].mem.disp; continue; }
        // The exact bound. MSVC may widen/copy the index between the compare and
        // the lookup, so we take the nearest preceding immediate compare rather
        // than insisting on an exact register match.
        if (tableDisp >= 0 && P.id == X86_INS_CMP && px.op_count == 2 &&
            px.operands[0].type == X86_OP_REG && px.operands[1].type == X86_OP_IMM &&
            px.operands[1].imm >= 0 && px.operands[1].imm < 4096) { boundOut = px.operands[1].imm; break; }
    }
    if (tableDisp <= 0 || tableDisp > 0xFFFFFFFFll) return false;
    tableOut = (uint32_t)tableDisp;
    return E.inImage(tableOut);
}

inline bool Analyzer::readJumpTable(uint32_t table, int64_t cmpBound, uint32_t limit,
                                    std::vector<uint32_t>& targets) {
    uint32_t maxEntries = (limit > table) ? (limit - table) / 4 : 0;
    if (cmpBound >= 0) {
        uint32_t want = (uint32_t)cmpBound + 1;          // `cmp idx,N; ja default` => cases 0..N
        // The compare bound is authoritative, but it must still FIT inside the
        // space before the next table; if it does not, our table identification
        // is wrong and we say unresolved rather than read another table's data.
        if (maxEntries && want > maxEntries) return false;
        maxEntries = want;
    }
    if (!maxEntries) return false;
    for (uint32_t i = 0; i < maxEntries; ++i) {
        uint32_t e = 0;
        for (int k = 0; k < 4; ++k) { uint8_t b; if (!E.rdByte(table + i * 4 + k, b)) return false; e |= (uint32_t)b << (8 * k); }
        // An entry outside the function means this is not the table we think it
        // is. Reject the WHOLE recovery: a partly wrong table is a wrong CFG.
        if (e < fnStart || e >= hardEnd) return false;
        targets.push_back(e);
    }
    return !targets.empty();
}

// Split the decoded stream into basic blocks. A leader is the entry, any
// instruction reached by something other than plain fall-through from its
// immediate predecessor (i.e. a real branch target or a join), and the
// instruction after a branch. Treating every fall-through edge as a leader
// would give 1-instruction "blocks" and turn the fixpoint into an O(n·sweeps)
// crawl for no extra precision.
inline void Analyzer::buildBlocks() {
    std::set<uint32_t> leaders{ fnStart };
    for (auto& kv : pred) {
        uint32_t at = kv.first;
        for (uint32_t p : kv.second) {
            auto pit = code.find(p);
            bool fallThrough = (pit != code.end() && p + pit->second.ins.size == at);
            if (!fallThrough) { leaders.insert(at); break; }
        }
        if (kv.second.size() > 1) leaders.insert(at);       // join point
    }
    for (auto& kv : code) {
        const cs_insn& I = kv.second.ins;
        bool br = (I.id == X86_INS_JMP) || (I.id >= X86_INS_JAE && I.id <= X86_INS_JS);
        if (br) { uint32_t n = kv.first + I.size; if (code.count(n)) leaders.insert(n); }
    }
    // assign each instruction to the nearest leader at or before it
    uint32_t curBlk = 0;
    for (auto& kv : code) {
        if (leaders.count(kv.first)) { curBlk = kv.first; blockOrder.push_back(curBlk); }
        else if (blockOrder.empty()) { curBlk = kv.first; leaders.insert(curBlk); blockOrder.push_back(curBlk); }
        blockIns[curBlk].push_back(kv.first);
    }
    // block edges: from each block's LAST instruction's successors
    std::map<uint32_t, uint32_t> blockOf;
    for (auto& kv : blockIns) for (uint32_t r : kv.second) blockOf[r] = kv.first;
    for (auto& kv : blockIns) {
        uint32_t last = kv.second.back();
        auto s = succ.find(last); if (s == succ.end()) continue;
        for (uint32_t t : s->second) {
            auto b = blockOf.find(t); if (b == blockOf.end()) continue;
            bSucc[kv.first].push_back(b->second);
            bPred[b->second].push_back(kv.first);
        }
    }
    R->blockCount = (uint32_t)blockIns.size();

    // Iterate blocks in REVERSE POSTORDER of the CFG, not address order. A
    // forward dataflow converges in one sweep per loop nesting level under RPO,
    // whereas MSVC's habit of hoisting cold paths to high addresses makes plain
    // address order need many more sweeps (and hit the sweep cap, which would
    // downgrade the map to "did not converge"). Blocks unreachable in the CFG
    // are appended so nothing silently disappears from the ordering.
    {
        std::vector<uint32_t> post; std::set<uint32_t> seen;
        std::vector<std::pair<uint32_t, size_t>> stk{ { fnStart, 0 } }; seen.insert(fnStart);
        while (!stk.empty()) {
            auto& top = stk.back();
            auto sit = bSucc.find(top.first);
            if (sit != bSucc.end() && top.second < sit->second.size()) {
                uint32_t n = sit->second[top.second++];
                if (seen.insert(n).second) stk.push_back({ n, 0 });
            } else { post.push_back(top.first); stk.pop_back(); }
        }
        std::vector<uint32_t> rpo(post.rbegin(), post.rend());
        for (uint32_t b : blockOrder) if (!seen.count(b)) rpo.push_back(b);
        blockOrder.swap(rpo);
    }
}

// ------------------------------------------------------ abstract interpreter

inline void Analyzer::memTargets(const cs_insn& in, const cs_x86_op& op, const RegState& st,
                                 std::vector<std::pair<int, int64_t>>& outObjs,
                                 bool& outAbs, uint32_t& outAbsRva, bool createAnon) {
    outAbs = false; outAbsRva = 0;
    if (op.mem.segment != X86_REG_INVALID) return;             // gs:/fs: — not an object
    if (op.mem.base == X86_REG_RIP) {
        outAbs = true;
        outAbsRva = (uint32_t)((in.address + in.size + op.mem.disp) - E.base);
        return;
    }
    int b = Gp(op.mem.base);
    if (b < 0) return;

    // A constant index register contributes a fixed offset (MSVC does
    // `mov r10d,0x4330; test byte [rbx+r10],1` all the time).
    int64_t extra = 0; bool idxOk = true;
    if (op.mem.index != X86_REG_INVALID) {
        int ix = Gp(op.mem.index); idxOk = false;
        if (ix >= 0 && st.r[ix].size() == 1 && st.r[ix][0].k == AK::Const) {
            extra = st.r[ix][0].c * (int64_t)(op.mem.scale ? op.mem.scale : 1);
            idxOk = true;
        }
    }
    if (!idxOk) return;                                        // dynamic index: offset unknown
    int64_t disp = op.mem.disp + extra;

    bool any = false, isFrame = false;
    for (auto& v : st.r[b]) {
        if (v.k == AK::Obj)  { outObjs.push_back({ v.obj, v.off + disp }); any = true; }
        else if (v.k == AK::Frame) { isFrame = true; any = true; }   // stack slot: not an object
        else if (v.k == AK::Addr && v.c != 0) { outAbs = true; outAbsRva = (uint32_t)(v.c + disp); any = true; }
    }
    if (isFrame) return;                                       // never treat the frame as an object
    if (!any && createAnon && st.r[b].empty()) {
        // Unknown pointer used as a base. Give it an identity keyed on the
        // instruction that DEFINED the register, so all uses reached from one
        // definition group into one object. A merged/unknown definition point
        // is not a usable identity, so we decline instead of guessing.
        if (st.def[b] == kMergedDef) return;
        int id = anonObj(b, st.def[b]);
        outObjs.push_back({ id, disp });
    }
}

// Canonical frame offset of a memory operand, if it addresses the stack.
// Returns false when the operand is not frame-relative or has a dynamic index.
inline bool Analyzer::frameSlot(const cs_x86_op& op, const RegState& st, int64_t& outOff) {
    if (op.mem.segment != X86_REG_INVALID || op.mem.base == X86_REG_RIP) return false;
    int b = Gp(op.mem.base); if (b < 0) return false;
    if (op.mem.index != X86_REG_INVALID) return false;         // indexed: not a simple spill slot
    if (st.r[b].size() != 1 || st.r[b][0].k != AK::Frame) return false;
    outOff = st.r[b][0].off + op.mem.disp;
    return true;
}

inline std::string Analyzer::symFor(uint32_t rva) {
    std::string s = E.strAt ? E.strAt(rva) : std::string();
    if (!s.empty()) { if (s.size() > 40) s = s.substr(0, 40) + "…"; return "\"" + s + "\""; }
    if (E.isFnStart && E.isFnStart(rva)) return E.nameOf(rva);
    if (E.isVtable && E.isVtable(rva)) { char b[40]; snprintf(b, sizeof b, "vtbl_%llX", (unsigned long long)(E.base + rva)); return b; }
    char b[32]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)(E.base + rva)); return b;
}

inline std::string Analyzer::avStr(const AVSet& s) {
    if (s.empty()) return "";
    // group: consts collapse to 1|3|6, objects/addrs print individually
    std::vector<std::string> parts; std::vector<int64_t> consts;
    for (auto& v : s) {
        switch (v.k) {
        case AK::Const: consts.push_back(v.c); break;
        case AK::Addr:  parts.push_back("&" + symFor((uint32_t)v.c)); break;
        case AK::Obj:   { char b[64]; snprintf(b, sizeof b, "obj%d%s", v.obj, v.off ? ("+" + Hex(v.off)).c_str() : ""); parts.push_back(b); } break;
        case AK::Field: { char b[64]; snprintf(b, sizeof b, "obj%d.%s", v.obj, Hex(v.off).c_str()); parts.push_back(b); } break;
        case AK::VtPtr: { char b[48]; snprintf(b, sizeof b, "obj%d.vtable", v.obj); parts.push_back(b); } break;
        case AK::Frame: parts.push_back("&local" + Hex(v.off)); break;
        }
    }
    if (!consts.empty()) {
        std::sort(consts.begin(), consts.end()); consts.erase(std::unique(consts.begin(), consts.end()), consts.end());
        std::string c; for (size_t i = 0; i < consts.size(); ++i) { if (i) c += "|"; c += Hex(consts[i]); }
        parts.insert(parts.begin(), c);
    }
    std::string o; for (size_t i = 0; i < parts.size(); ++i) { if (i) o += "|"; o += parts[i]; }
    return o;
}

inline void Analyzer::recordVCall(uint32_t site, const cs_x86_op& op, const RegState& st) {
    if (!record) return;
    VCallSite v; v.site = site;
    if (op.type == X86_OP_MEM && op.mem.base == X86_REG_RIP) {
        v.ripAbs = true;
        auto it = code.find(site);
        v.ripRva = (uint32_t)((it->second.ins.address + it->second.ins.size + op.mem.disp) - E.base);
        // Prefer the import directory: on disk an IAT slot holds a hint/name
        // RVA, so reading it as a code pointer gives garbage rather than a
        // target. Only fall back to the raw qword for a genuine fnptr global.
        if (E.importAt) v.importName = E.importAt(v.ripRva);
        if (v.importName.empty()) {
            uint64_t q = 0; bool ok = true;
            for (int k = 0; k < 8; ++k) { uint8_t b; if (!E.rdByte(v.ripRva + k, b)) { ok = false; break; } q |= (uint64_t)b << (8 * k); }
            if (ok && q >= E.base) { uint32_t t = (uint32_t)(q - E.base); if (E.isExec(t)) v.target = t; }
        }
        R->vcalls.push_back(v); return;
    }
    if (op.type == X86_OP_MEM) {
        int b = Gp(op.mem.base); v.baseReg = b; v.slot = (uint32_t)op.mem.disp;
        if (b >= 0) for (auto& a : st.r[b]) {
            if (a.k == AK::Addr && a.vt) v.vt = a.vt;                    // reg holds a concrete vtable
            else if (a.k == AK::VtPtr) { v.obj = a.obj; v.objOff = 0; }  // reg holds obj's vtable ptr
            else if (a.k == AK::Obj)   { v.obj = a.obj; v.objOff = a.off; }
        }
        if (v.vt) {
            uint64_t q = 0; bool ok = true;
            for (int k = 0; k < 8; ++k) { uint8_t bb; if (!E.rdByte(v.vt + v.slot + k, bb)) { ok = false; break; } q |= (uint64_t)bb << (8 * k); }
            if (ok && q >= E.base) { uint32_t t = (uint32_t)(q - E.base); if (E.isExec(t)) v.target = t; }
        }
    } else if (op.type == X86_OP_REG) {
        int b = Gp(op.reg); v.baseReg = b; v.slot = 0xFFFFFFFFu;   // call reg — no slot
        if (b >= 0) for (auto& a : st.r[b]) if (a.k == AK::Addr && E.isExec((uint32_t)a.c)) v.target = (uint32_t)a.c;
    }
    R->vcalls.push_back(v);
}

inline void Analyzer::recordDCall(uint32_t site, uint32_t target, const RegState& st) {
    if (!record) return;
    static const char* an[4] = { "rcx", "rdx", "r8", "r9" };
    static const int   ai[4] = { 1, 2, 8, 9 };
    DCallSite d; d.site = site; d.target = target;
    for (int i = 0; i < 4; ++i) {
        std::string s = avStr(st.r[ai[i]]);
        if (s.empty()) continue;
        d.args.push_back(std::string(an[i]) + "=" + s);
        // ARGUMENT IMMEDIATES are the other half of `--select imm`. A mode
        // ladder is `mov edx,1 / mov edx,6 / mov edx,3` on three paths that
        // converge on one call; the set-valued domain has already merged them,
        // so the call site is precisely where the ladder becomes visible.
        if (O.wantFacts) for (auto& a : st.r[ai[i]]) if (a.k == AK::Const)
            noteImm(site, a.c, "arg",
                    (E.nameOf ? E.nameOf(target) : std::string("sub")) + "(" + an[i] + ")");
    }
    if (!d.args.empty()) R->dcalls.push_back(d);
}

// ---------------------------------------------------------- fact recorders
//
// These are the `--select` projections. They record from the SAME interpreted
// stream as the field map, on the final sweep only, and they dedupe on
// (site, …) so a site inside a loop is one entry with a count rather than N
// identical lines.

inline void Analyzer::noteImm(uint32_t site, int64_t v, const char* op, const std::string& ctx) {
    if (!record || !O.wantFacts) return;
    for (auto& f : R->imms) if (f.site == site && f.value == v && f.op == op && f.ctx == ctx) { f.count++; return; }
    ImmFact f; f.site = site; f.value = v; f.op = op; f.ctx = ctx;
    R->imms.push_back(f);
}

inline void Analyzer::noteGlobal(uint32_t site, uint32_t rva, uint32_t sz, bool r, bool w, bool lea) {
    if (!record || !O.wantFacts) return;
    // A reference into our OWN function body is a code address (a jump table
    // base, a `lea rbx,[rip-N]` image-base trick), not a data global. Calling
    // it a global would fill the projection with noise that is really control
    // flow, so it is excluded and the branch/call projections carry it instead.
    if (rva >= fnStart && rva < (hardEnd ? hardEnd : fnStart + 0x40000) && E.isExec(rva)) return;
    for (auto& g : R->globals) if (g.site == site && g.rva == rva) {
        g.r = g.r || r; g.w = g.w || w; g.lea = g.lea || lea;
        if (sz > g.size) g.size = sz; g.count++; return; }
    GlobalRef g; g.site = site; g.rva = rva; g.size = sz; g.r = r; g.w = w; g.lea = lea;
    // The string table is checked FIRST: a string is a global, but naming it as
    // a string is strictly more informative, and `--select strings` reads the
    // same records.
    std::string s = E.strAt ? E.strAt(rva) : std::string();
    if (!s.empty()) {
        std::string shown = s.size() > 60 ? s.substr(0, 60) + "…" : s;
        g.sym = "\"" + shown + "\"";
        bool dup = false;
        for (auto& sr : R->strRefs) if (sr.site == site && sr.rva == rva) { sr.count++; dup = true; break; }
        if (!dup) { StrRef sr; sr.site = site; sr.rva = rva; sr.value = shown; R->strRefs.push_back(sr); }
    }
    else if (E.isFnStart && E.isFnStart(rva)) g.sym = E.nameOf(rva);
    else if (E.isVtable && E.isVtable(rva)) { char b[48]; snprintf(b, sizeof b, "vtbl_%llX", (unsigned long long)(E.base + rva)); g.sym = b; }
    else if (E.importAt) { std::string im = E.importAt(rva); if (!im.empty()) g.sym = im + " (IAT)"; }
    R->globals.push_back(g);
}

// BRANCHES and CALLS are a straight walk of the decoded instruction map — the
// dataflow adds nothing to "which conditional branches exist", and walking the
// decode means a branch cannot be dropped by a block the interpreter never
// reached. Each conditional gets the nearest PRECEDING flag-setting instruction
// in the same basic block; when there is none we say so and count it.
inline void Analyzer::collectFacts() {
    if (!O.wantFacts) return;
    // rva -> the block it belongs to, so the flag-setter search never walks
    // backwards across a block boundary into an unrelated predecessor.
    std::map<uint32_t, uint32_t> ownerBlock;
    for (auto& kv : blockIns) for (uint32_t r : kv.second) ownerBlock[r] = kv.first;

    auto strip = [](std::string o) {
        for (const char* junk : { "xmmword ptr ", "ymmword ptr ", "zmmword ptr ",
                                  "qword ptr ", "dword ptr ", "word ptr ", "byte ptr " }) {
            size_t p; while ((p = o.find(junk)) != std::string::npos) o.erase(p, strlen(junk)); }
        return o; };

    for (auto& kv : code) {
        uint32_t rva = kv.first; const cs_insn& I = kv.second.ins;
        const cs_x86& x = I.detail->x86;

        if (I.id == X86_INS_CALL && x.op_count >= 1 && x.operands[0].type == X86_OP_IMM) {
            uint32_t t = (uint32_t)(x.operands[0].imm - (int64_t)E.base);
            bool dup = false;
            for (auto& c : R->calls) if (c.site == rva && c.target == t) { c.count++; dup = true; break; }
            if (!dup) { CallFact c; c.site = rva; c.target = t; R->calls.push_back(c); }
            continue;
        }
        bool isCond = (I.id >= X86_INS_JAE && I.id <= X86_INS_JS && I.id != X86_INS_JMP);
        // SETcc / CMOVcc are predicates too — `cmove rcx,rsi` after
        // `test byte [rbx+r10],1` is a branchless if, and dropping it would
        // hide exactly the bit test that identifies a mask.
        bool isSet = (I.id >= X86_INS_SETAE && I.id <= X86_INS_SETS);
        bool isCmov = (I.id >= X86_INS_CMOVA && I.id <= X86_INS_CMOVS);
        if (!isCond && !isSet && !isCmov) continue;

        BranchFact b; b.site = rva; b.cc = I.mnemonic;
        if (isCond && x.op_count >= 1 && x.operands[0].type == X86_OP_IMM)
            b.target = (uint32_t)(x.operands[0].imm - (int64_t)E.base);

        // walk back inside this block for the flag setter
        auto obIt = ownerBlock.find(rva);
        if (obIt != ownerBlock.end()) {
            auto& list = blockIns[obIt->second];
            size_t idx = 0; bool found = false;
            for (size_t i = 0; i < list.size(); ++i) if (list[i] == rva) { idx = i; found = true; break; }
            if (found) for (size_t j = idx; j-- > 0; ) {
                auto cit = code.find(list[j]); if (cit == code.end()) break;
                const cs_insn& P = cit->second.ins;
                switch (P.id) {
                case X86_INS_CMP: case X86_INS_TEST: case X86_INS_SUB: case X86_INS_ADD:
                case X86_INS_AND: case X86_INS_OR:  case X86_INS_XOR: case X86_INS_BT:
                case X86_INS_BTS: case X86_INS_BTR: case X86_INS_BTC: case X86_INS_INC:
                case X86_INS_DEC: case X86_INS_CMPSB: case X86_INS_COMISS: case X86_INS_COMISD:
                case X86_INS_UCOMISS: case X86_INS_UCOMISD: case X86_INS_PTEST:
                    b.predSite = list[j];
                    b.pred = std::string(P.mnemonic) + " " + strip(P.op_str);
                    break;
                default: continue;
                }
                break;
            }
        }
        if (b.pred.empty()) R->branchesNoPred++;
        R->branches.push_back(b);
    }
    std::sort(R->branches.begin(), R->branches.end(),
              [](const BranchFact& a, const BranchFact& b) { return a.site < b.site; });
    std::sort(R->calls.begin(), R->calls.end(),
              [](const CallFact& a, const CallFact& b) { return a.site < b.site; });
    std::sort(R->imms.begin(), R->imms.end(),
              [](const ImmFact& a, const ImmFact& b) { return a.site < b.site; });
    std::sort(R->globals.begin(), R->globals.end(),
              [](const GlobalRef& a, const GlobalRef& b) { return a.site < b.site; });
    std::sort(R->strRefs.begin(), R->strRefs.end(),
              [](const StrRef& a, const StrRef& b) { return a.site < b.site; });
}

// Transfer function for one instruction. `step` wraps `stepCore` so that the
// per-register DEFINITION SITE is maintained in one place: any register this
// instruction writes but leaves with an unknown value is redefined HERE, which
// is what gives an untracked pointer a stable identity (see RegState::def).
inline void Analyzer::step(uint32_t rva, const cs_insn& in, RegState& st) {
    const cs_x86& x = in.detail->x86;
    uint32_t wrote = 0;                                  // bitmask of GP slots written
    for (uint8_t i = 0; i < x.op_count; ++i) {
        const cs_x86_op& op = x.operands[i];
        if (op.type == X86_OP_REG && (op.access & CS_AC_WRITE)) { int r = Gp(op.reg); if (r >= 0) wrote |= 1u << r; }
    }
    for (uint8_t i = 0; i < in.detail->regs_write_count; ++i) { int r = Gp((x86_reg)in.detail->regs_write[i]); if (r >= 0) wrote |= 1u << r; }
    if (in.id == X86_INS_CALL) for (int k : { 0, 1, 2, 8, 9, 10, 11 }) wrote |= 1u << k;   // volatile
    stepCore(rva, in, st);
    // Record the defining site for EVERY write, not only writes that end up
    // unknown. A register can hold a tracked object here and still merge to TOP
    // at a join; when that happens the defs still agree, so we can name the
    // instruction the pointer came from instead of mislabelling it "live-in".
    // Disagreeing defs collapse to kMergedDef, and memTargets then declines to
    // invent an identity at all.
    for (int r = 0; r < 16; ++r) if (wrote & (1u << r)) st.def[r] = rva;
}

inline void Analyzer::stepCore(uint32_t rva, const cs_insn& in, RegState& st) {
    const cs_x86& x = in.detail->x86;
    uint32_t site = rva;

    // ---------------- stack pointer arithmetic ------------------------------
    // The frame model is a single canonical origin (RSP at entry == Frame+0), so
    // prologue/epilogue adjustments must move RSP rather than clobber it; a lost
    // RSP means every later `[rsp+N]` stops being recognised as a spill slot.
    {
        auto adjustRsp = [&](int64_t delta) {
            if (st.r[4].size() == 1 && st.r[4][0].k == AK::Frame) st.r[4][0].off += delta;
            else st.r[4].clear();
        };
        if (in.id == X86_INS_PUSH)      { adjustRsp(-8); return; }
        if (in.id == X86_INS_POP)       { adjustRsp(8);
                                          if (x.op_count >= 1 && x.operands[0].type == X86_OP_REG) {
                                              int di = Gp(x.operands[0].reg); if (di >= 0 && di != 4) st.r[di].clear(); }
                                          return; }
        if ((in.id == X86_INS_SUB || in.id == X86_INS_ADD) && x.op_count == 2 &&
            x.operands[0].type == X86_OP_REG && Gp(x.operands[0].reg) == 4 &&
            x.operands[1].type == X86_OP_IMM) {
            adjustRsp(in.id == X86_INS_SUB ? -x.operands[1].imm : x.operands[1].imm);
            return;
        }
    }

    // ---------------- tail calls ------------------------------------------
    // `jmp <other function>` hands the rest of this function's work to the
    // target exactly as a `call` would; it is a callee, and the arguments in
    // rcx/rdx/r8/r9 at this point are ITS arguments. Without this the digest of
    // a jmp-terminated wrapper listed no callees at all.
    if (in.id == X86_INS_JMP && x.op_count >= 1 && x.operands[0].type == X86_OP_IMM) {
        int64_t t64 = x.operands[0].imm - (int64_t)E.base;
        if ((t64 < (int64_t)fnStart || t64 >= (int64_t)hardEnd) && t64 >= 0 && E.isFnStart((uint32_t)t64)) {
            uint32_t t = (uint32_t)t64;
            if (record) { R->directCallees.insert(t); R->tailCallees.insert(t); R->directCallSites++; }
            for (int i = 0; i < 4; ++i) {
                int ri = (i == 0 ? 1 : i == 1 ? 2 : i == 2 ? 8 : 9);
                for (auto& a : st.r[ri]) if (a.k == AK::Obj) field(a.obj, a.off, site).passedTo.insert(E.nameOf(t));
            }
            recordDCall(site, t, st);
        }
        return;
    }

    // ---------------- calls: record BEFORE the volatile-register clobber ----
    if (in.id == X86_INS_CALL && x.op_count >= 1) {
        const cs_x86_op& op = x.operands[0];
        if (op.type == X86_OP_IMM) {
            uint32_t t = (uint32_t)(op.imm - (int64_t)E.base);
            if (record) { R->directCallees.insert(t); R->directCallSites++; }
            // arguments handed in by ADDRESS: note the callee on the field
            for (int i = 0; i < 4; ++i) {
                int ri = (i == 0 ? 1 : i == 1 ? 2 : i == 2 ? 8 : 9);
                for (auto& a : st.r[ri]) if (a.k == AK::Obj) {
                    auto& f = field(a.obj, a.off, site);
                    f.passedTo.insert(E.nameOf(t));
                }
            }
            recordDCall(site, t, st);
        } else {
            if (record) R->indirectCallSites++;
            recordVCall(site, op, st);
        }
        for (int k : { 0, 1, 2, 8, 9, 10, 11 }) st.r[k].clear();   // volatile regs
        return;
    }

    // ---------------- memory operands: the field map ------------------------
    // A frame-relative operand is a LOCAL, not an object field, so it is handled
    // by the spill/reload logic below and deliberately excluded here.
    for (uint8_t i = 0; i < x.op_count; ++i) {
        const cs_x86_op& op = x.operands[i];
        if (op.type != X86_OP_MEM) continue;
        int64_t fslot;
        if (frameSlot(op, st, fslot)) continue;
        std::vector<std::pair<int, int64_t>> tg; bool abs = false; uint32_t absRva = 0;
        bool isLea = (in.id == X86_INS_LEA);
        // Classify through the SHARED rule, not raw op.access. This used to read
        // capstone's flags directly, which meant digest silently disagreed with
        // fieldwrite/fieldio despite MemAccess.h existing precisely so that every
        // verb answers "does this write?" the same way -- and it inherited
        // capstone's AVX bug, printing a field written by four ymm stores as `r`.
        bool opR = false, opW = false;
        if (!isLea) fieldpp::memAccessFlags(in, op, (int)i, opR, opW);
        memTargets(in, op, st, tg, abs, absRva, /*createAnon*/ true);
        // An absolute / rip-relative DATA reference: this is the `--select
        // globals` (and `--select strings`) projection. Recorded from the same
        // resolved operand the field map uses, so it cannot disagree with it.
        if (abs && absRva) noteGlobal(site, absRva, op.size, opR, opW, isLea);
        for (auto& t : tg) {
            auto& f = field(t.first, t.second, site);
            if (isLea) { f.leas++; continue; }
            if (op.size > f.maxSize) f.maxSize = op.size;
            if (opR) f.reads++;
            if (opW) f.writes++;
            // WHICH instruction did it. `bts`/`btr` vs `mov` on the same offset
            // is the bitmask-vs-scalar distinction the group-by rollup exists
            // to surface, and a bare r/w count cannot express it.
            if (record) {
                if (opW) f.noteSite(site, in.mnemonic, true);
                if (opR) f.noteSite(site, in.mnemonic, false);
            }
            // constants stored / compared against THIS memory operand
            if (x.op_count >= 2) {
                const cs_x86_op& other = x.operands[i == 0 ? 1 : 0];
                char octx[64]; snprintf(octx, sizeof octx, "obj%d%s", t.first,
                                        t.second ? ("+" + Hex(t.second)).c_str() : "");
                if (other.type == X86_OP_IMM) {
                    if (in.id == X86_INS_CMP) { f.cmpImm.insert(other.imm); f.feedsCmp = true; noteImm(site, other.imm, "cmp", octx); }
                    else if (in.id == X86_INS_TEST) { f.testImm.insert(other.imm); f.feedsCmp = true; noteImm(site, other.imm, "test", octx); }
                    else if (i == 0 && opW) { f.storedConst.insert(other.imm); noteImm(site, other.imm, "store", octx); }
                    else if (i == 0) {
                        // read-modify-write / bit ops against the field: the
                        // immediate IS the mask or the bit index, and that is
                        // the most interesting immediate a field ever carries.
                        switch (in.id) {
                        case X86_INS_AND: case X86_INS_OR: case X86_INS_XOR:
                        case X86_INS_BT: case X86_INS_BTS: case X86_INS_BTR: case X86_INS_BTC:
                        case X86_INS_ADD: case X86_INS_SUB: case X86_INS_SHL: case X86_INS_SHR:
                            noteImm(site, other.imm, in.mnemonic, octx); break;
                        default: break; }
                    }
                } else if (other.type == X86_OP_REG && i == 0 && opW) {
                    int sr = Gp(other.reg);
                    if (sr >= 0) for (auto& a : st.r[sr]) {
                        if (a.k == AK::Const) f.storedConst.insert(a.c);
                        else if (a.k == AK::Addr) f.storedSym.insert(symFor((uint32_t)a.c));
                        else if (a.k == AK::Obj) { char b[48]; snprintf(b, sizeof b, "obj%d%s", a.obj, a.off ? ("+" + Hex(a.off)).c_str() : ""); f.storedSym.insert(b); }
                    }
                }
            }
        }
    }

    // ---------------- read-modify-write THROUGH A REGISTER -----------------
    // `mov eax,[o+0x30] / bts eax,r14d / mov [o+0x30],eax`. Every memory
    // operand in that sequence is a plain `mov`, so without this the field
    // reads as a scalar written by a mov — which is exactly the bitmask that
    // took far too long to spot by hand. The destination register still holds
    // the Field value we loaded, so the attribution is observed, not guessed.
    if (O.wantFacts && record && x.op_count >= 1 && x.operands[0].type == X86_OP_REG) {
        bool bitish = false;
        switch (in.id) {
        case X86_INS_BT:  case X86_INS_BTS: case X86_INS_BTR: case X86_INS_BTC:
        case X86_INS_OR:  case X86_INS_AND: case X86_INS_XOR: case X86_INS_NOT:
        case X86_INS_SHL: case X86_INS_SHR: case X86_INS_SAR: case X86_INS_ROL: case X86_INS_ROR:
        case X86_INS_INC: case X86_INS_DEC:
        case X86_INS_ADD: case X86_INS_SUB:
            // LOCK is a prefix in capstone's model, so `lock bts` already
            // arrives here as X86_INS_BTS and needs no separate case.
            bitish = true; break;
        default: break; }
        // `xor eax,eax` is a zeroing idiom, not a field operation.
        if (bitish && in.id == X86_INS_XOR && x.op_count == 2 &&
            x.operands[1].type == X86_OP_REG && x.operands[0].reg == x.operands[1].reg) bitish = false;
        if (bitish) { int di = Gp(x.operands[0].reg);
            if (di >= 0) for (auto& a : st.r[di]) if (a.k == AK::Field) {
                auto& f = field(a.obj, a.off, site);
                if (!f.viaRegOp.count(site)) {
                    if (f.viaRegOp.size() >= kMaxFieldSites) f.viaRegMore++;
                    else f.viaRegOp[site] = in.mnemonic; }
                // The immediate here is the MASK or the bit index: the most
                // meaningful immediate this field ever carries.
                if (x.op_count >= 2 && x.operands[1].type == X86_OP_IMM) {
                    char octx[64]; snprintf(octx, sizeof octx, "obj%d%s", a.obj, a.off ? ("+" + Hex(a.off)).c_str() : "");
                    noteImm(site, x.operands[1].imm, in.mnemonic, octx); }
            } }
    }

    // ---------------- value transfer ---------------------------------------
    auto writeReg = [&](const cs_x86_op& d, const AVSet& v) {
        int i = Gp(d.reg); if (i < 0) return;
        if (d.size >= 4) st.r[i] = v;                  // 32/64-bit write replaces
        else st.r[i].clear();                          // partial write: be honest, drop it
    };

    switch (in.id) {
    case X86_INS_LEA: {
        if (x.op_count < 2 || x.operands[0].type != X86_OP_REG || x.operands[1].type != X86_OP_MEM) break;
        const cs_x86_op& m = x.operands[1];
        AVSet r;
        int64_t fs;
        if (m.mem.base == X86_REG_RIP && m.mem.index == X86_REG_INVALID) {
            uint32_t t = (uint32_t)((in.address + in.size + m.mem.disp) - E.base);
            AV a; a.k = AK::Addr; a.c = t; if (E.isVtable && E.isVtable(t)) a.vt = t;
            AvAdd(r, a);
        } else if (frameSlot(m, st, fs)) {           // `lea rbp,[rsp-0xd8]` — new frame base
            AV a; a.k = AK::Frame; a.off = fs; AvAdd(r, a);
        } else {
            // createAnon=true so `lea rcx,[r13+0x42B0]` still yields a value when
            // R13 holds an untracked pointer. The field map already anchors that
            // pointer as an object, and refusing to do so HERE was silently
            // dropping the `rcx=` operand from the very call sites that make the
            // offset meaningful.
            std::vector<std::pair<int, int64_t>> tg; bool abs = false; uint32_t absRva = 0;
            memTargets(in, m, st, tg, abs, absRva, /*createAnon*/ true);
            for (auto& t : tg) { AV a; a.k = AK::Obj; a.obj = t.first; a.off = t.second; AvAdd(r, a); }
            if (abs) { AV a; a.k = AK::Addr; a.c = absRva; if (E.isVtable && E.isVtable(absRva)) a.vt = absRva; AvAdd(r, a); }
        }
        writeReg(x.operands[0], r);
        return;
    }
    case X86_INS_MOV: case X86_INS_MOVABS: case X86_INS_MOVZX: case X86_INS_MOVSX: case X86_INS_MOVSXD: {
        if (x.op_count < 2) break;
        const cs_x86_op& d = x.operands[0]; const cs_x86_op& s = x.operands[1];
        int64_t fs;
        // ---- RELOAD: `mov r13,[rsp+0x70]` restores whatever was spilled there.
        if (d.type == X86_OP_REG && s.type == X86_OP_MEM && frameSlot(s, st, fs)) {
            AVSet r;
            if (s.size == 8) { auto it = st.stack.find(fs); if (it != st.stack.end()) r = it->second; }
            writeReg(d, r);
            return;
        }
        // ---- SPILL: `mov [rsp+0x70],r13` remembers the value for the reload.
        if (d.type == X86_OP_MEM && frameSlot(d, st, fs)) {
            if (d.size == 8 && s.type == X86_OP_REG) {
                int si = Gp(s.reg);
                if (si >= 0) { if (st.stack.count(fs) || st.stack.size() < kMaxStackSlots) st.stack[fs] = st.r[si]; }
                else st.stack.erase(fs);
            } else st.stack.erase(fs);       // narrower/immediate store: the slot no longer holds a pointer
            return;
        }
        if (d.type == X86_OP_REG) {
            AVSet r;
            if (s.type == X86_OP_IMM) { AV a; a.k = AK::Const; a.c = (d.size == 4) ? (int64_t)(uint32_t)s.imm : s.imm; AvAdd(r, a); }
            else if (s.type == X86_OP_REG) { int si = Gp(s.reg); if (si >= 0) r = st.r[si]; }
            else if (s.type == X86_OP_MEM) {
                std::vector<std::pair<int, int64_t>> tg; bool abs = false; uint32_t absRva = 0;
                memTargets(in, s, st, tg, abs, absRva, /*createAnon*/ true);
                for (auto& t : tg) {
                    AV fv; fv.k = AK::Field; fv.obj = t.first; fv.off = t.second; AvAdd(r, fv);
                    if (s.size == 8) {                         // a pointer field: chase it
                        if (t.second == 0) {
                            // [obj+0] is the vtable pointer. If the object's table
                            // is pinned this is a concrete address; otherwise keep
                            // the OBJECT so the dispatch below is still attributed.
                            if (objs[t.first].vt) { AV a; a.k = AK::Addr; a.c = objs[t.first].vt; a.vt = objs[t.first].vt; AvAdd(r, a); }
                            else { AV a; a.k = AK::VtPtr; a.obj = t.first; a.off = 0; AvAdd(r, a); }
                        } else {
                            int dobj = derivedObj(t.first, t.second, site);
                            AV a; a.k = AK::Obj; a.obj = dobj; a.off = 0; AvAdd(r, a);
                        }
                    }
                }
                if (abs && tg.empty()) {
                    if (s.size == 8) {                          // `mov rdx,[rip+G]` — G holds an object
                        int gobj = globalObj(absRva, site);
                        AV a; a.k = AK::Obj; a.obj = gobj; a.off = 0; AvAdd(r, a);
                    }
                }
            }
            writeReg(d, r);
            if (d.type == X86_OP_REG) { int di = Gp(d.reg); if (di >= 0) for (auto& v : st.r[di]) if (v.k == AK::Obj && v.off == 0 && v.obj >= 0) objs[v.obj].regs.insert(di); }
            return;
        }
        // store to memory: `mov [obj+0], vtreg` pins the object's vtable
        if (d.type == X86_OP_MEM && s.type == X86_OP_REG && d.mem.disp == 0 && d.mem.index == X86_REG_INVALID) {
            int si = Gp(s.reg); int bi = Gp(d.mem.base);
            if (si >= 0 && bi >= 0) for (auto& a : st.r[si]) if (a.k == AK::Addr && a.vt)
                for (auto& bv : st.r[bi]) if (bv.k == AK::Obj && bv.off == 0 && !objs[bv.obj].vt) {
                    objs[bv.obj].vt = a.vt;
                    objs[bv.obj].vtHow = "installed here (mov [obj+0], &vtbl) at +" + Hex((int64_t)(site - fnStart));
                }
        }
        return;
    }
    case X86_INS_XOR: {
        if (x.op_count == 2 && x.operands[0].type == X86_OP_REG && x.operands[1].type == X86_OP_REG &&
            x.operands[0].reg == x.operands[1].reg) { AVSet r; AV a; a.k = AK::Const; a.c = 0; AvAdd(r, a); writeReg(x.operands[0], r); return; }
        break;
    }
    case X86_INS_CMP: case X86_INS_TEST: {
        // `movsx eax,[rdi+0x10]; cmp al,4` — attribute the immediate to the FIELD
        // the register was loaded from. This is how modes/enums get identified.
        if (x.op_count == 2 && x.operands[0].type == X86_OP_REG && x.operands[1].type == X86_OP_IMM) {
            int ri = Gp(x.operands[0].reg);
            bool viaField = false;
            if (ri >= 0) for (auto& a : st.r[ri]) if (a.k == AK::Field) {
                auto& f = field(a.obj, a.off, site);
                f.feedsCmp = true;
                char octx[64]; snprintf(octx, sizeof octx, "obj%d%s", a.obj, a.off ? ("+" + Hex(a.off)).c_str() : "");
                if (in.id == X86_INS_CMP) f.cmpImm.insert(x.operands[1].imm);
                else f.testImm.insert(x.operands[1].imm);
                noteImm(site, x.operands[1].imm, in.id == X86_INS_CMP ? "cmp" : "test", octx);
                viaField = true;
            }
            // No field provenance: the immediate is STILL a compared value and
            // `--select imm` must not drop it — `cmp al,4` after the value has
            // been through a movsx/merge is exactly the early-out this verb is
            // asked about. Attribute it to the register and say only that.
            if (!viaField) noteImm(site, x.operands[1].imm, in.id == X86_INS_CMP ? "cmp" : "test",
                                   std::string(ri >= 0 ? GpName(ri) : "?") + " (no field provenance)");
        }
        return;                                       // flags only; no register written
    }
    default: break;
    }

    // default: any written register becomes unknown
    for (uint8_t i = 0; i < x.op_count; ++i) {
        const cs_x86_op& op = x.operands[i];
        if (op.type == X86_OP_REG && (op.access & CS_AC_WRITE)) { int ri = Gp(op.reg); if (ri >= 0) st.r[ri].clear(); }
    }
    for (uint8_t i = 0; i < in.detail->regs_write_count; ++i) { int ri = Gp((x86_reg)in.detail->regs_write[i]); if (ri >= 0) st.r[ri].clear(); }
}

inline void Analyzer::interpret() {
    // Entry state: the x64 fastcall parameter registers are the parameter objects.
    RegState entry;
    // RSP at function entry is the canonical frame origin. Everything the
    // prologue does (push/sub/lea rbp,[rsp-N]) is tracked as an offset from it,
    // which is what lets a spill at [rsp+0x70] and its reload 0x1000 bytes
    // later be recognised as the same value.
    { AV a; a.k = AK::Frame; a.off = 0; AvAdd(entry.r[4], a); }
    for (int p = 0; p < 4; ++p) {
        int ri = (p == 0 ? 1 : p == 1 ? 2 : p == 2 ? 8 : 9);
        int id = newObj(); objs[id].paramIdx = p + 1; objs[id].regs.insert(ri);
        AV a; a.k = AK::Obj; a.obj = id; a.off = 0; AvAdd(entry.r[ri], a);
    }
    // If this function is itself a vtable method, `this` carries that vtable —
    // which is exactly what makes its own `call [rax+0x58]` resolvable. Only a
    // method with ONE known home yields a usable `this` type; if the same code
    // is installed in several tables, the vtable of `this` is genuinely
    // ambiguous, so we leave it unpinned rather than pick one and be wrong.
    if (R->ownSlots.size() == 1) {
        objs[0].vt = R->ownSlots[0].first;
        char b[112]; snprintf(b, sizeof b, "this: fn is slot +0x%X of vtbl_%llX",
                             R->ownSlots[0].second, (unsigned long long)(E.base + R->ownSlots[0].first));
        objs[0].vtHow = b;
    }

    std::map<uint32_t, RegState> inState, exitState;

    // Bounded fixpoint over blocks in address order. Reducible flow converges
    // in a handful of sweeps; the cap bounds the work on pathological CFGs,
    // and if the state is STILL moving when we stop we say so (fixpointCapped)
    // rather than presenting a half-converged answer as final.
    //
    // A block is only evaluated once at least one PREDECESSOR has an exit state
    // (the entry block excepted). Evaluating a not-yet-reached block would feed
    // it the default all-unknown state, which manufactures phantom "live-in"
    // objects for registers that are in fact well-defined on every real path —
    // the lattice bottom is "unreachable", not "everything unknown".
    const int kSweeps = 8;
    auto sweepOnce = [&](bool rec) -> bool {
        record = rec;
        bool moved = false;
        for (uint32_t b : blockOrder) {
            RegState st;
            if (b == fnStart) st = entry;
            else {
                bool first = true;
                auto pit = bPred.find(b);
                if (pit != bPred.end()) for (uint32_t p : pit->second) {
                    auto oit = exitState.find(p);
                    if (oit == exitState.end()) continue;
                    if (first) { st = oit->second; first = false; }
                    else {
                        for (int i = 0; i < 16; ++i) {
                            st.r[i] = AvMerge(st.r[i], oit->second.r[i]);
                            if (st.def[i] != oit->second.def[i]) st.def[i] = kMergedDef;
                        }
                        // Merge spill slots. A slot present on only ONE incoming
                        // path is not known on entry to this block, so it is
                        // dropped rather than assumed — otherwise a value spilled
                        // on the taken branch would leak into the fall-through.
                        for (auto it2 = st.stack.begin(); it2 != st.stack.end(); ) {
                            auto o2 = oit->second.stack.find(it2->first);
                            if (o2 == oit->second.stack.end()) { it2 = st.stack.erase(it2); continue; }
                            it2->second = AvMerge(it2->second, o2->second);
                            if (it2->second.empty()) { it2 = st.stack.erase(it2); continue; }
                            ++it2;
                        }
                    }
                }
                if (first) continue;                  // not reached yet this sweep
            }
            inState[b] = st;
            for (uint32_t r : blockIns[b]) { auto it = code.find(r); if (it != code.end()) step(r, it->second.ins, st); }
            auto pe = exitState.find(b);
            if (pe == exitState.end() || !(pe->second == st)) moved = true;
            exitState[b] = st;
        }
        return moved;
    };
    int sweep = 0; bool moved = true;
    for (; sweep < kSweeps && moved; ++sweep) moved = sweepOnce(false);
    if (moved) R->fixpointCapped = true;
    sweepOnce(true);            // final recording sweep over the converged state
    record = false;
    // Blocks the sweeps never reached have a real cause (only entered through an
    // unresolved indirect branch); count them so the map admits the gap instead
    // of looking complete.
    for (uint32_t b : blockOrder) if (!exitState.count(b))
        for (uint32_t r : blockIns[b]) { auto it = code.find(r); if (it != code.end()) R->unmappedBytes += it->second.ins.size; }
}

// -------------------------------------------------------------- vtable pins

inline void Analyzer::pinVtables() {
    // Resolution route (2) from the digest spec: the object comes from a known
    // global/static whose vtable is written elsewhere (typically its ctor).
    if (E.vtableOfGlobal) for (auto& o : objs) {
        if (o.vt) continue;
        uint32_t g = o.globalRva;
        // one link up: `mov rdx,[rip+G]` gives an object; a field of it does not
        if (!g && o.parent >= 0 && o.parentOff == 0 && objs[o.parent].globalRva) g = objs[o.parent].globalRva;
        if (!g) continue;
        uint32_t vt = E.vtableOfGlobal(g);
        if (!vt) continue;
        o.vt = vt;
        char b[96]; snprintf(b, sizeof b, "from global 0x%llX (a ctor installs it there)", (unsigned long long)(E.base + g));
        o.vtHow = b;
    }
    // Now that more objects have tables, re-resolve the dispatches that were
    // recorded against an object rather than a concrete vtable. A site stays
    // `(unresolved)` unless a slot read really lands on executable code.
    for (auto& v : R->vcalls) {
        if (v.target || v.ripAbs || v.obj < 0 || v.slot == 0xFFFFFFFFu) continue;
        if (v.obj >= (int)objs.size()) continue;
        uint32_t vt = objs[v.obj].vt; if (!vt) continue;
        v.vt = vt;
        uint64_t q = 0; bool ok = true;
        for (int k = 0; k < 8; ++k) { uint8_t bb; if (!E.rdByte(vt + v.slot + k, bb)) { ok = false; break; } q |= (uint64_t)bb << (8 * k); }
        if (ok && q >= E.base) { uint32_t t = (uint32_t)(q - E.base); if (E.isExec(t)) v.target = t; }
    }
}

inline std::string Analyzer::tinyBody(uint32_t rva) {
    // A one-line body for tiny leaf functions/thunks. Small leaf functions
    // summarised in one line is exactly what makes a vtable listing readable.
    cs_insn* scratch = cs_malloc(E.cs); if (!scratch) return "";
    std::string out; int n = 0; uint32_t cur = rva; uint32_t bytes = 0;
    while (n < 8 && bytes < 48) {
        uint8_t buf[16]; size_t got = 0;
        for (; got < 16; ++got) { uint8_t b; if (!E.rdByte(cur + (uint32_t)got, b)) break; buf[got] = b; }
        if (!got) { out.clear(); break; }
        const uint8_t* p = buf; size_t sz = got; uint64_t addr = E.base + cur;
        if (!cs_disasm_iter(E.cs, &p, &sz, &addr, scratch)) { out.clear(); break; }
        std::string m = scratch->mnemonic, o = scratch->op_str;
        // Strip MSVC size-prefix noise so the line stays short. LONGEST FIRST:
        // stripping "word ptr " before "xmmword ptr " would leave a corrupt
        // "xmm[rcx+0x88]" that reads like a real operand — a summary that lies
        // about the instruction is worse than no summary.
        for (const char* junk : { "xmmword ptr ", "ymmword ptr ", "zmmword ptr ",
                                  "qword ptr ", "dword ptr ", "word ptr ", "byte ptr " }) {
            size_t p2; while ((p2 = o.find(junk)) != std::string::npos) o.erase(p2, strlen(junk));
        }
        if (!out.empty()) out += "; ";
        out += m; if (!o.empty()) { out += " "; out += o; }
        ++n; bytes += scratch->size; cur += scratch->size;
        if (scratch->id == X86_INS_RET || scratch->id == X86_INS_JMP) { cs_free(scratch, 1); return out; }
    }
    cs_free(scratch, 1);
    return "";                                        // too big to summarise: caller prints the name
}

inline void Analyzer::dumpVtables() {
    std::set<uint32_t> want;
    for (auto& os : R->ownSlots) want.insert(os.first);
    for (auto& o : objs) if (o.vt) want.insert(o.vt);
    for (auto& v : R->vcalls) if (v.vt) want.insert(v.vt);
    for (uint32_t vt : want) {
        VtDump d; d.rva = vt;
        for (auto& o : objs) if (o.vt == vt && !o.vtHow.empty()) { d.how = o.vtHow; break; }
        if (d.how.empty()) for (auto& os : R->ownSlots) if (os.first == vt) {
            char b[96]; snprintf(b, sizeof b, "this fn is slot +0x%X of it", os.second); d.how = b; break; }
        uint32_t cap = O.fullLists ? 0x600 : O.maxVtSlots * 8;
        for (uint32_t s = 0; s < 0x600; s += 8) {
            uint64_t q = 0; bool ok = true;
            for (int k = 0; k < 8; ++k) { uint8_t bb; if (!E.rdByte(vt + s + k, bb)) { ok = false; break; } q |= (uint64_t)bb << (8 * k); }
            if (!ok || q < E.base) break;
            uint32_t t = (uint32_t)(q - E.base);
            if (!E.isExec(t)) break;
            d.totalSlots++;
            if (s < cap) { VtSlot vs; vs.off = s; vs.target = t; vs.summary = tinyBody(t); d.slots.push_back(vs); }
            else d.capped = true;
        }
        R->vtables.push_back(d);
    }
}

inline void Analyzer::labelObjects() {
    for (auto& o : objs) {
        std::string L;
        if (o.paramIdx) { char b[32]; snprintf(b, sizeof b, "param%d", o.paramIdx); L = b; }
        else if (o.globalRva) { char b[48]; snprintf(b, sizeof b, "[global 0x%llX]", (unsigned long long)(E.base + o.globalRva)); L = b; }
        else if (o.parent >= 0) {
            std::string pl = objs[o.parent].label;
            if (pl.empty()) pl = "?";
            L = "[" + pl + (o.parentOff ? "+" + Hex(o.parentOff) : "") + "]";
            if (L.size() > 60) L = "[…]" + (o.parentOff ? "+" + Hex(o.parentOff) : "");
        } else if (o.defSite == 0 || !code.count(o.defSite)) {
            char b[64]; snprintf(b, sizeof b, "unknown ptr live-in %s", GpName(o.defReg)); L = b;
        } else {
            // Name the DEFINING INSTRUCTION, not just its offset. "R13 from
            // [rax+0x58] @+0x71" tells you where to look next; "+0x71" alone
            // makes you go read the disassembly to learn the same thing.
            const cs_insn& di = code.find(o.defSite)->second.ins;
            std::string src = di.op_str;
            size_t comma = src.find(", ");
            if (comma != std::string::npos) src = src.substr(comma + 2);
            for (const char* junk : { "xmmword ptr ", "ymmword ptr ", "qword ptr ", "dword ptr ", "word ptr ", "byte ptr " }) {
                size_t p2; while ((p2 = src.find(junk)) != std::string::npos) src.erase(p2, strlen(junk)); }
            if (src.size() > 24) src = src.substr(0, 24) + "…";
            char b[128]; snprintf(b, sizeof b, "unknown ptr %s = %s %s @+%s", GpName(o.defReg),
                                  di.mnemonic, src.c_str(), Hex((int64_t)(o.defSite - fnStart)).c_str());
            L = b;
        }
        o.label = L;
    }
}

inline bool Analyzer::Run(uint32_t s, uint32_t he, Result& out) {
    R = &out; fnStart = s; hardEnd = he;
    out.fnStart = s;
    if (E.vtableSlotsOfMethod) E.vtableSlotsOfMethod(s, out.ownSlots);
    if (!decodeReachable()) return false;
    buildBlocks();
    interpret();
    pinVtables();
    collectFacts();          // branches/calls, straight off the decoded stream

    // Bytes inside the authoritative extent that the recursive walk never
    // decoded (jump tables embedded in .text, alignment padding, or code only
    // reachable through an unresolved indirect branch). Reported, never hidden:
    // silently swallowing this is exactly how a map ends up wrong.
    uint32_t extent = (out.pdataEnd > out.fnEnd) ? out.pdataEnd : out.fnEnd;
    out.undecodedBytes = (extent > s && (extent - s) > out.decodedBytes)
                       ? (extent - s - out.decodedBytes) : 0;

    labelObjects();
    if (O.wantVtables) dumpVtables();

    // Blocks are visited in RPO, so recorded sites come out in dataflow order.
    // Sort by address: a map is read top-to-bottom against the disassembly.
    std::sort(out.vcalls.begin(), out.vcalls.end(), [](const VCallSite& a, const VCallSite& b) { return a.site < b.site; });
    std::sort(out.dcalls.begin(), out.dcalls.end(), [](const DCallSite& a, const DCallSite& b) { return a.site < b.site; });

    // Collapse identical (obj, slot) dispatches; the count keeps it honest.
    {
        std::vector<VCallSite> uniq;
        for (auto& v : out.vcalls) {
            bool merged = false;
            if (!O.fullLists) for (auto& u : uniq)
                if (u.obj == v.obj && u.objOff == v.objOff && u.slot == v.slot && u.vt == v.vt &&
                    u.ripAbs == v.ripAbs && u.ripRva == v.ripRva && u.baseReg == v.baseReg &&
                    u.target == v.target && u.importName == v.importName) { u.count++; merged = true; break; }
            if (!merged) uniq.push_back(v);
        }
        out.vcalls.swap(uniq);
    }
    { // and identical direct-call argument signatures
        std::vector<DCallSite> uniq;
        for (auto& d : out.dcalls) {
            bool merged = false;
            if (!O.fullLists) for (auto& u : uniq)
                if (u.target == d.target && u.args == d.args) { u.count++; merged = true; break; }
            if (!merged) uniq.push_back(d);
        }
        out.dcalls.swap(uniq);
    }

    // Only surface objects that were actually touched.
    for (auto& o : objs) if (!o.fields.empty()) out.objs.push_back(o);
    std::sort(out.objs.begin(), out.objs.end(), [](const TrackedObj& a, const TrackedObj& b) {
        if (a.accessCount != b.accessCount) return a.accessCount > b.accessCount;
        return a.id < b.id; });
    return true;
}

} // namespace digestx
