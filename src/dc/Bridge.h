#pragma once
// dc/Bridge.h — the only dc header the CLI includes (keeps CLI rebuilds cheap).
#include <cstdint>
#include <functional>
#include <set>
#include <string>
#include <vector>
#include "dc/Inline.h"
#include "dc/Inspection.h"
#include "dc/LineMap.h"

namespace types { class Db; }
namespace dc { struct PrintedFn; }

namespace dcbridge {
void ObserveGraph(dc::Inspection& view, std::string stage, std::string& output);
using NameFn = std::function<std::string(uint32_t)>;   // rva -> display name ("" = default)

// Build stamp of the dc emitter, folded into the decompile cache key (see DecompCache::SelfId).
const char* DcSourceStamp();   // content hash of the src/dc sources alone (no build date)
const char* EmitterBuildStamp();
// `compare --engine dc` hook: auto names only (sub_<VA>), so callee identity matches the references.
bool DecompileForCompare(const std::string& pePath, uint32_t rva, std::string& out);
// `func --engine dc`: names from the name provider; ir = dump optimised IR instead of C.
// `func --compilable`: C for a translation unit that prototypes every callee (see DecompileOptions::compilable).
void SetInlineMarks(bool on);   // DecompileOptions::inlineMarks (decompile-all)
void SetCompilable(bool on);
// `func --gs-cookie`: keep the MSVC /GS stack-cookie set-up and __security_check_cookie check visible.
void SetShowCookie(bool on);
// `func --no-name-locals`: locals keep their vN names (default: named after the member / callee parameter when user types apply).
void SetNameLocals(bool on);
// `--propagate-types`: derived argument types for the callees nobody typed (docs/TYPES.md). Loads the table stored beside the
// user types (<store>/usertypes/<sha16>.flow.json) or, when missing/stale or `force`, computes it by running the printer over the
// functions the user typed and everything their typed pointers reach, then stores it. Returns the number of derived arguments
// (-1: no user types). `report` is a one-line summary.
int PropagateTypes(const std::string& pePath, const NameFn& fnName, const std::string& userDir, const std::string& sha256, bool force, std::string& report);
// Statement lines end in ` /*@<ip>*/` (the instruction the statement came from) while on.
void SetSiteMarks(bool on);
bool Decompile(const std::string& pePath, uint32_t rva, bool ir, const NameFn& fnName, const NameFn& dataName,
               std::string& out, std::string& err, const dc::Inspection* inspect = nullptr);
// The same, also filling `lm` (`func --linemap`): the text is byte-identical to Decompile's.
bool DecompileLineMap(const std::string& pePath, uint32_t rva, const NameFn& fnName, const NameFn& dataName,
                      std::string& out, std::string& err, dc::LineMap& lm, const dc::Inspection* inspect = nullptr,
                      const std::function<void(const dc::PrintedFn&)>* printed = nullptr);   // printed: dc/Printed.h
// The `func --linemap` JSON lines for a decompile (dc/LineMapJson.cpp): fn header (with coverage stats), one `line` record per output
// line of `text`, then the instruction -> line `rev` records. `offset` = lines of `text` that precede the function's own text.
std::string LineMapJsonl(const std::string& pePath, const std::string& module, uint32_t rva, const std::string& text, int offset, const dc::LineMap& lm);
// `--types`: the whole-program type DB the C printer uses (nullptr = off). Applies to every
// decompiler this process creates or already holds.
void SetTypes(const types::Db* db);
const types::Db* Types();
// dc's inferred parameter shape for a function, from the cached callee summary (cheap once the
// closure is warm; computes it on a big stack if not). One entry per positional slot; `ptr != 0`
// means the slot is used as a pointer (1 _BYTE .. 4 _QWORD, 5 float, 6 double, 7 void). Lets a
// caller synthesise a types::Db whose signature matches dc's arity exactly (EmitTypes typedParam
// requires params.size() == dc's). Returns false when no summary is available.
struct ParamShape { uint8_t size = 8; bool isFloat = false; uint8_t ptr = 0; };
bool ParamShapes(const std::string& pePath, uint32_t rva, std::vector<ParamShape>& out);
// The C return type emit declares an import with when dc's prototype table knows it narrower than the register
// ("int", "unsigned int", "short", "double", ...); empty: the usual `__int64` (ImportProtos.cpp).
std::string ImportRetCType(const std::string& name);
std::string ImportFloatParams(const std::string& name);
// `func --check`: semantic differential check (machine code under Unicorn vs dc's IR).
// verdict: 0 ok, 1 mismatch, 2 uncheckable, -1 error. report = one line + detail lines.
int SemCheck(const std::string& pePath, uint32_t rva, int seeds, bool verbose, std::string& report, bool vars = false);   // vars: the places of the printed variables too
// `emulate`: run the original bytes of one function under Unicorn in dc's seeded world (Sem.h), with chosen
// registers, memory and call results. Calls are not entered: each is recorded and returns a seeded (or the
// chosen) value. False with err when the function can't be analysed or Unicorn isn't available.
struct EmuIn {
    uint64_t seed = 1, maxSteps = 200000;
    std::vector<std::pair<int, uint64_t>> regs;            // dc::Gpr index -> value
    std::vector<std::pair<uint64_t, std::vector<uint8_t>>> mem;   // VA -> bytes
    std::vector<std::pair<int, uint64_t>> rets;            // call index -> its rax
    bool strictMem = false;                                // probe: only the declared regions are mapped; any other access faults
    std::vector<std::pair<uint64_t, uint64_t>> strictRanges;   // probe: half-open [lo, hi) buffer runs to pre-map (guards are the gaps between them)
    bool followCalls = false;                              // probe: execute direct in-image callees (down to followDepth) instead of stubbing them
    bool followIndirect = false;                           // probe poc: also follow in-image indirect calls (pivot/gadget chains)
    int followDepth = 3;                                   // probe: nested call levels to follow
};
// A fault class the emulator can report without parsing prose (kept here so Cli.cpp need not include dc/Sem.h).
enum class EmuEnd : uint8_t { None, Return, Halt, Timeout, Fault, Unsupported };
struct EmuCall { uint64_t ip = 0, target = 0, base = 0; int64_t slotOff = 0; std::vector<uint64_t> a; std::vector<uint64_t> x; bool tail = false; std::string imp, baseReg; };
struct EmuOut {
    std::string end, why;
    EmuEnd endKind = EmuEnd::None;
    uint64_t rax = 0, xmm0 = 0, steps = 0, haltTarget = 0;
    uint64_t faultAddr = 0;                 // strict memory: the address of the faulting access (0 = none)
    uint64_t faultIp = 0;                    // strict memory: the instruction that faulted
    uint32_t faultSize = 0; bool faultWrite = false;   // strict memory: the access (bytes, store or load)
    std::string faultInsn, faultBaseReg;     // strict memory: the faulting instruction's text, its memory operand's base register
    uint64_t faultBase = 0;                  // strict memory: that base register's value at the fault
    bool faultValueKnown = false;            // probe: the stored value, when the faulting store has one
    uint64_t faultValue = 0;
    std::string faultValueReg;
    bool faultCopy = false;                  // probe: a memcpy / memset / memmove fault
    std::string faultCopyName;
    uint64_t copyDst = 0, copySrc = 0, copyLen = 0;
    bool faultReturnSlot = false, faultCookieSlot = false;   // the write covers a return slot / the cookie slot
    bool cookieProtected = false;            // the function references __security_check_cookie
    std::vector<uint64_t> faultChain;        // probe follow: call-site VAs from the probed function down to the fault
    std::vector<uint64_t> faultChainTo;      // probe follow: each of those calls' target VA
    std::set<uint64_t> pcs;                 // every instruction executed (coverage; probe's novelty signal)
    size_t insns = 0, executed = 0;
    bool nullPage = false;
    std::vector<EmuCall> calls;
    std::vector<std::pair<uint64_t, std::vector<uint8_t>>> writes;   // contiguous runs written outside the frame
    std::vector<std::pair<uint64_t, uint8_t>> reads;                 // first read of each address outside the frame (size)
    uint64_t gpr[16] = {}, entry[16] = {};               // registers at the end / at entry
    uint64_t imageBase = 0, stackTop = 0, stackLo = 0, heap = 0, teb = 0;
};
bool Emulate(const std::string& pePath, uint32_t rva, const EmuIn& in, EmuOut& out, std::string& err);
// probe poc: executable-section gadgets. The scanner is deliberately small: ret, pop reg; ret,
// pop rsp; ret, leave; ret, add rsp,imm; ret, mov/xchg rsp,reg; ret, and jmp/call [rip+IAT].
struct Gadget {
    uint32_t rva = 0; uint64_t va = 0; uint8_t bytes = 0;
    std::string text, kind, imp;      // kind: ret, pop, pivot, add_rsp, jmp_iat, call_iat, call_reg
    int reg = -1; int64_t disp = 0;
};
bool ScanGadgets(const std::string& pePath, std::vector<Gadget>& out, std::string& err);
// probe poc: the IAT slot of an imported name (case-insensitive), or false.
bool FindImportSlot(const std::string& pePath, const std::string& name, uint32_t& slotRva, std::string& dll, std::string& err);
// `probe`: analyse the function ONCE, then call `body` with a runner that executes one EmuIn against the
// pre-analysed function (SemWorld built per call). Keeps the per-case cost to the emulation alone, not a
// fresh analyze. False (with err) when the function can't be analysed or Unicorn isn't available.
bool EmulateSession(const std::string& pePath, uint32_t rva,
                    const std::function<void(const std::function<bool(const EmuIn&, EmuOut&)>&)>& body, std::string& err);
// The rebuilt object code of rva (linked at rva: code, then the local data it references) against the original, in
// dc's seeded machine world (Sem.h SemCheckRebuilt). 0 = behaves the same, 1 = differs (why = first difference), 2 = not checkable.
bool BehavePrepare(const std::string& pePath, std::string& err);   // load the decompiler + scratch image now (before forking checks)
int BehaveCheck(const std::string& pePath, uint32_t rva, uint32_t origLen, const std::vector<uint8_t>& bytes, uint32_t codeLen,
                const std::vector<uint32_t>& thunkOffs, int seeds, std::string& why,
                const std::set<uint32_t>* funcStarts = nullptr, const std::set<uint64_t>* sameObjCallees = nullptr, uint64_t maxSteps = 0, const std::vector<uint32_t>* outJumps = nullptr);

// Symbolic summary (dc/SymSum.h): the function's return/stores/calls as formulas over its inputs,
// per path, with path conditions. No execution. `out` gets the formatted summary.
bool SymSummary(const std::string& pePath, uint32_t rva, std::string& out, std::string& err);
// `fingerprint`: architecture-neutral features of one function's optimised IR as one JSON line -- folded integer
// constants (not load/store address offsets: struct layouts differ between 32- and 64-bit builds), float / read-only
// constants by value, string literals, switch case-value sets, direct callees + imports in order, vtable slots
// (offset / pointer size), and shape counts. For matching functions across architectures (PPC xex vs x64).
bool Fingerprint(const std::string& pePath, uint32_t rva, std::string& jsonLine, std::string& err);
// Sound symbolic equivalence of two functions (possibly in two different modules): summarise both,
// canonicalise their inputs, and compare formulas per matched path. verdict 0 equivalent / 1 divergent
// / 2 inconclusive, -1 error. `report` explains it. remapA/remapB, when set, rewrite that side's global
// and call-target rvas to canonical rvas (for comparing two differently-laid-out builds); see SymSum.h.
int SymEquiv(const std::string& peA, uint32_t rvaA, const std::string& peB, uint32_t rvaB, std::string& report, std::string& err,
             const std::function<uint32_t(uint32_t)>& remapA = {}, const std::function<uint32_t(uint32_t)>& remapB = {},
             bool effects = false);
// `compare <module> --corpus --semantic [--seeds N] [--jobs N]`: the gate over many functions
// (forked workers). Prints non-ok functions and totals; returns 7 when any function mismatches.
int SemCorpus(const std::string& pePath, const std::vector<uint32_t>& rvas, int seeds, int jobs, bool verbose);
// `inlines`: one scan of the module's functions (extents given by the caller) for inlined bodies (Inline.h).
bool ScanInlines(const std::string& pePath, const std::vector<std::pair<uint32_t, uint32_t>>& fns, const dc::InlineOptions& o,
                 dc::InlineScan& out, std::string& err);
// `func --engine dc --verify`: lifter tiling self-check. Returns true when clean.
bool Verify(const std::string& pePath, uint32_t rva, std::string& report);
// `devirt`: every indirect call site of the given functions with its resolution status (dc/Devirt.cpp).
struct VCallRow { uint32_t func = 0; uint64_t ip = 0; int slot = -1; uint8_t status = 0, origin = 0, how = 0; uint32_t target = 0, vt = 0; bool rewritten = false, guard = false;
                  std::string cls, why; std::vector<uint32_t> cands; };
bool VirtualCalls(const std::string& pePath, const std::vector<uint32_t>& rvas, std::vector<VCallRow>& rows, std::string& err, int jobs = 0,
                  int level = 1, const std::vector<uint32_t>* allFns = nullptr, bool rebuildFacts = false);
// `--devirt=<off|local|cha>`: the process-wide level (1 = default). Level 2 loads / builds the module facts first (EnsureDevirtFacts).
void SetDevirtLevel(int level);
int DevirtLevelNow();
bool SaveDevirtEdges(const std::string& pePath, const std::vector<VCallRow>& rows, size_t& edges);   // <cache>/<sha16>.dcdv, read by CallGraph.h
// Settle the callee summaries of `rvas` across forked workers, a call-graph level at a time (decompile-all's warm phase). A worker that dies
// loses only its own share; with isolate nothing is settled in this process. No-op where fork is unavailable.
void WarmSummaries(const std::string& pePath, const std::vector<uint32_t>& rvas, int jobs, bool isolate = true);   // isolate false: what the levels miss is settled here afterwards
// A single `func`: when the summaries below `rva` number in the thousands (a closure the serial on-demand settle takes tens of seconds over),
// settle them level-parallel first. Cheap and a no-op for a function with a small closure.
void PreWarm(const std::string& pePath, uint32_t rva);
size_t OpenBelow(const std::string& pePath, uint32_t rva);       // callees still to be analysed before `rva` can be printed
void QuickOnly(const std::string& pePath, int depth);            // this process prints without waiting for them
void ReloadSummaries(const std::string& pePath);   // pick up what other processes persisted since (workers forked from here then inherit it)
bool EnsureDevirtFacts(const std::string& pePath, const std::vector<uint32_t>& allFns, int jobs, std::string& log);
inline const char* VStatusName(int s) { switch (s) { case 1: return "exact"; case 2: return "sole"; case 3: return "candidates"; case 4: return "table"; default: return "unknown"; } }
inline const char* VOriginName(int o) {
    switch (o) { case 1: return "this"; case 2: return "param"; case 3: return "this-field"; case 4: return "field"; case 5: return "global-ptr";
                 case 6: return "global-obj"; case 7: return "frame"; case 8: return "call-result"; case 9: return "phi"; case 10: return "guard"; case 11: return "fn-ptr"; default: return "other"; } }
inline const char* VHowName(int h) { switch (h) { case 1: return "local-vtable"; case 2: return "rtti-slot-cell"; case 3: return "cha-this"; case 4: return "ctor-summary"; case 5: return "caller-agree"; case 6: return "global-singleton"; case 7: return "fnptr-table"; case 8: return "guard-dispatch"; default: return ""; } }
}
