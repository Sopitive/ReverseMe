#pragma once
//
// dc/Sem.h — semantic differential check of the dc decompiler.
//
// The text metrics in `compare` cannot see a decompile that reads right but
// computes something else. This checker runs the SAME function two ways on the
// same seeded inputs and compares what each one does:
//
//   machine  the original x86-64 bytes under Unicorn (libunicorn, dlopen'd at
//            run time, see SemEmu.cpp)
//   dc       dc's own final IR, after out-of-SSA (the form the C text is printed
//            from), evaluated by an IR interpreter (SemInterp.cpp)
//
// The world both runs see is a pure function of (seed, address), so neither side
// needs the other's state:
//   * registers at entry are seeded values (small ints, zero, -1, heap/image
//     pointers, small floats); rsp = kStackTop - 8 with a magic return address;
//   * every byte of memory that nobody wrote is the image byte (inside the PE
//     image) or a seeded "cell" value, so pointer chasing through random data
//     is deterministic; gs:[x] reads the TEB page at kTeb;
//   * a call is never executed: it is recorded (call index, target, argument
//     registers + stack slots) and "returns" a seeded value; the volatile
//     registers the callee's summary says it clobbers get seeded garbage.
//
// Compared per seed: the outcome (return / noreturn halt), the return value
// (by dc's signature), the call sequence with each argument dc passes, and
// every byte written outside the function's own stack frame.
//
#include "dc/Dc.h"
#include <cstdint>
#include <map>
#include <unordered_map>
#include <memory>
#include <set>
#include <string>
#include <vector>

namespace dc {

struct SemWorld {
    static constexpr uint64_t kStackTop = 0x00007FF000100000ull;   // rsp at entry = kStackTop - 8
    static constexpr uint64_t kStackLo  = 0x00007FEFF0000000ull;   // [kStackLo, rsp+0xA8) = frame + home + stack args (writes not compared)
    static constexpr uint64_t kTeb      = 0x0000300000000000ull;
    static constexpr uint64_t kHeap     = 0x0000200000000000ull;
    static constexpr uint64_t kRetMagic = 0x00007FFFFFFF0000ull;

    uint64_t seed = 1;
    // Another salt gives other junk where the program has none of its own: the registers a call leaves clobbered and the frame before
    // anything is stored there. What the ORIGINAL computes differently under another salt comes from an uninitialized value.
    uint64_t salt = 0;
    bool ptrFill = false;      // what a skipped callee writes through a pointer into our frame are heap pointers (a smart pointer it returns)
    bool clobberAll = false;   // a call leaves junk in every volatile register, also the ones its callee is known not to touch
    const Image* im = nullptr;
    std::map<uint64_t, uint8_t> poke;   // bytes set on purpose (guided seeds: a constant the code compares with), over the seeded ones
    std::map<uint64_t, uint64_t> fillPoke;   // a word a skipped callee writes through a pointer, set on purpose (FillKey -> value)
    static uint64_t FillKey(int k, int loc) { return (uint64_t)(uint32_t)k << 32 | (uint32_t)loc; }
    uint64_t fillWord(int k, int loc) const { if (!fillPoke.empty()) { auto it = fillPoke.find(FillKey(k, loc)); if (it != fillPoke.end()) return it->second; } return clob(k, loc); }
    std::map<int, uint64_t> retPoke;    // call k's result set on purpose (guided seeds: `if (f() == 0) return`)
    uint64_t gpr[16] = {};          // entry registers (rsp is fixed)
    uint64_t xmm[16][2] = {};

    void init(const Image* image, uint64_t s);
    uint64_t rsp0() const { return kStackTop - 8; }
    // Initial content of a byte nobody has written.
    uint8_t initByte(uint64_t addr) const;
    void fill(uint64_t addr, uint8_t* out, size_t n) const;   // initByte over a range (8-aligned start, fast)
    // Seeded call results: call k's rax / xmm0-low, and the garbage a clobbered register gets.
    uint64_t callRet(int k) const;
    uint64_t timestamp(uint64_t index) const;
    uint64_t clob(int k, int loc) const;   // loc: 0..15 gpr, 16+x xmm x (low qword), 32+x xmm x (high qword)
    // the frame, the home area and the incoming stack-argument slots (all owned by the callee)
    bool inFrame(uint64_t a) const { return a >= kStackLo && a < rsp0() + 0x28 + 8 * 16; }
    bool saltedAt(uint64_t a) const {
        return salt && a >= kStackLo && a < rsp0() + 0x28 && (a < rsp0() || a >= rsp0() + 8);   // the frame and the home slots
    }
private:
    uint64_t cell(uint64_t qaddr) const;
    bool seededImageByte(uint64_t addr) const;
    uint64_t value(uint64_t key) const;     // a "typical" machine word for a key
};

struct SemCall {
    uint64_t ip = 0, target = 0, base = 0;   // base: the pointer register of a `call [base+disp]` (0 / "" when none)
    int64_t slotOff = 0;
    std::string baseReg;
    std::vector<uint64_t> a;        // dc: argument values (low bytes valid per asz); machine: rcx rdx r8 r9 + 12 stack qwords
    std::vector<uint8_t> asz;       // dc only
    std::vector<char> aUndef;       // dc only: the argument is computed from an undefined value (not compared)
    std::vector<uint8_t> aRead;     // dc only: bytes the CALLEE's summary reads of that argument (0 = unknown). An argument dc
                                    // narrowed below it is compared at this width too: `func --check` judged arguments at dc's own
                                    // width and missed the (unsigned __int16) page-rounding argument of memory_set_protection
    std::vector<uint64_t> x;        // machine only: xmm0..3 low qwords
    bool tail = false;
    uint8_t gOnly = 0;              // machine only: rcx rdx r8 r9 written since the call before and not read since: only this call can use them
    uint8_t xOnly[4] = {};          // the same of xmm0..3 (bytes of the scalar written, 0 = none)
    uint64_t fresh = 0;             // machine only: argument slots (bit k: a[k]) written since the call before
    struct Obj { uint64_t at = 0; std::vector<uint8_t> b; std::vector<char> own; };
    std::vector<Obj> obj;           // machine only: what argument k (0..7) points to in this function's frame (own: bytes the function stored)
    std::vector<uint8_t> aw;        // machine only: bytes of rcx rdx r8 r9 the caller last wrote (1 / 2: only that low part is the argument)
    std::string imp;                // machine only: the import a `call [IAT slot]` / import thunk calls (its prototype gives the arguments)
};

// One executed compare (cmp / test / sub ... before a conditional jump; SemOptions::cmplog): its operands and where they may come from.
struct SemCmp {
    uint64_t ip = 0, a = 0, b = 0; uint8_t size = 0; bool test = false;
    uint8_t nrecent = 0; std::pair<uint64_t, uint8_t> recent[8];   // the last memory reads before it (newest first)
    int calls = 0;                                                  // calls made before it
};
struct SemJcc { uint64_t taken = 0, next = 0; bool range = false; };   // the jump a compare decides; range: an unsigned bound (a switch's)

enum class SemEnd : uint8_t { None, Return, Halt, Timeout, Fault, Unsupported };
const char* SemEndName(SemEnd e);

struct SemRun {
    uint64_t timestampReads = 0;
    SemEnd end = SemEnd::None;
    std::string why;                // Fault / Unsupported / Halt detail
    uint64_t rax = 0, xmm0[2] = {};
    bool retUndef = false;
    bool nanCompared = false;       // dc: an arithmetic or SIMD operation encountered a NaN requiring target-specific handling
    std::vector<SemCall> calls;
    std::map<uint64_t, uint8_t> writes;   // final bytes written outside the frame
    uint64_t steps = 0;
    bool table = false;                    // machine: the function jumps through a table (a switch)
    uint32_t regions = 0;                  // 64 KiB regions it filled (what a run costs, with the steps)
    std::set<uint64_t> pcs;                 // machine: every instruction executed (SemOptions::coverage)
    std::vector<std::pair<uint64_t, uint8_t>> reads;   // machine: memory read outside the frame (address, size), first time each (SemOptions::coverage)
    std::unordered_map<uint64_t, uint64_t> fillOf;   // machine: frame word a skipped callee was modelled to write -> its SemWorld::FillKey (SemOptions::cmplog)
    std::vector<SemCmp> cmps;               // machine: the first and the last run of each compare (SemOptions::cmplog)
    std::map<uint64_t, SemJcc> jccs;        // machine: compare ip -> the jump it decides (SemOptions::cmplog)
    bool wild = false; uint64_t wildAddr = 0; SemCmp wildAt;   // machine: the first access through junk (null page / non-canonical), and the reads before it
    std::set<int64_t> consts;               // machine: the immediates its cmp / test instructions compare with (SemOptions::coverage)
    bool nullPage = false;                  // machine: read or wrote below 0x10000 (a real run crashes there; SemOptions::coverage)
    bool wroteCode = false;                 // machine: wrote over the image's code (a wild pointer: what runs after it means nothing)
    bool nanSeen = false;                   // machine: a float compare / min / max ran with a NaN in an xmm register (SemOptions::coverage)
    uint64_t faultAddr = 0;                 // machine: the address of the access (or call target) that faulted (strict memory; 0 = n/a)
    uint64_t faultIp = 0;                    // machine: the instruction that faulted (strict memory)
    // probe: what the faulting instruction was doing (strict memory), so a finding can say it in words
    uint32_t faultSize = 0;                 // bytes accessed (memcpy/memset: the whole length)
    bool faultWrite = false;                // a store (else a load / fetch)
    std::string faultInsn;                  // the faulting instruction's text ("mov rax, qword ptr [rcx + 8]")
    std::string faultBaseReg;               // its memory operand's base register ("rcx"; "" when none)
    uint64_t faultBase = 0;                 // that register's value at the fault
    // probe: the source operand of a faulting store, or the operands of a faulting copy
    bool faultValueKnown = false;           // faultValue holds the stored value
    uint64_t faultValue = 0;
    std::string faultValueReg;              // source register name ("" for an immediate)
    bool faultCopy = false;                 // memcpy / memset / memmove
    std::string faultCopyName;
    uint64_t copyDst = 0, copySrc = 0, copyLen = 0;
    bool faultReturnSlot = false;           // the write range covers a saved return address
    bool faultCookieSlot = false;           // the write range covers the /GS cookie slot (approximate)
    bool cookieProtected = false;           // the function references __security_check_cookie
    std::vector<uint64_t> faultChain;       // probe follow: call-site VAs from the probed function down to the faulting code
    std::vector<uint64_t> faultChainTo;     // probe follow: the target VA of each of those calls
    size_t insns = 0;                       // machine: instructions decoded for the function
    std::vector<std::string> notes;       // e.g. "read of unassigned v12"
    uint64_t haltTarget = 0;                // machine: the callee a noreturn halt stopped at
    bool raxAfterLastCall = true;   // machine: an instruction wrote rax after the last call (false: rax at the end is that call's)
    uint64_t gprEnd[16] = {}, xmmEnd[16][2] = {};   // machine: every register when the run ended (Gpr order)
    std::vector<uint32_t> keeps;            // machine: per call, the volatile gprs the code after it reads first (its compiler's contract)

};

// One emulator kept for many runs of the SAME code (a function's worlds): the decoded instructions, the translated code and the
// mapped pages stay, and a run starts by putting back only what the last one changed. A run gives the same result as in a new
// emulator. Not for two functions, two images, or two threads.
struct SemEngine;
struct SemEngineDel { void operator()(SemEngine* e) const; };
using SemEnginePtr = std::unique_ptr<SemEngine, SemEngineDel>;
SemEnginePtr NewSemEngine();

// `func --check --vars`: the variable places (LineMap::vars) against a run. The machine side reads each place at every
// instruction it executes; dc's side records every value assigned to each variable.
struct SemVars {
    struct At { int var; char kind; int64_t n; uint32_t size; };
    std::map<uint64_t, std::vector<At>> at;                     // instruction -> the places it has
    struct Seen { uint64_t ip; int var; uint64_t lo, hi; uint32_t size; char kind; int64_t n; };
    std::vector<Seen> seen;                                     // machine, in order
    std::map<int, int> varOf;                                   // web -> variable
    std::map<int, std::vector<std::pair<uint64_t, uint64_t>>> given;   // variable -> the values assigned, in order
    std::set<int> undef;                                        // variables given an undefined value (nothing to compare)
};

struct SemOptions {
    SemVars* vars = nullptr;
    SemEngine* engine = nullptr;  // machine runs: reuse this emulator (null: a new one for the run)
    int seeds = 8;
    uint64_t maxSteps = 200000;   // instructions (machine) / statements (dc); calls are capped at 400
    bool verbose = false;
    bool checkVars = false;       // SemCheck: the places of the printed variables too
    bool noRetBySummary = false;
    bool coverage = false;        // record SemRun::pcs
    bool cmplog = false;          // record SemRun::cmps / jccs / wild
    bool strictMem = false;       // probe: only the declared regions (strictRanges) + image + stack + TEB are mapped; any other access faults
    std::vector<std::pair<uint64_t, uint64_t>> strictRanges;   // probe: half-open [lo, hi) caller-provided buffer runs + their guard granules, pre-mapped in strict mode
    bool followCalls = false;     // probe: execute direct in-image callees under strict memory (down to followDepth) instead of stubbing them, so a fault inside a helper (Bitstream_ReadBytes) is visible
    bool followIndirect = false;  // probe poc: also follow an indirect call whose target is in-image (a pivot/gadget chain)
    int followDepth = 3;          // probe: how many nested call levels to follow before falling back to stubbing
    std::set<uint64_t> outJumps;   // rebuilt run: its `jmp`s to other functions (linker relocations). The rebuilt code can be longer than the
                                   // original and lie over the function it jumps to: the address alone would look like its own
    std::set<uint64_t> pureCallees;   // small helpers that only read (`return st ? st->num : -1;`), compiled in the rebuilt function's own object: cl
                                      // moves or drops calls to them, so both sides run them instead of recording a call
    std::set<uint32_t> ownTails;   // functions (rva) this run executes as part of the function when it jumps to them
    std::set<uint64_t> ownThunks;  // SemCheckRebuilt: VAs of the import thunks linked with the rebuilt function (read from its image; every other
                                   // call target is read from the original image: the rebuilt layout may run over the next function)  // a call whose target's summary never returns halts (SemCheckRebuilt: no lifted noreturn sites)
    const std::set<uint64_t>* noRetTargets = nullptr;    // machine vs machine: callees the ORIGINAL halted at as noreturn (the rebuilt run halts there too)
    const std::set<uint32_t>* funcStarts = nullptr;   // every function start (rva) the tree knows: never adopted as a chunk of another
    const std::set<uint64_t>* sameObjCallees = nullptr;   // rebuilt run: callees compiled in its own object (the compiler knew their register use)
    const std::vector<uint32_t>* keepByCall = nullptr;   // machine vs machine: the ORIGINAL's keep masks, used for the rebuilt run too (call k -> mask)
};

struct SemResult {
    int runs = 0, compared = 0, mismatched = 0;
    size_t varReads = 0, varWrong = 0, varPlaces = 0, varNames = 0;   // SemOptions::checkVars
    double coverage = -1;           // SemCheckRebuilt: share of the original's instructions the compared seeds executed
    std::string verdict;            // "ok", "MISMATCH", "uncheckable"
    std::string why;                // uncheckable reason (most common)
    std::vector<std::string> details;
    std::map<std::string, int> tolerated;   // SemCheckRebuilt: worlds set aside under a tolerance, by tolerance (reported with an ok)
    std::set<uint64_t> stubbed;     // SemCheckRebuilt: distinct callees the compared worlds reached -- never executed, each returned a seeded
                                    // value (an ok says nothing about what they do with their arguments)
};

// Analyse rva, then run the machine and dc's IR on o.seeds seeds and compare.
// False (with err) when the function can't be analysed or Unicorn isn't available.
bool SemCheck(Decompiler& d, uint32_t rva, const SemOptions& o, SemResult& res, std::string& err);
// Machine against machine: the original bytes of rva (origLen bytes, or its .pdata fragments) against a rebuilt
// function linked at the same address -- `bytes` = its code (codeLen bytes) followed by the local data it references,
// relocated to that address. `scratch` is a private copy of d.image(): the bytes go in for the run and come back out.
// Compared per seed: outcome, the return value at the function's summary width, every call (target, and each argument
// the callee's summary reads), and every byte written outside the frame.
bool SemCheckRebuilt(Decompiler& d, Image& scratch, uint32_t rva, uint32_t origLen, const std::vector<uint8_t>& bytes, uint32_t codeLen,
                     const std::vector<uint32_t>& thunkOffs, const SemOptions& o, SemResult& res, std::string& err, const std::vector<uint32_t>* outJumps = nullptr);
// Is libunicorn loadable? (REVERSEME_UNICORN, the system library, or a venv under tools/.)
bool SemEmuAvailable(std::string& why);
void* SemUnicornLib(std::string& why);   // its dlopen handle (null with `why`), for code that runs its own emulator (behav/)
void* SemEmuSymbol(const char* name);   // a symbol of that library, null when there is none (src/strdec runs its own engine)
// In-image copies of memset / memcpy / memmove (a statically linked CRT's, `memset_18078932A`): VA -> the C name. The machine
// runs do them on the emulated memory as they do the imports of those names (behavecmp sets this from syms.tsv).
void SetSemMemBuiltins(const std::map<uint64_t, std::string>& m);
// Machine side: run the original bytes of fn (lifted, with liftRanges filled).
bool SemEmuRun(Decompiler& d, const Function& lifted, const SemWorld& W, const SemOptions& o, SemRun& out);
// dc side: interpret fn after out-of-SSA.
void SemInterpRun(Decompiler& d, const Function& fn, const SemWorld& W, const SemOptions& o, SemRun& out);
// The same, executing the structured AST (Struct.h) the C text is printed from: if/else, loops, break/continue, switch, goto.
struct Node;
void SemInterpRunAst(Decompiler& d, const Function& fn, const Node& root, const SemWorld& W, const SemOptions& o, SemRun& out);

} // namespace dc
