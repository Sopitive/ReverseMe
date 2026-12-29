#pragma once
// dc/Sweep.h -- `probe`: automatic input exploration and fault discovery for one function.
//
// Builds many candidate inputs, runs each against the function's own machine code in the existing
// Unicorn world (dc/Sem.h, via dcbridge::Emulate with strict memory), and reports the inputs that make
// the function misbehave: out-of-range reads/writes, null/small-pointer dereferences, non-canonical
// pointers, wild control flow, and hangs. An input is kept when it reaches an instruction no earlier
// input reached, so the search follows what the function actually executes. For each distinct defect
// the deliverable is a small, reproducible case plus a one-line replay command.
//
// This module is pure algorithm + case I/O: no CLI, no globals, no I/O outside ProbeOptions::outDir.
// It depends only on dc/Bridge.h (the emulator bridge); it does NOT include dc/Sem.h. See docs/PROBE.md.
#include <cstdint>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace probe {

// One argument's declared model (the `--args` grammar, section 3 of docs/PROBE.md).
enum class Kind : uint8_t { Int, U32, Buf, Str, Ptr, Same, Len };
struct ArgSpec {
    Kind kind = Kind::Int;
    uint32_t len = 0;        // Buf / Str: declared byte length
    int ref = -1;            // Same / Len: the argument index (0..3) this one mirrors
    bool present = false;    // false: this slot is unused (fewer than 4 arguments)
};

// One argument's concrete value in a case.
struct Arg {
    Kind kind = Kind::Int;
    uint64_t value = 0;                 // Int / U32 / Ptr / Same / Len (the register value)
    std::vector<uint8_t> bytes;         // Buf / Str content
};

// A "chase" buffer: a child buffer the probe allocates when it learns that the 8 bytes at `off` of some parent
// buffer are dereferenced as a pointer. The parent's field is patched to this buffer's VA, so following the
// pointer reaches further into the function. parent: 0..3 = argument buffer i; >=4 = chase[parent-4] (a chain).
struct ChaseBuf {
    int parent = 0;
    uint32_t off = 0;                   // byte offset of the pointer field within the parent buffer
    uint32_t len = 0;                   // this child buffer's declared length
    std::vector<uint8_t> bytes;         // its content (seeded / mutated like any buffer)
};

// One case: a seed, four argument values, the placement bit (even/odd buffer alignment), and any chase buffers.
struct Input {
    uint64_t seed = 1;
    Arg arg[4];
    bool highPlace = false;             // false: buffer at run start (catches buf[-1]); true: at run end (catches buf[N])
    std::vector<ChaseBuf> chase;        // pointer-field children, in schema order (see ProbeOptions::chaseFields)
    // per-argument EFFECTIVE buffer length: how many bytes are actually mapped for a Buf/Str argument (the guard sits
    // right after it). UINT32_MAX = "use the declared capacity args[i].len"; the shrinker lowers it to find the
    // smallest buffer that still reproduces. Buffer CONTENT (arg[i].bytes) keeps the declared capacity for transforms.
    uint32_t argLen[4] = { 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu };
};

struct CallFact {
    uint64_t ip = 0, target = 0, base = 0;
    int64_t slotOff = 0;
    bool tail = false;
    std::string imp, baseReg;
    uint64_t a[4] = {};
};

// How a run ended, classified without parsing prose.
struct Outcome {
    std::string kind;                   // "oob.read", "null.write", "exec", "pointer", "div0", "hang", "foreign.write", "unsupported", "" (clean)
    std::string region;                 // "null", "image", "stack", "teb", "arg0".."arg3", "register", "unmapped", "-"
    std::string addressRegion;          // the raw address-based region, kept when provenance overrode it (e.g. a seeded register landed in a guard)
    std::string signature;              // dedup key: kind:name(ip):region (+ rounded addr for exec/pointer/foreign.write)
    std::vector<CallFact> calls;        // every call the run made (target/args), including stubbed indirect calls
    uint64_t faultAddr = 0, ip = 0, steps = 0;
    bool nullPage = false;
    std::set<uint64_t> pcs;             // instructions this case executed (novelty signal)
    // what the faulting instruction was doing (see FaultFacts)
    uint32_t size = 0; bool write = false;
    std::string insn, baseReg; uint64_t base = 0;
    // source operand / copy operands, and whether a write covered a return or cookie slot
    bool valueKnown = false; uint64_t value = 0; std::string valueReg;
    bool copy = false; std::string copyName;
    uint64_t copyDst = 0, copySrc = 0, copyLen = 0;
    bool returnSlot = false, cookieSlot = false, cookieProtected = false;
    std::string primitive;              // read / write / copy / exec / null / hang
    std::vector<uint64_t> chain;        // call-site VAs from the probed function down to the fault (call-following)
    std::vector<uint64_t> chainTo;      // each of those calls' target VA
    std::string why;                    // the emulator's one-line reason
};

// A retained finding: the representative (shrunk) case for one signature.
struct Finding {
    std::string signature, kind, region, addressRegion, repro, module;
    uint32_t rva = 0;
    uint64_t faultAddr = 0, ip = 0, steps = 0, seed = 0;
    bool nullPage = false;
    int hits = 1, caseNo = 0;
    Input input;
    int shrinkBefore = 0, shrinkAfter = 0;   // buffer bytes before / after shrinking
    // the facts of the (shrunk) case's fault, and what they mean
    uint32_t size = 0; bool write = false;
    std::string insn, baseReg; uint64_t base = 0;
    // source / copy facts and their input provenance
    bool valueKnown = false; uint64_t value = 0; std::string valueReg;
    bool copy = false; std::string copyName;
    uint64_t copyDst = 0, copySrc = 0, copyLen = 0;
    std::string dstOrigin, srcOrigin, lenOrigin, valueOrigin, offsetOrigin, targetOrigin, via;
    bool controlledDst = false, controlledSrc = false, controlledLen = false, controlledValue = false, controlledTarget = false;
    bool returnSlot = false, cookieSlot = false, cookieProtected = false, fullOverwrite = false;
    bool cookieBypass = false;          // control flow through a call/pointer target, not the return/cookie slot
    bool seedDependent = false;         // the faulting pointer came from an unmodelled seeded register / computed value
    int fieldParent = -1;               // input buffer holding the controlled target value: 0..3 = argument, 4+c = chase
    uint32_t fieldOff = 0, fieldWidth = 0;
    int64_t slotOff = 0;                // vtable: the call's [base+slot] displacement
    std::string primitive;              // read / write / copy / exec / null / hang
    int rank = 0;                       // primitive rank for --batch ordering
    std::vector<uint64_t> chain, chainTo;
    std::string why;                    // the emulator's one-line reason
    std::string origin;                 // where the bad pointer came from: "rcx+0x10 (input bytes)" or ""
    std::string explain;                // a plain-English sentence: what happened and what it usually means
};

struct ProbeOptions {
    std::string module, pePath, outDir;
    uint64_t base = 0;
    uint32_t rva = 0;
    std::string fnName;                 // display name for the report header
    std::string moduleSha;              // first 16 hex of the module's sha256 (stored in each case for replay warnings)
    ArgSpec args[4];
    std::vector<std::pair<uint64_t, std::vector<uint8_t>>> fixedMem;   // --mem (same every case)
    std::vector<std::pair<int, uint64_t>> fixedReg;                    // --reg (dc gpr index -> value, same every case)
    uint64_t seed = 1, maxSteps = 200000, maxMs = 0;
    int cases = 2000, shrinkRounds = 3, maxCorpus = 4096;
    std::vector<std::string> corpusDirs; // --corpus DIR (repeatable): load *.json cases and *.bin buffers as extra seeds
    bool resume = false;                 // --resume: also seed from case-*.json already in outDir
    bool strictMem = true;
    bool followCalls = true;            // execute direct in-image callees under strict memory (catches faults inside helpers)
    bool followIndirect = false;        // poc: also follow in-image indirect calls (pivot/gadget chains)
    int followDepth = 3;                // nested call levels to follow
    bool chase = true;                  // when a pointer field of an input buffer is dereferenced, point it at a fresh
                                        // child buffer and keep searching, so a pointer-chasing parser is reached (not
                                        // stopped at the first "*(struct+off) is garbage")
    int chaseDepth = 3;                 // how many pointer hops to follow (field -> child -> field -> child ...)
    int maxChase = 16;                  // cap on distinct pointer fields learned (keeps the mapped set bounded)
    uint32_t chaseLen = 256;            // each learned child buffer's length
    // rip -> display name of the faulting instruction (supplied by the verb; read-only)
    std::function<std::string(uint64_t)> nameAt;
    // run one case: returns the emulator outcome for `in`. The verb wires this to dcbridge::Emulate so this
    // module stays free of dc/Sem.h. `err` non-empty means the function could not be analysed / no Unicorn.
    std::function<bool(const Input& in, Outcome& out, std::string& err)> runOne;
    // called once per SEARCH case (not during the seed table's re-runs or shrinking), in order, for --json
    // streaming. Optional.
    std::function<void(int caseNo, const Input& in, const Outcome& oc)> onCase;
};

struct ProbeResult {
    int cases = 0, retained = 0, newInsns = 0, unsupported = 0, corpusSeeds = 0;
    std::vector<Finding> findings;      // one per distinct signature, in discovery order
    std::string err;                    // non-empty: the run could not start
};

// Buffer placement (strict memory): each argument's buffer gets its own mapped run far from the others,
// with an unmapped 64 KiB guard on each side. These are shared by the verb (building EmuIn) and the
// classifier (attributing a faulting address to argN), so they live here.
uint64_t ArgRunStart(int argIdx);              // base VA of argument argIdx's buffer run
uint64_t ArgRunLen(uint32_t declaredLen);      // the run length (declared length rounded up to a granule)
uint64_t BufferVA(int argIdx, uint32_t declaredLen, bool highPlace);   // where the buffer sits within its run
// The effective (mapped) length of a Buf/Str argument: in.argLen[i] when set, else the declared capacity.
uint32_t EffLen(const Input& in, const ArgSpec args[4], int argIdx);
// The region a faulting address falls in, given the argument models (for the signature / report).
std::string RegionOf(uint64_t addr, uint64_t imageBase, uint64_t imageSize, const ArgSpec args[4]);

// Build the per-case strict ranges (the mapped buffer runs) and argument register/memory for `in`.
// The verb calls this to fill a dcbridge::EmuIn. Returned via callbacks to avoid including Bridge.h here.
struct Placement {
    std::vector<std::pair<int, uint64_t>> regs;                       // dc gpr index -> value
    std::vector<std::pair<uint64_t, std::vector<uint8_t>>> mem;       // VA -> bytes
    std::vector<std::pair<uint64_t, uint64_t>> ranges;                // strict buffer runs [lo, hi)
};
Placement Place(const Input& in, const ArgSpec args[4]);

// Load the --corpus / --resume seed cases for `opt` (sorted, deterministic). Exposed so `--dry-run` can count them.
std::vector<Input> LoadCorpus(const ProbeOptions& opt);

// The search. Writes run.json / manifest.jsonl / case-NNNN.json under opt.outDir (created if absent).
ProbeResult Run(const ProbeOptions& opt);

// Classify one emulator outcome into kind/region/signature. `in` is the case that produced it, so an argN
// region can be confirmed by provenance (the faulting pointer really came from that argument) rather than
// only by where the address happened to land. Exposed for --selftest.
void Classify(Outcome& oc, const ProbeOptions& opt, const Input& in,
              const std::vector<std::pair<uint64_t, std::vector<uint8_t>>>& writesOutsideFrame,
              const std::string& why, uint64_t endKind);

// Where a bad pointer came from: the qword/dword of the case's input that equals `value`, e.g.
// "the 8 bytes at rcx+0x10 (input buffer)", or "" when it isn't input data. Exposed for --selftest.
std::string OriginOf(uint64_t value, const Input& in, const ArgSpec args[4]);
// The same exact-field scan, but for small values too (an offset or length is meaningful even when it is 0..0xFFFF).
std::string OffsetOrigin(uint64_t value, const Input& in, const ArgSpec args[4]);
// A plain-English sentence for a finding: what the instruction did, why that is wrong, what it usually means.
std::string Explain(const Finding& f, const ProbeOptions& opt);
// A small ordering key for --batch: a write/exec with an input-derived operand ranks above an OOB, a null, or a hang.
int RankOf(const Finding& f);

// A pointer field: the 8 bytes at `off` of a buffer, `parent` being 0..3 (argument buffer) or 4+c (chase[c]).
struct Field { int parent = 0; uint32_t off = 0; bool operator==(const Field& o) const { return parent == o.parent && off == o.off; } };
// If `value` equals an 8-byte, pointer-aligned field of one of `in`'s buffers (argument or chase), return it and
// set `found`; this is how the probe learns which field was dereferenced as a pointer. Exposed for --selftest.
Field TraceField(uint64_t value, const Input& in, const ArgSpec args[4], bool& found);
// Exact-field coordinates for a controlled value: parent (0..3 argument, 4+c chase), byte offset and width.
struct FieldLoc { int parent = -1; uint32_t off = 0, width = 0; };
bool LocateField(uint64_t value, const Input& in, const ArgSpec args[4], FieldLoc& out);
// Base VA of chase buffer `i`'s run (its own guarded run, clear of the argument runs).
uint64_t ChaseRunStart(int i);

// The fixed, ordered seed table (section 5). Deterministic from opt.seed and the argument model.
std::vector<Input> SeedTable(const ProbeOptions& opt);

// The run configuration stored with each case, so replay reproduces it under the same options (not the defaults).
struct CaseConfig {
    bool present = false;               // false: an old case file with no options block -> callers keep their defaults
    uint64_t maxSteps = 200000;
    bool strictMem = true, followCalls = true, chase = true;
    int followDepth = 3, chaseDepth = 3;
    std::vector<std::pair<int, uint64_t>> fixedReg;                    // --reg (dc gpr index -> value)
    std::vector<std::pair<uint64_t, std::vector<uint8_t>>> fixedMem;   // --mem (VA -> bytes)
    std::string moduleSha;              // the module hash at store time (replay warns, does not fail, on a mismatch)
};

// Case JSON (case-NNNN.json): serialise / parse. Used by the verb for store, list and replay.
std::string DumpCase(const Finding& f, const ArgSpec args[4], const ProbeOptions& opt);
bool ParseCase(const std::string& json, Input& in, ArgSpec args[4], std::string& signature, std::string& err);
// Parse the stored `options` block (P0.1). Returns true and sets cfg.present when present; false leaves cfg at defaults.
bool ParseCaseConfig(const std::string& json, CaseConfig& cfg);

// --selftest: generator determinism, transform validity, classifier, shrinker. Returns true when all pass;
// `report` collects one line per check.
bool SelfTest(std::string& report);

} // namespace probe
