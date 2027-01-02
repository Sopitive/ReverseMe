#pragma once
// dc/Passes.h — analysis + transformation passes over the dc IR.
#include "dc/Ir.h"
#include <string>
#include <vector>

namespace dc {

struct DomInfo {
    std::vector<int> rpo;            // reverse post-order of live blocks
    std::vector<int> order;          // block -> index in rpo (-1 = unreachable)
    std::vector<int> idom;           // block -> immediate dominator (-1 entry / unreachable)
    std::vector<std::vector<int>> kids;
    std::vector<std::vector<int>> df;
    std::vector<int> in, out;        // block -> its place in a walk of the dominator tree, and the last place below it (-1 = unreachable)
    bool dominates(int a, int b) const {
        if (a < 0 || b < 0) return false;
        return a == b || (in[a] >= 0 && in[b] >= in[a] && in[b] <= out[a]);
    }
};
DomInfo ComputeDom(const Function& fn);
// Post-dominators with a virtual exit (index = fn.b.size()); ipdom[b] == size means "exit".
std::vector<int> ComputePostDom(const Function& fn, const std::vector<bool>* restrictTo = nullptr);

// Pre-SSA: copy statement-free flag branches into their predecessors (no flag phis).
void ThreadFlagBranches(Function& fn);
// Stack memory -> slot locations (for slots whose address never escapes).
void ConvertStackSlots(Function& fn);
// SSA construction (semi-pruned phis); afterwards Var nodes name SSA values.
void BuildSSA(Function& fn);

// Expression simplifier (algebra, flags -> comparisons, width cleanup). `fn` may be null.
EP Simplify(const EP& e);
class Image;
// Read-only data the simplifier may read constants from (set per analysis; thread-local).
void SetSimplifyImage(const Image* im);
bool IsTlsBlockPointer(const Function& fn, EP e);   // Opt.cpp: the value is the thread-local block pointer (a TLS access leftover)
const Image* SimplifyImage();
// per-run variant switches of printing-only rules (REVERSEME_DC_VARIANT, comma list): `no-<rule>` turns a default off, `<rule>` an optional one on
bool DcVariant(const char* name);
std::string DcVariantTag();   // the active switches joined ("" = defaults): names the summary cache
// A load from read-only image data (a constant: pure, freely propagated).
bool IsReadOnlyLoad(const EP& e);

struct UseInfo {
    std::vector<int> uses;                                // var -> number of uses
    std::vector<std::vector<std::pair<int, int>>> sites;  // var -> (block, stmt idx; -1 = terminator, -2-k = phi arg)
};
UseInfo ComputeUses(const Function& fn);

// Iterated simplify / propagate / dead-code elimination. Returns number of changes.
int Optimize(Function& fn);
// A lane-0 merge (`movss xmm1, xmm0`) whose kept lanes are an ENTRY register's: those lanes are undefined in the ABI,
// not a parameter -- read as one, every merge into an untouched register added a spurious xmm parameter. Run after SSA.
int UndefLiveInMerges(Function& fn);
void SimplifyAll(Function& fn);
int DeadCodeElim(Function& fn);

// SSA: return blocks made only of phis are copied into their predecessors.
// keepCallResults (compilable output): a return whose phi takes a CALL's result stays shared -- `return g(..)` in a branch
// is a tail call to MSVC (/O1 `jmp g`), where the original called g and fell into the shared epilogue
void DuplicateReturns(Function& fn, bool keepCallResults = false);
// SSA: MSVC's rotated loops (guard + bottom test of the same predicate) back to one top-tested header (Thread.cpp).
void UnrotateLoops(Function& fn);
// EhObjects.cpp: frame objects the C++ EH tables destroy, whose lifetime in the IR is simple -> fn.ehObjs, Stmt::ehDtor
class Decompiler;
void MarkEhObjects(Function& fn, Decompiler& d);
// EhObjects.cpp: the FuncInfo of a function's own unwind info, and the bytes between the entry rsp and its frame.
bool ReadFuncInfo(const Image& im, uint32_t rva, uint32_t& fi, int64_t& alloc, bool frameReg = false);
// ... its IP-to-state map in address order, each entry at the instruction the state starts with.
std::vector<std::pair<uint32_t, int>> ReadIpStates(const Image& im, uint32_t ipMap, uint32_t nIp);
// TryCatch.cpp. est = the frame the EH runtime hands to a catch block, relative to the entry rsp.
bool ReadTries(const Image& im, uint32_t rva, std::vector<TryRegion>& out, int64_t& est, std::string& why);
bool HasTries(const Image& im, uint32_t rva);   // a C++ FuncInfo with try blocks (whatever its frame)
std::vector<uint32_t> CatchFunclets(const Image& im, uint32_t rva);   // the catch blocks (separate functions) of a function's try blocks
bool SyncEh(const Image& im, uint32_t rva);            // its EH tables are /EHs ones: only a call can throw (FuncInfo EHFlags bit 0)
bool CallMayThrow(const Image& im, uint32_t site);     // can the call at `site` raise a C++ exception? (true unless shown otherwise)
bool InsertTries(Function& fn, std::string& why);
bool CatchBranch(const Term& t, int* tryId = nullptr, int* which = nullptr);   // the exception edge into catch block `which`
struct Node;
bool CheckTries(const Function& fn, const Node& root, std::string& why);
// What a function's C++ EH cleanup funclets read of its frame, per EH state: chain[s] = the entry-relative ranges [lo, hi) the
// funclets an exception in state s runs (s, its toState, ...) read (hi INT64_MAX: an object handed to a destructor, anything
// from lo up); ips = the IP-to-state map. Empty: no handler reads the frame (none, or /GS only).
struct EhFrame {
    std::vector<std::vector<std::pair<int64_t, int64_t>>> chain;
    std::vector<std::pair<uint32_t, int>> ips;
    uint64_t base = 0;
    bool readsAtCall(const Image& im, uint64_t va, int64_t x, int64_t w) const;   // an exception in the call at va reads [x, x+w)
};
// false: a handler whose frame reads are not followed (SEH, try/catch, a frame register, __CxxFrameHandler4)
bool EhFrameReads(const Image& im, uint32_t rva, EhFrame& out);
std::string FormatExpr(const Function& fn, const EP& e);   // IrPrint.cpp (traces)
// Sparse switches lowered to compare trees -> Switch terminators (SSA form).
void SwitchFromCompareTrees(Function& fn);

void PruneUnreachable(Function& fn);   // blocks nothing reaches any more are dead (SwitchTree.cpp)
// Phi elimination + coalescing into webs (VarInfo::web). Inserts copies where needed.
void OutOfSSA(Function& fn);
// After OutOfSSA (ZeroFold.cpp): a web whose every definition is `= 0` and whose every use is dominated by
// one of those defs is folded to the constant 0 (drops the dead decl + cast-noise the OutOfSSA copies left).
void FoldZeroWebs(Function& fn);
// Readable output with no TLS struct type: keep the TLS block pointer (gs:[58h]+index*8) as one shared local
// instead of rematerialising the whole load into every use (RematTlsBlock). Default false (rematerialise).
void SetTlsKeepBlockLocal(bool on);

// ---- calls / signatures (Calls.cpp) ---------------------------------------------
// What a caller needs to know about a callee. Produced by InferSignature on the
// callee's own analysis; consumed by ResolveCalls in every caller (the seed of
// bottom-up signature inference over the call graph).
bool IsNoReturnImportName(const std::string& n);   // Lift.cpp: an import that never returns (exit, throws, STL [[noreturn]] helpers)

struct Summary {
    bool known = false;
    uint32_t ctorVt = 0;             // Devirt.cpp: every return path leaves this vtable (rva) at [param0] (a constructor)
    uint32_t retVt = 0;              // Devirt.cpp: every return path returns a pointer to an object holding this vtable (a factory)
    std::vector<ParamInfo> params;   // positional slots 0..n-1 (rcx/xmm0, rdx/xmm1, ..., stack)
    uint8_t retSize = 0;             // 0 = void
    bool retFloat = false;
    uint8_t retHva = 0;              // __vectorcall HVA result: this many __m128 rows in xmm0.. (2..4; 0 = not one; retSize 16, retFloat)
    bool noReturn = false;
    bool retPtr = false;             // returns a pointer (PtrParams.cpp; printing only)
    bool retPair = false;            // returns a second word in rdx (Rust; RetUse.h ReturnsPair)
    bool variadic = false;           // `...` after params (va_start over the home slots)
    uint32_t clobbers = 0xFFFFFFFFu;  // volatile registers the callee may change (bit r = gpr r, 16+x = xmm x)
    std::string thunkName;           // pure `jmp [__imp_X]` thunk: the import X it forwards to, so callers
                                     // print `X(...)` (e.g. memset/memcpy) instead of the thunk's sub_ name
    std::string wrapName;            // a function that only hands its arguments on to memcpy/memmove/memset/memcmp, perhaps through a thunk and
                                     // with the byte count widened (`mov r8d, r8d; jmp memcpy`): that name, for the readable text only
    uint8_t wrapExt = 0;             // ... its byte count is taken as: 0 = whole, 1 = unsigned int, 2 = int
};
using SummaryFn = std::function<const Summary*(uint32_t rva)>;
// The variables something really needs: a call's candidate arguments (before ResolveCalls) do not count.
std::vector<char> RealUses(const Function& fn);
// Right after BuildSSA: classify each call's candidate argument values.
void ClassifyCallArgs(Function& fn);
// Turn every call statement into `dst = Call(target, args...)` using callee
// summaries (or a local-evidence heuristic when none is available).
void ResolveCalls(Function& fn, const SummaryFn& sum);
// Before ResolveCalls: `call [vt+k]` whose vtable is known in this function -> direct call (Devirt.cpp).
// Module-wide inputs of the closed-world techniques (VtFacts.h): proven facts to use, and a sink for the observations a sweep collects.
struct ModuleFacts; struct VtObs;
struct DevirtEnv { const ModuleFacts* facts = nullptr; std::vector<std::pair<uint32_t, VtObs>>* obs = nullptr; bool rewrite = true; /* false: decide and report, but leave the calls indirect */ };
int Devirtualize(Function& fn, const Image& im, const SummaryFn& sum = SummaryFn(), const DevirtEnv* env = nullptr);
// Devirtualisation level (`--devirt=`): 0 off, 1 local (default: only a vtable proven inside the function), 2 cha (also the
// CLOSED-WORLD techniques -- sole implementation over the RTTI class family, vtables propagated between functions -- rewrite
// the call). Annotations of candidates / sole implementations are printed at every level >= 1 (they never change the code).
void SetDevirtLevel(int level);
int DevirtLevel();
// After optimisation: the function's own parameters and return kind. Prunes
// the return registers that carry no value and records fn.params / retSize.
Summary InferSignature(Function& fn);
void RefineLaneParam(Function& fn, ParamInfo& p);
// After the final optimisation: mark fn.params[i].ptr for parameters used as pointers (PtrParams.cpp).
void InferPointerParams(Function& fn, const SummaryFn& sum);
// After InferPointerParams: ParamInfo::extent -- how many bytes from a pointer parameter the function (and its callees,
// by their summaries) can touch; 0 when it escapes, is indexed, or is passed where the extent is unknown.
void InferParamExtents(Function& fn, const SummaryFn& sum);
// ConvertStackSlots with callee summaries: a frame object whose address only goes to callee parameters with a known extent
// (InferParamExtents) is that big, not stretched to the next escaped address.
void ConvertStackSlots(Function& fn, const SummaryFn& sum, bool preserveHome = false);
std::string PtrElemName(int ptrKind);   // "_QWORD" ...
// base + index * scale (scale 1: a bare extended index): the pointer variable and the index; the scale
bool IndexedBase(const EP& e, EP& p, EP& i);
int IndexScale(const EP& e);
// Full summary of well-known float imports (sqrtf, atan2, ...); null otherwise.
const Summary* ImportSummary(const std::string& name);
// Arity of well-known imports (-1 = unknown).
int ImportArity(const std::string& name);
// ImportProtos.cpp: the Windows / UCRT / C++ runtime prototype table (return width, parameter classes).
struct ImportProto { char ret = 'l'; std::string params; bool variadic = false, noreturn = false; };
const ImportProto* LookupImportProto(const std::string& name);   // null: not in the table and no C++ name that says it (a leading __imp_ is ignored)
bool MangledProto(const std::string& name, ImportProto& out);    // MangledProto.cpp: from an MSVC-mangled name
void UseLinuxProtos();   // a Linux program is open: the names of SysvProtos.h count too
Summary ImportProtoSummary(const ImportProto& ip);
int ImportLetterSize(char c);
std::string ImportFloatParams(const std::string& name);   // "(void *a1, float a2)" for an import taking a float or double (without a prototype C widens a float), else empty
std::string ImportRetCType(const std::string& name);   // "int", "double", ...; empty: the declaration keeps __int64

// How a float variable's value is read: 4 / 8 = only through its low float / double lane
// (Low4/Low8, or shufps(v, v, 0) = a broadcast of lane 0), 0 = never read, -1 = as a vector.
// `web` maps a variable to its class (null = the variable itself).
int LowLaneRead(const EP& e, int v, const std::function<int(int)>& web = nullptr);
bool IsLane0Broadcast(const EP& e);   // _mm_shufps(x, x, 0)

// ---- cleanup (Cleanup.cpp) ---------------------------------------------------------
void RemoveCookie(Function& fn);   // /GS cookie store + check
void NarrowVars(Function& fn);     // variables only read through their low bytes shrink
bool NarrowExtVars(Function& fn);  // (true: something narrowed) a web of sign/zero-extended narrow values is a narrow variable (NarrowExt.cpp)
void NarrowSignMasks(Function& fn); // a packed sign/abs-mask xor/and whose result is only read in lane 0: `-x` / fabs
void UndefGarbageLiveIns(Function& fn, bool afterSig = false);   // entry values of non-argument registers -> Undef
void UndefCallClobbers(Function& fn);     // registers read after a call that clobbers them -> Undef
int DropDeadFrameStores(Function& fn, const Image& im, const EhFrame& eh);   // an address-taken frame slot's store every path overwrites before any read

// Expression visitors for statements/terminators.
void ForEachExpr(Stmt& s, const std::function<void(EP&)>& f);
void ForEachExpr(Term& t, const std::function<void(EP&)>& f);
std::vector<int> StmtDefs(const Stmt& s);

} // namespace dc
