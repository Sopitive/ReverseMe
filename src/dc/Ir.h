#pragma once
//
// dc/Ir.h — intermediate representation of the IR decompiler.
//
// Pipeline (see Dc.cpp):  decode -> lift (Lift.cpp) -> SSA + dataflow (Ssa.cpp)
//   -> calls/params/returns (Dc.cpp, callee summaries) -> structuring (Struct.cpp)
//   -> typing / naming / C emission (Emit.cpp)
//
// Expressions are immutable shared trees (rewrites build new nodes). Variables
// live in a per-function table; before SSA a Var node names a storage LOCATION,
// after SSA renaming it names one SSA VALUE (Function::vars index).
//
#include <algorithm>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <functional>

namespace dc {

enum class Op : uint8_t {
    // leaves
    Const, Var, Undef, Global, StackAddr, FConst,
    // memory
    Load,
    // integer arithmetic (size = result bytes)
    Add, Sub, Mul, UMulHi, SMulHi, UDiv, SDiv, URem, SRem,
    And, Or, Xor, Shl, Shr, Sar, Rol, Ror,
    Neg, Not, LNot,
    // comparisons (result size 1, boolean)
    Eq, Ne, Ult, Ule, Ugt, Uge, Slt, Sle, Sgt, Sge,
    LAnd, LOr, Ite,
    // width changes
    ZExt, SExt, Low, High8 /* bits 8..15 (ah) */, Concat /* hi:lo */,
    // floating point (size 4 = float, 8 = double)
    FAdd, FSub, FMul, FDiv, FNeg, FAbs, FSqrt, FMin, FMax,
    FEq, FNe, FLt, FLe, FGt, FGe, FUEq, FONe, FUnord, FOrd,
    IToF, UToF, FToI, FToIRound, FConv, Bitcast,
    // pseudo ops resolved by the simplifier
    Flags, CC,
    // calls / intrinsics
    Call, Intrin,
};

enum class FK : uint8_t {   // Flags kinds (what produced the flags)
    Cmp, Sub, Add, Test, Logic, Inc, Dec, Neg, Shift, FCmp, Bt, Unknown, Mul /* imul */, UMul /* mul */,
    Adc, Sbb,   // a[3] = the incoming flags (carry in)
    ZeroCount, PopCount,
    Blsr,       // blsr, blsmsk: CF = the source was zero
    PTest,      // r, a = byte masks of the two comparisons: all ones = ZF, CF
};

enum CondCode : uint8_t { CC_O, CC_NO, CC_B, CC_AE, CC_E, CC_NE, CC_BE, CC_A, CC_S, CC_NS, CC_P, CC_NP, CC_L, CC_GE, CC_LE, CC_G };

// Type hints carried on expressions/variables. Width is separate (size).
enum class Ty : uint8_t { Unk, Int, SInt, UInt, Bool, Ptr, Float, Vec, Char };

struct Expr;
using EP = std::shared_ptr<const Expr>;

struct Expr {
    Op op = Op::Const;
    uint8_t size = 8;          // result width in bytes (1,2,4,8,16)
    Ty ty = Ty::Unk;
    uint64_t k = 0;            // Const value / Global rva / StackAddr frame offset / CC code / FK kind / Var index
    double f = 0;              // FConst
    std::vector<EP> a;         // operands
    std::string name;          // Intrin / Call display name override
    uint64_t ip = 0;           // the instruction this node was lifted from (provenance: the live debugger highlights the part of a C line
                               // being executed); Call: the call site (annotations, devirtualisation). Never part of equality.
    bool inl = false;          // Call: stands for an inlined body (Inline.h, collapse mode): the semantic checker runs the callee in place
    uint8_t fregs = 0;         // Call: bit i = register argument i goes in xmm i (Calls.cpp), whatever the value's own C type
    bool guessed = false;      // Call: its arguments were guessed from the call site (no callee summary)
    uint8_t unread = 0;        // Call: bit i = the resolved callee never reads argument i (0..7; its summary's unread gaps)
};

// ---- construction helpers -------------------------------------------------------
EP Mk(Op op, uint8_t size, std::vector<EP> a, uint64_t k = 0);
// The instruction being lifted (0 outside the lifter): every node built meanwhile records it as its ip. A node built later
// (optimisation) takes the ip of its first operand that has one.
void SetLiftIp(uint64_t ip);
EP Cst(uint64_t v, uint8_t size);
EP VarE(int v, uint8_t size);
EP UndefE(uint8_t size);
EP GlobalE(uint32_t rva);                        // address of a global (size 8)
EP StackAddrE(int64_t off);                       // address of frame slot (size 8)
EP FCst(double v, uint8_t size);
EP IntrinE(const std::string& name, uint8_t size, std::vector<EP> a, Ty ty = Ty::Unk);
uint64_t MaskOf(uint8_t size);
int64_t SignExt(uint64_t v, uint8_t size);
bool IsConst(const EP& e, uint64_t* v = nullptr);
bool IsCmpOp(Op o);
bool IsFloatOp(Op o);
bool HasSideEffects(const EP& e);   // contains Call / volatile intrinsic
bool HasLoad(const EP& e);
bool ExprEq(const EP& x, const EP& y);
void ForEachVar(const EP& e, const std::function<void(int)>& f);
EP Subst(const EP& e, const std::function<EP(const EP&)>& f);   // bottom-up rewrite; f returns nullptr to keep

// ---- storage locations ---------------------------------------------------------------
enum class LocKind : uint8_t { Reg, Xmm, Flags, Stack, Tmp,
    // PowerPC (Xbox 360): distinct kinds so no x64 pass ever mistakes r1 for rcx (docs/PPC_DECOMPILER.md)
    PGpr /* r0..r31 (64-bit) */, PFpr /* f0..f31 */, PVr /* v0..v127 (VMX128) */, PCr /* one bit per location: 4*crN + lt/gt/eq/so */,
    PSpr /* 8 lr, 9 ctr, 0x100 xer.ca, 0x101 xer.ov, 0x102 xer.so */ };
struct Loc {
    LocKind kind = LocKind::Reg;
    int64_t idx = 0;           // reg number (0..15), xmm number, frame offset for Stack
    uint8_t size = 8;          // natural width (16 for xmm, slot width for Stack)
    bool operator<(const Loc& o) const { return kind != o.kind ? kind < o.kind : idx < o.idx; }
    bool operator==(const Loc& o) const { return kind == o.kind && idx == o.idx; }
};

// GPR numbering (canonical 64-bit)
enum Gpr { RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8, R9, R10, R11, R12, R13, R14, R15 };
const char* GprName(int r);

struct VarInfo {
    int loc = -1;              // index into Function::locs
    int version = -1;          // -1 = location placeholder (pre-SSA); 0 = live-in value; >0 = defined
    int defBlock = -1, defStmt = -1;   // stmt index within block (phi included); -1 for live-in
    uint8_t size = 8;
    Ty ty = Ty::Unk;
    int web = -1;              // after out-of-SSA: variable id
    int uses = 0;
};

// ---- statements ----------------------------------------------------------------------
// Provenance (the `func --linemap` surface): the addresses of the OTHER instructions whose values were folded into a statement /
// terminator by expression propagation. Sorted, unique, never read by any pass that decides what to print.
using Prov = std::vector<uint64_t>;
inline void ProvAdd(Prov& p, uint64_t ip) {
    if (!ip) return;
    auto it = std::lower_bound(p.begin(), p.end(), ip);
    if (it == p.end() || *it != ip) p.insert(it, ip);
}
inline void ProvMerge(Prov& p, const Prov& q) { for (uint64_t x : q) ProvAdd(p, x); }

enum class SK : uint8_t { Assign, Store, Call, Phi, Asm, Nop };

struct CallInfo {
    EP target;                 // Global(rva) for direct, any expr for indirect
    uint32_t targetRva = 0;    // direct target (0 = indirect)
    std::string importName;    // call [IAT]
    std::vector<EP> args;      // final argument expressions (after arity resolution)
    std::vector<EP> candArgs;  // candidate arg values: rcx,rdx,r8,r9, xmm0..3, stack slots...
    int retVar = -1;           // var receiving rax (or -1)
    int retXmm = -1;           // var receiving xmm0 (or -1)
    bool noReturn = false;
    bool tail = false;
    bool collapsed = false;    // a region of this function replaced by a call of its inlined template (Inline.h)
    int arityKnown = -1;       // resolved param count, -1 = unknown
    bool arityGuessed = false;
    uint32_t unreadMask = 0;   // argument positions (0..31) the resolved callee never reads (its summary's `unread` gaps)
    uint8_t retSize = 0;       // 0 = void
    bool retFloat = false;
    bool keptRax = false, keptXmm0 = false;   // the callee never writes rax / xmm0 (its clobber mask): the lifter copies the old value back after it
    int64_t spAtCall = 0;      // frame offset of rsp at the call (for stack arg slots)
    std::vector<char> candFresh; // per candArg: 0 stale (clobbered/unset), 1 live-in, 2 set by this function
    EP raxAtCall;              // indirect calls: rax at the call (the real target when the callee is the CFG
                               // dispatch stub `jmp rax`, resolved in ResolveCalls)
};

struct Stmt {
    int rowDst[3] = { -1, -1, -1 };   // a call of a __vectorcall HVA-returning function: the vars that get its rows 1..3 (results, not clobbers)
    uint8_t hvaRows = 0;              // ... and how many rows it returns (0 = not one)
    SK k = SK::Nop;
    int dst = -1;              // Assign/Phi/Call(ret) destination var
    EP addr;                   // Store address
    EP val;                    // Assign value / Store value
    uint8_t lowRaxWrite = 0;   // actual AL/AX destination width, before lowering to an RAX mask
    uint8_t size = 8;          // Store width
    std::vector<int> phi;      // Phi: var per predecessor (block preds order)
    std::shared_ptr<CallInfo> call;
    std::vector<int> defs;     // extra defs (call clobbers, asm outputs)
    std::vector<EP> uses;      // Asm: input exprs; Call: extra uses (candidate args pre-pruning)
    std::string text;          // Asm text / comment
    uint64_t ip = 0;
    Prov src;                  // instructions folded into this statement by propagation (provenance only)
    bool ehDtor = false;       // EhObjects.cpp: the explicit destructor call of a frame object printed as a C++ object (MSVC text drops it)
    int ehOpen = 0, ehClose = 0;   // EhObjects.cpp: 1 + the fn.ehObjs index of a SCOPED object this statement constructs / destroys
};

enum class TK : uint8_t { None, Jmp, Br, Ret, Switch, TailCall, IndirJmp, Unreachable };

struct Term {
    TK k = TK::None;
    EP cond;                   // Br: taken when cond true -> succ[0], else succ[1]
    EP retVal;                 // Ret: rax value at the return
    EP retXmm;                 // Ret: xmm0 value at the return
    EP retRows[3];             // Ret of a __vectorcall HVA result (LiftEnv::retRows): xmm1..xmm3 at the return (null: not lifted)
    EP idx;                    // Switch index (value compared to case values)
    std::vector<std::pair<std::vector<int64_t>, int>> cases;   // Switch: case values -> succ index
    int defaultSucc = -1;      // Switch: index into succs, -1 = none
    uint64_t raxIp = 0, xmm0Ip = 0;   // Ret: last write to rax / xmm0 inside the returning block (0 = earlier)
    uint64_t ip = 0;
    Prov src;                  // instructions folded into the condition / index / return value (provenance only)
};

struct Block {
    uint64_t start = 0, end = 0;   // address range (end exclusive)
    std::vector<Stmt> st;
    Term t;
    std::vector<int> succ, pred;
    bool dead = false;
    uint64_t tryMask = 0;          // TryCatch.cpp: bit t = inside the try block fn.tries[t]
};

// A C++ try block (TryCatch.cpp): its code by the IP-to-state map, and its catch blocks (separate functions in the image).
struct TryRegion {
    struct Catch { uint32_t funclet = 0, end = 0, type = 0 /* TypeDescriptor, 0 = `...` */, adj = 0; int64_t obj = 0; int block = -1; std::string decl = "..."; bool byValue = false; };
    int lo = 0, hi = 0;                                   // states
    std::vector<std::pair<uint32_t, uint32_t>> ranges;    // rva
    std::vector<Catch> catches;
    std::vector<std::pair<uint32_t, uint32_t>> after;     // code after the try statement whose calls the map still counts in: cl knew they do not throw
    bool has(uint32_t rva) const;
};

struct ParamInfo { int slot = 0; bool isFloat = false; uint8_t size = 8; int var = -1; Ty ty = Ty::Unk;
                   bool unread = false;   // a positional gap the function never reads (callers may leave it unset: LTCG)
                   uint8_t ptr = 0;       // used as a pointer to scalars (PtrParams.cpp): 1 _BYTE 2 _WORD 3 _DWORD 4 _QWORD 5 float 6 double 7 void; printing only
                   uint8_t hva = 0;       // a __vectorcall HVA (XMMATRIX): this many __m128 rows (2..4; 0 = not one) ...
                   uint8_t hvaReg = 0;    // ... in xmm<hvaReg>.. (the first xmm no positional float before it uses: XMMatrixInverse(p, M) = xmm0)
    // `size` is what the function reads (summaries, the equivalence oracle). The C parameter / argument is at least an int:
    // the callee may use only dl (a store into a char field), but every caller hands it the whole register
    // (`mov edx, [rcx]`), and a narrower prototype made the rebuilt caller pass `(char)x`.
    bool cNarrow = false;  // ... except where the callers themselves write only that many bits (`mov dl, 1`: CallersSetArgNarrow)
    uint16_t extent = 0;   // a pointer parameter: the function (and what it passes it to) reads / writes only [p, p + extent) (0 = unknown; PtrParams.cpp InferParamExtents)
    bool readOnly = false; // ... and only reads there (set with a known extent)
    uint8_t cw() const { return !isFloat && size < 4 && !cNarrow ? 4 : size; }
};

// One indirect call site and what Devirt.cpp could prove about it (also the rows of the `devirt` verb).
enum VStatus : uint8_t { VS_UNKNOWN = 0, VS_EXACT = 1 /* one target proven */, VS_SOLE = 2 /* CHA: one implementation in the class family */,
                         VS_CANDS = 3 /* CHA: a small set */, VS_TABLE = 4 /* constant function-pointer cell / table */ };
enum VOrigin : uint8_t { VO_OTHER = 0, VO_THIS, VO_PARAM, VO_THISFIELD, VO_FIELD, VO_GLOBALPTR, VO_GLOBALOBJ, VO_FRAME, VO_CALLRET, VO_PHI, VO_GUARD, VO_FNPTR };
enum VHow : uint8_t { VH_NONE = 0, VH_LOCAL_VT = 1 /* vtable known in the function */, VH_RTTI_CELL = 2 /* call [slot of an RTTI vtable] */, VH_CHA_THIS = 3 /* class family of the receiver */,
                 VH_SUMMARY = 4 /* constructor / factory summary */, VH_CALLER_AGREE = 5 /* every caller passes the same vtable */, VH_GLOBAL = 6 /* global singleton */, VH_TABLE = 7 /* constant function-pointer cell / table */ };
struct VSite {
    uint64_t ip = 0;
    int slot = -1;                 // vtable slot (offset / 8); -1 = not a vtable call
    uint8_t status = VS_UNKNOWN, origin = VO_OTHER;
    uint8_t how = 0;               // which technique decided it (Devirt.cpp VH_*)
    uint32_t vt = 0;               // the vtable proven / the class's primary vtable (CHA) / the table (VH_TABLE); 0 = none
    uint32_t target = 0;           // VS_EXACT / VS_SOLE / VS_TABLE: the function rva
    bool rewritten = false;        // the call was turned into a direct call
    bool guard = false;            // reached through the CFG dispatch stub (the target is the value in rax)
    std::string cls;               // static class (RTTI display name) when known
    std::string why;               // unresolved: the first thing that stopped the analysis ("this-class-unknown", ...)
    std::vector<uint32_t> cands;   // VS_CANDS / VS_SOLE: distinct implementations
};

struct Function {
    uint32_t rva = 0;
    uint64_t base = 0;
    std::string name;
    std::vector<Block> b;
    int entry = 0;                       // entry block index
    std::vector<Loc> locs;
    std::vector<VarInfo> vars;
    std::map<Loc, int> locIndex;
    std::set<int> floatHints;            // stack-slot variables a call passes in a float argument position (a float parameter read once: `movss xmm1, [rsp+0E8h]; call`)
    std::set<int64_t> escapedSlots;      // frame offsets whose address escapes
    std::vector<std::pair<int64_t, int64_t>> escapedRanges;
    int64_t frameSize = 0;
    std::vector<ParamInfo> params;       // resolved params in order
    bool retDirectRead = false;   // RetUse.h directRead: a direct caller's code reads rax after the call -- the result exists
    bool retIntUnread = false, retFltUnread = false;   // RetUse.h: no caller reads rax / xmm0 (a void return)
    bool retIntNarrow = false;                         // RetUse.h: every caller reads eax at most (an int return)
    const struct Summary* importSig = nullptr;          // a pure `jmp [__imp_X]` thunk to an import with a known prototype (ImportSummary): its parameters
    bool retPair = false;                              // RetUse.h ReturnsPair: the result is rax and rdx (Rust); each return is `__results(a, b)`
    int retHvaRows = 0;                                // RetUse.h HvaRowsRead: callers read xmm0..xmm(n-1) as the result (n = 2..4)
    uint8_t retHva = 0;                                // InferSignature: the return is an HVA of this many rows (0 = not one)
    int hvaParam = -1;                                 // InferSignature: the slot of a __vectorcall HVA parameter (-1 = none)
    int hvaReg = 0;                                    // ... its rows start at xmm<hvaReg>
    std::map<int, int> hvaRowVar;                      // its rows: live-in xmm var -> row (0 = the parameter's own var)
    bool computedRet = false;    // InferSignature: rax at a return is computed here only to be returned (a void source would not compute it)
    bool retIntByCallers = false;    // RetUse.h onlyIntAtOnce: rax is the result, whatever the body left in xmm0
    bool retFltAtOnce = false;       // RetUse.h fltAtOnce: xmm0 is the result, also where it looks like a copy temporary
    bool retFloatByCallers = false;                    // RetUse.h: callers read xmm0 but never rax -> the return is a float (int/float tiebreak, even in readable mode; never voids an int return)
    uint8_t retSize = 0; bool retFloat = false; Ty retTy = Ty::Unk;
    bool noReturn = false;
    std::set<int> topTested;             // UnrotateLoops: headers of loops the original compiled from a top-tested `for (;;)` (printed so)
    struct EhObj { int64_t off; uint32_t dtor; std::string body; bool scoped = false; uint64_t ctorIp = 0, dtorIp = 0; std::vector<uint64_t> siteIps; };   // body: the destructor's own statement over `this` when /Ob1 inlined it (else D is called)
    std::vector<TryRegion> tries;        // TryCatch.cpp: its C++ try blocks (compilable output)
    std::string tryWhy;                  // ... why they are not in the C
    std::set<uint64_t> quiet;                              // with tries: the calls that cannot throw (either side of a try block's edge is the same to them)
    std::vector<std::pair<int64_t, int64_t>> trySlots;   // frame bytes written in a try block and read outside it
    std::vector<EhObj> ehObjs;           // EhObjects.cpp: frame objects with a destructor (C++ EH tables), printed as C++ objects
    int64_t ehUnwindHelp = INT64_MIN;    // EhObjects.cpp: the FuncInfo unwind-help slot (`mov [rsp+X], -2`; MSVC writes its own for C++ objects)
    bool foldTailReturn = false;         // printing: a user-declared void return (EmitSig.cpp UserVoidFix) -> `if (c) return; REST` prints as `if (!c) { REST }`
    std::set<int> foldedBlocks;          // printing: return blocks folded away by FoldTailReturn
    bool retPtr = false;                 // the returned value is a pointer (PtrParams.cpp); printing only
    bool variadic = false;
    int64_t vaHome = 0;                  // variadic: frame offset of the first variadic home slot (va_start's area)
    uint32_t clobberMask = 0xFFFFFFFFu;  // registers written (bit r = gpr r, bit 16+x = xmm x)
    std::vector<std::string> warnings;
    std::vector<std::string> notes;
    std::vector<std::string> patches;    // what a patch changed in it (Detour.h), printed as comments
    size_t ninsns = 0;                   // instructions lifted into live blocks
    size_t ndecoded = 0;                 // instructions decoded
    bool noSaves = false;   // the convention has no callee-saved registers but the frame pointer (Go): a store of another unwritten register is no save
    bool sysv = false;      // System V convention (SysvAbi.h): RSI and RDI are arguments, no xmm register is saved
    uint32_t extentEnd = 0;
    // Lift facts for the semantic checker (Sem.cpp): the decoded instruction
    // ranges of the live blocks and the call sites the lifter treats as noreturn.
    std::vector<std::pair<uint64_t, uint64_t>> liftRanges;
    bool wantSp = false;                 // Lift: fill spAt
    std::map<uint64_t, int64_t> spAt;    // instruction -> rsp before it, relative to rsp at entry
    std::set<uint64_t> repAt;           // (with wantSp) the repeated string instructions
    std::set<uint64_t> noRetCallSites;
    std::set<uint64_t> ownCalls;         // calls of added code that is part of this function (Detour.h)
    // Devirtualised call sites (Devirt.cpp): call ip -> "Class::vfN" ("" when the vtable has no RTTI)
    std::map<uint64_t, std::string> devirt;
    uint32_t ctorVt = 0, retVt = 0;      // Devirt.cpp: vtable left at [param0] / of the returned object on every return path
    std::vector<VSite> vsites;           // every indirect call site seen by Devirt.cpp, with its resolution status

    int locOf(const Loc& l) {
        auto it = locIndex.find(l); if (it != locIndex.end()) return it->second;
        int i = (int)locs.size(); locs.push_back(l); locIndex[l] = i; return i;
    }
    int newVar(int loc, int version, uint8_t size) {
        VarInfo v; v.loc = loc; v.version = version; v.size = size; vars.push_back(v); return (int)vars.size() - 1;
    }
};

} // namespace dc
