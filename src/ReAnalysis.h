#pragma once
//
// ReAnalysis.h — in-process bridge to the ReverseMe_Analysis static library.
//
// The GUI calls the analysis engine DIRECTLY (no CLI / no child processes).
// These declarations were recovered from ReverseMe.pdb (the analysis library's
// source was lost); the struct layouts and function signatures match the linked
// ReverseMe_Analysis.lib exactly, so the C++ mangled names resolve at link time
// and the ABI (std::string / std::vector members at the recovered offsets) is
// binary-compatible.
//
// Link inputs (per build config, CRT must match):
//   Debug   -> x64\Debug\ReverseMe_Analysis.lib   + capstone.lib   (/MDd)
//   Release -> x64\Release\ReverseMe_Analysis.lib + capstone.lib   (/MD)
//
#include <cstdint>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <utility>

namespace NativeAnalyze {

struct FunctionEntry {                 // .pdata-derived function
    unsigned int beginRva;             // +0x00
    unsigned int endRva;               // +0x04
    unsigned int unwindRva;            // +0x08
    std::string  name;                 // +0x10  (project/PDB/MAP label, else "")
};

// A piece of a function that is not its main body (BENCHMARK R10 leftovers): an SEH
// __except filter/handler funclet, or code reached only by conditional jumps out of
// the owner. It is not a function of its own; FindContainingFunction maps it to owner.
struct ChunkEntry {
    unsigned int beginRva, endRva, ownerRva;
    unsigned int kind;                 // nadisc::DF_* provenance (DF_SEH for funclets)
};

struct ImportEntry {
    std::string    fromDll;            // +0x00
    std::string    apiName;            // +0x20
    unsigned short hint;               // +0x40
    unsigned int   iatRva;             // +0x44
    bool           byOrdinal;          // +0x48
    unsigned short ordinal;            // +0x4A
};

struct ExportEntry {
    unsigned int   rva;                // +0x00
    unsigned short ordinal;            // +0x04
    std::string    name;               // +0x08
    bool           isForwarder;        // +0x28
    std::string    forwarderTarget;    // +0x30
};

struct StringEntry {
    unsigned int rva;                  // +0x00
    std::string  value;                // +0x08
    bool         wide;                 // +0x28
};

struct MiddlewareHit {
    std::string name;                  // +0x00
    std::string evidence;              // +0x20
};

struct Report {
    std::string                path;            // +0x00
    uint64_t                   imageBase;       // +0x20
    bool                       is64;            // +0x28
    unsigned int               sizeOfImage;     // +0x2C
    unsigned short             machine;         // +0x30
    std::vector<FunctionEntry> functions;       // +0x38
    std::vector<ExportEntry>   exports_;        // +0x50
    std::vector<ImportEntry>   imports;         // +0x68
    std::vector<StringEntry>   strings;         // +0x80
    std::vector<MiddlewareHit> middleware;      // +0x98
    unsigned int               textRvaStart;    // +0xB0
    unsigned int               textRvaEnd;      // +0xB4
    std::vector<ChunkEntry>    chunks;          // (Linux build only; after the recovered layout)
};

// ---- on-demand analysis results (one struct per "analysis option") ----------

struct StringXref {                    // a code site that references an address
    unsigned int stringRva;            // +0x00  referenced target (string/data) RVA
    unsigned int referenceRva;         // +0x04  the instruction that references it
};

struct CalleeSite {                    // a direct CALL inside a function
    unsigned int callSiteRva;          // +0x00  the CALL instruction
    unsigned int calleeRva;            // +0x04  the function being called
};

struct VtableHit {                     // a discovered vtable
    unsigned int             rva;          // +0x00  vtable address
    unsigned int             slotCount;    // +0x04  number of method slots
    std::string              typeName;     // +0x08  RTTI type name ("" if none)
    std::vector<std::string> baseClasses;  // +0x28  RTTI base-class names
    unsigned int             colRva;       // +0x40  COL (RTTI) RVA, 0 if none
};

struct FieldAccess {                   // a struct field inferred from accesses
    unsigned int displacement;         // +0x00  byte offset into the struct
    unsigned int maxSize;              // +0x04  widest access seen (1/2/4/8)
    unsigned int readCount;            // +0x08
    unsigned int writeCount;           // +0x0C
    unsigned int leaCount;             // +0x10
};

// Full static analysis of a PE on disk: functions (named), imports, exports,
// strings, middleware. Returns false + err on failure. (in-process)
bool Analyze(const std::string& peName, Report& out, std::string& err);

// Resolve the function range containing an RVA. (in-process)
// Chunks and contiguous continuations of functions (R10 leftovers), sorted by beginRva:
// the shared function model's non-entry pieces, for dc and every verb.
bool FunctionChunks(const std::string& peName, std::vector<ChunkEntry>& out, std::string& err);
// Standalone SEH __except filter/handler funclets and their scope-table owner (R10).
// Each pair is {funcletBeginRva, ownerBeginRva}, sorted by funclet begin; cached per module.
// Unlike chunks, these ARE their own addressable functions (Ghidra-style) -- the owner link
// is kept only so `funcs`/`entry` can annotate them "[seh-filter of <owner>]".
bool SehFunclets(const std::string& peName, std::vector<std::pair<unsigned int, unsigned int>>& out, std::string& err);
bool FindContainingFunction(const std::string& peName, unsigned int rva,
                            unsigned int& outStart, unsigned int& outEnd,
                            std::string& err);

// Code sites that reference targetRva (xrefs-to). out = reference RVAs.
bool FindXrefsTo(const std::string& peName, unsigned int targetRva,
                 std::vector<unsigned int>& out, std::string& err);

// Code sites that reference the data/string at dataRva (Ghidra-style "xrefs
// to this string"). out[i].referenceRva = the instruction that references it.
bool FindDataXrefs(const std::string& peName, unsigned int dataRva,
                   std::vector<StringXref>& out, std::string& err);

// Direct callees of the function [fnStartRva, fnEndRva).
bool FindDirectCalleesOf(const std::string& peName,
                         unsigned int fnStartRva, unsigned int fnEndRva,
                         std::vector<CalleeSite>& out, std::string& err);

// Discover vtables (RTTI-aware). minSlots filters tiny tables.
bool FindVtables(const std::string& peName, unsigned int minSlots,
                 std::vector<VtableHit>& out, std::string& err);

// Recover a struct layout from accesses through baseReg in [fnStart, fnEnd).
bool RecoverStructAt(const std::string& peName,
                     unsigned int fnStartRva, unsigned int fnEndRva,
                     unsigned int baseReg,
                     std::vector<FieldAccess>& out, std::string& err);

// ---- whole-binary call graph (recovered from PDB; layouts byte-exact) --------
struct CallEdge {                  // a single caller->callee edge
    unsigned int callerRva;        // +0x00
    unsigned int callSiteRva;      // +0x04
    unsigned int calleeRva;        // +0x08
};
struct CallGraph {
    std::vector<CallEdge>                              edges;     // +0x00
    std::map<unsigned int, std::vector<uint64_t>>      outEdges;  // +0x18  func -> callees
    std::map<unsigned int, std::vector<uint64_t>>      inEdges;   // +0x28  func -> callers
};
bool BuildCallGraph(const std::string& peName, CallGraph& out, std::string& err);

// ---- reference tracing (backward/forward data+call chains) -------------------
struct TraceNode {
    unsigned int rva;              // +0x00
    bool         isData;           // +0x04
    int          depth;            // +0x08
    std::string  fnName;           // +0x10
    unsigned int fnRva;            // +0x30
};
struct TraceEdge {
    unsigned int fromRva;          // +0x00
    unsigned int toRva;            // +0x04
    const char*  kind;             // +0x08
};
bool TraceRefs(const std::string& peName, unsigned int startRva, bool followData,
               int maxDepth, int maxNodes,
               std::vector<TraceNode>& nodesOut, std::vector<TraceEdge>& edgesOut,
               std::string& err);

// ---- per-function content hashing (relocation-robust, for version diffing) ---
// `hash` is exact (changes with any byte incl. relocated operands);
// `maskedHash` neutralises relocated/branch operands so the SAME source function
// hashes identically across recompiles (the cross-version identity signal);
// `mnemonicHash` hashes only the mnemonic stream (matches same-structure code
// whose constants/operands changed — i.e. a *modified* function).
struct FnHashEntry {                   // layout from PDB (NativeAnalyze::FnHashEntry, sizeof 0x20)
    unsigned int beginRva;             // +0x00
    unsigned int size;                 // +0x04
    uint64_t     hash;                 // +0x08  exact content hash
    uint64_t     mnemonicHash;         // +0x10  mnemonic-stream hash
    uint64_t     maskedHash;           // +0x18  operand-masked hash
};
bool HashAllFunctions(const std::string& peName, std::vector<FnHashEntry>& out, std::string& err);

} // namespace NativeAnalyze

// ---- control-flow graph construction (NativeCFG.obj in the lib) --------------
namespace NativeCFG {
struct InsnInfo {                  // one decoded instruction (caller-supplied)
    uint64_t     addr;             // +0x00
    unsigned int size;             // +0x08
    bool         isCondBranch;     // +0x0C
    bool         isUncondBranch;   // +0x0D
    bool         isReturn;         // +0x0E
    bool         isCall;           // +0x0F
    bool         isIndirectExit;   // +0x10
    uint64_t     branchTarget;     // +0x18
    std::vector<uint64_t> extraTargets;  // +0x20
};
struct BB {                        // a basic block
    uint64_t     entry;            // +0x00
    uint64_t     endAddr;          // +0x08
    std::vector<uint64_t> succs;   // +0x10
    std::vector<uint64_t> preds;   // +0x28
    bool         isReturn;         // +0x40
    bool         isCondBranch;     // +0x41
    bool         isUnconditional;  // +0x42
    bool         isIndirectExit;   // +0x43
    uint64_t     terminatorAddr;   // +0x48
};
struct CFG {
    uint64_t                                          entry;       // +0x00
    std::map<uint64_t, BB>                            blocks;      // +0x08
    std::map<uint64_t, uint64_t>                      iDom;        // +0x18
    std::map<uint64_t, uint64_t>                      iPdom;       // +0x28
    std::vector<std::pair<uint64_t, uint64_t>>        backEdges;   // +0x38
    std::map<uint64_t, std::set<uint64_t>>            loopBodies;  // +0x50
};
struct Region {                    // structured region (BuildRegionTree)
    int          kind;             // +0x00  (enum RegionKind, int-sized)
    uint64_t     entry;            // +0x08
    uint64_t     exit;             // +0x10
    std::vector<Region> children;  // +0x18
    uint64_t     gotoFrom;         // +0x30
};
// Build a CFG from a decoded instruction list + the set of exit addresses.
bool Build(const std::vector<InsnInfo>& insns, const std::set<uint64_t>& exits, CFG& out);
Region BuildRegionTree(const CFG& cfg);
}

// ---- enum recovery (NativeEnumDetector.obj in the lib) ----------------------
// Detects integer enums backed by switch/jump tables + name arrays. Module-name
// based (no Pe& needed), like HashAllFunctions.
namespace NativeEnumDetector {
struct EnumEntry {                 // layout from PDB (sizeof 0x30)
    int64_t      slot;             // +0x00  the integer value
    std::string  name;             // +0x08  recovered member name
    unsigned int stringRva;        // +0x28  rva of the name string
};
struct EnumTable {                 // layout from PDB
    unsigned int initFnRva;        // +0x00  function that initialises the table
    unsigned int baseGlobalRva;    // +0x04  backing global array
    unsigned int baseOffset;       // +0x08
    unsigned int stride;           // +0x0C
    unsigned int nameFieldOff;     // +0x10
    std::vector<EnumEntry> entries;// +0x18  (auto-padded from 0x14)
};
bool Scan(const std::string& moduleName, std::vector<EnumTable>& out, std::string& err);
}

// ---- in-process native decompiler (NativeDecompile.obj in the lib) ----------
// The PE is loaded once and cached process-wide by `dllOverride` path, so a
// batched sweep that decompiles many functions of one binary reloads nothing
// after the first call. The cached Pe is read-only after load, so concurrent
// calls from a thread pool are safe.  Returns false + an [ERROR] line in `out`.
namespace NativeDecompile {
bool Decompile(const std::string& moduleName, uint64_t rva, uint32_t maxBytes,
               const std::string& dllOverride, bool pseudo, bool clean, bool pretty,
               bool withContext, bool noBridge, std::string& out);
}

// ---- crash-dump analysis (GLOBAL symbols in the lib, not NativeAnalyze) -----
// Layouts recovered from ReverseMe.pdb; opaque nested blocks (context/ripBytes/
// misc) are sized exactly so the real members land at the recovered offsets.

struct CrashFrame {                 // one stack frame
    uint64_t    va;                 // +0x00
    std::string moduleName;         // +0x08
    uint64_t    rva;                // +0x28  (offset within moduleName)
    std::string symbolName;         // +0x30
    uint64_t    symbolOffset;       // +0x50
    uint64_t    childSp;            // +0x58
    bool        argsValid;          // +0x60
    uint64_t    args[4];            // +0x68
};

struct CrashModule {                // a loaded module at crash time
    uint64_t    base;               // +0x00
    uint64_t    size;               // +0x08
    std::string name;               // +0x10
    std::string fullPath;           // +0x30
};

// NOTE: this one MUST be declared with real members, not a byte blob — its
// std::vector makes its size differ Debug vs Release, and a wrong size here
// shifts every later CrashInfo member (corrupting stack/modules → AV in
// ~CrashInfo). CrashContext / CrashMisc are pure POD, so blobs are fine for them.
struct CrashCodeBytes {
    bool                       valid;     // +0x00
    uint64_t                   rip;       // +0x08
    unsigned int               preBytes;  // +0x10
    std::vector<unsigned char> data;      // +0x18
};

struct CrashInfo {
    std::string    dumpPath;                  // +0x00
    unsigned long  exceptionCode;             // +0x20  (e.g. 0xC0000005)
    uint64_t       exceptionAddress;          // +0x28  faulting VA
    std::string    exceptionModule;           // +0x30  faulting module name
    uint64_t       exceptionRva;              // +0x50  offset within that module
    std::string    exceptionSymbol;           // +0x58  resolved symbol (if any)
    uint64_t       exceptionSymbolOffset;     // +0x78
    unsigned int   exceptionNumberParameters; // +0x80
    uint64_t       exceptionParameters[15];   // +0x88
    unsigned char  context[0xA0];             // +0x100 (CrashContext — pure POD, 0xA0)
    CrashCodeBytes ripBytes;                  // +0x1A0 (has a std::vector — real type!)
    unsigned char  misc[0x30];                // +0x1D0 (CrashMisc — pure POD, 0x30)
    std::vector<CrashFrame>  stack;           // +0x200
    std::vector<CrashModule> modules;         // +0x218
};

// Typed views over CrashInfo's POD blobs (read via reinterpret_cast — the
// blobs keep the exact byte size, so the CrashInfo ABI stays correct, while
// these give named access to the captured register / OS state).
struct CrashContext {                 // == CrashInfo::context (0xA0, pure POD)
    bool valid;                       // +0x00
    uint64_t Rax, Rbx, Rcx, Rdx, Rsi, Rdi, Rbp, Rsp,
             R8, R9, R10, R11, R12, R13, R14, R15, Rip;  // +0x08 .. +0x88
    unsigned int   EFlags;            // +0x90
    unsigned short SegCs, SegSs, SegDs, SegEs, SegFs, SegGs;  // +0x94 .. +0x9E
};
struct CrashMisc {                    // == CrashInfo::misc (pure POD)
    bool hasUptime;                   // +0x00
    unsigned int processCreateTime, processUserTime, processKernelTime;  // +0x04..+0x0C
    bool hasOsInfo;                   // +0x10
    unsigned short osMajor, osMinor;  // +0x12, +0x14
    unsigned int   osBuild;           // +0x18
    unsigned short processorArchitecture;  // +0x1C
    unsigned int   numberOfProcessors, crashThreadId, totalThreadCount;  // +0x20..+0x28
};

struct ScannedFrame {                 // a return address recovered by scanning the raw stack
    uint64_t    va;                   // +0x00
    std::string moduleName;           // +0x08
    uint64_t    rva;                  // +0x28
    uint64_t    stackOffset;          // +0x30
};

// Parse + symbolicate a minidump (.dmp). Returns false + err on failure.
// (in-process; uses DbgEng under the hood in the lib.)
bool AnalyzeCrashDump(const std::string& dumpPath, CrashInfo& out, std::string& err);

// Extra auto-analysis (ported from the CLI's crash workflow):
bool IsGsCanaryFailure(const CrashInfo& ci);   // /GS stack-cookie / fast-fail crash?
bool IsManagedDump(const CrashInfo& ci);       // a .NET / managed-runtime dump?
// Heuristic stack recovery when the DbgEng walk is short (optimized code, no
// unwind info): scans `maxFrames` worth of the raw stack for return addresses.
std::vector<ScannedFrame> ScanStackForReturnAddresses(const std::string& dumpPath,
                                                      const CrashInfo& ci, int maxFrames);
