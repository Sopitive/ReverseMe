#pragma once
// EmitLayout.h — the in-memory model `emit` builds from decompile-all output.
#include "EmitInlined.h"
#include "EmitAll.h"
#include "EmitScan.h"
#include "EmitUtil.h"
#include "PeInfo.h"
#include <algorithm>
#include <map>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace dc { class Decompiler; class Image; struct Section; }

namespace emitall {

struct Fn {
    uint32_t rva = 0;
    std::string raw;                    // dc text, auto names
    std::string proto;                  // first line of raw (dc's signature)
    std::string text;                   // rewritten body (names, data objects, lanes)
    std::string decl;                   // prototype for externs.h (rewritten)
    std::set<uint32_t> callees;         // sub_ references (calls and function pointers)
    std::set<std::string> calledIds;    // other identifiers in call position (imports, intrinsics)
    std::vector<std::string> files;     // source-file evidence
};

struct DataRef {
    uint32_t forms = 0;                 // bit per Form
    bool indexed = false, scalar = false, bareAddr = false;
    uint8_t maxSize = 0;
};

struct DataObj {
    enum Kind : uint8_t { Scalar, Array, Bytes };
    uint32_t rva = 0, size = 0;
    Kind kind = Bytes;
    Form form = Form::None;             // element type for Scalar/Array
    std::string name;
    std::string section;
    bool initialised = false;           // has file-backed bytes (not .bss)
    std::string utype;                  // a user-typed global (`types <m> set-global`): its C type ("s_x", "s_y *")
    bool uptr = false;                  // ... a pointer (else a struct)
};

// What the machine code says about a function (EmitManifest.cpp; manifest.jsonl, docs/EMIT.md)
struct FnFacts {
    uint32_t probe = 0;                 // N of `mov eax, N; call __chkstk; sub rsp, rax` in the prologue (0 = none)
    uint32_t frame = 0;                 // fixed frame size: `sub rsp, imm` or the probe's N
    uint32_t calleeRegs = 0;            // volatile registers relied on across a direct call (bit per RegBit)
    struct Site { uint32_t call = 0, callee = 0, regs = 0; };
    std::vector<Site> calleeSites;      // each direct call those registers live across, and which ones
    std::vector<Site> raxSites;         // each direct call whose result (rax) is read after it: regs = bytes read | 0x100 handed on through ret
    int tail = 0;                       // last jump leaves the function: 1 direct `jmp f`, 2 `jmp [mem]`
    uint32_t tailTo = 0;                // rva of the direct tail target
    std::string opt;                    // flags of the --flags-map region holding the function
    std::string lang, tag;              // the smallest region setting a language / a tag ("" = none)
    bool calledRecursively = false;      // direct call to self, with no branch to the same entry
    bool sizeConstantStore = false;     // decoded AND [mem], 0 or OR [mem], -1 with a sign-extended imm8
    bool sizeLeafSelect = false;         // conditional bit update or masked field address matching MSVC favor-size
    bool eha = false;                   // prologue stores -2 into a frame slot: the unwind state of a /EHa build
    uint32_t probeTarget = 0;           // recognized stack-probe helper RVA
    uint32_t gsCell = 0;                // /GS: rva of the security cookie the prologue loads (0 = no cookie)
    std::vector<uint32_t> direct;       // direct call / tail-jump targets that are function entries (sorted, no self)
    std::vector<uint32_t> helpers;      // ... of which only this function calls in the whole module (file-local helper candidates)
    uint32_t gsCheck = 0;               // /GS: rva of the cookie check function the epilogue calls
    uint32_t xmmIn = 0;                 // volatile xmm registers read on entry before any write (RegBit bits 16..21)
    std::vector<Site> xmmRet;           // direct calls whose xmm1-xmm3 the caller reads after the call (an HVA result)
};
// Base relocations of the image by what their target names in the tree (EmitData.cpp, Syms.h)
struct RelocStats {
    size_t total = 0, padding = 0, inCode = 0, inData = 0, owned = 0;   // sites; ABSOLUTE padding; in .text; in emitted data; in linker-owned ranges
    size_t func = 0, funcInterior = 0, data = 0, dataInterior = 0, import = 0, anchor = 0, unresolved = 0, other = 0;
    std::map<std::string, size_t> unresolvedWhy;
    size_t cInits = 0;   // globals.c initialisers written as symbols
    size_t sections = 0, objects = 0, initBytes = 0, bssBytes = 0, skippedBytes = 0, asmBytes = 0;
};

struct FlagRegion { uint32_t start = 0, end = 0; std::string flags, lang, tag; };   // lang: "" | "c" | "c++"; tag: free text

struct MsvcBuildGuess {
    std::string ver, opt = "/O1", why;
    uint32_t clBuild = 0, linkBuild = 0;   // the exact cl / link.exe builds (Rich: the cl build most objects carry; the linker's)
    uint32_t ltcgObjs = 0;                 // objects compiled /GL (Rich prodid 264/265: their code generated at link time)
    bool ltcgLink = false;                 // the link ran link-time code generation (POGO debug record "GCTL"; a plain link writes 0)
    std::string mix;                       // every C/C++ compiler build with its object count, most first ("27050 x2165, 27039 x821, ..")
    std::string features;                  // VC_FEATURE debug record: objects, /GS, /sdl, /guard:cf counts; `.msvcjmc` (/JMC)
};

struct Model {
    std::map<uint32_t, StatusRec> status;
    std::map<uint32_t, Fn> fns;
    std::map<uint32_t, std::vector<InlineMark>> inlined;       // function -> the helpers pasted into it (EmitInlined.h)
    std::map<uint32_t, DataRef> data;
    std::set<uint32_t> codeRefs;
    std::map<std::string, std::string> importName;     // printed import name -> C identifier
    dc::Decompiler* dec = nullptr;
    const dc::Image* im = nullptr;
    uint64_t base = 0;
    PeInfo pe;                                          // header facts, base relocations, imports (PeInfo.h)
    RelocStats relocs;                                  // filled by writeDataImage
    std::vector<std::pair<std::string, std::string>> dataAliases;   // object name -> linker symbol it is (IAT slot `__imp_X`, `__ImageBase`)

    std::map<uint32_t, DataObj> objs;                   // by start rva
    std::map<uint32_t, std::pair<uint32_t, uint32_t>> refObj;   // referenced rva -> (object rva, offset)
    std::map<uint32_t, std::string> fnName;             // code rva -> C identifier
    std::map<uint32_t, std::string> tplName;            // code rva -> C++ template name (only those with `<`): written to names.json
    std::unordered_set<std::string> reserved;           // prelude + keywords + imports
    std::map<uint32_t, std::string> group, groupHow;    // function rva -> group / evidence
    std::map<std::string, std::string> originalImport;  // C identifier -> original PE import name
    std::set<std::string> usedImports;
    std::set<std::string> thunkOnlyImports;            // printed names the ORIGINAL only reaches through an import thunk (`call memset` ->
                                                       // `jmp [__imp_memset]`), never `call [__imp_X]`: MSVC declares those without
                                                       // __declspec(dllimport) (vcruntime's memset/memcpy...), so the msvc tree must too
    std::set<std::string> undeclared;                  // called identifiers nothing defines
    std::set<uint32_t> weakData;                        // data addresses only bytes.S names (EmitBytes): interior labels of the objects the C text defines, objects of their own where it defines none
    std::map<uint32_t, uint32_t> codeTables;           // [rva, end): a table inside a C function's code the C only READS (a switch's index / jump table): a
                                                        // read-only copy under the same symbol in rm_support.S, not the function as original bytes
    std::set<uint32_t> byteFns;                         // functions bytes.S defines (--bytes*, EmitBytes.h): the link recipe adds no stand-in for them
    std::map<uint32_t, std::string> excluded;          // not C functions (NonCFunction): rva -> why
    std::unordered_set<std::string> typeNames;          // types.h identifiers (struct tags, typedefs): never a function/data name
    bool msvc = false;                                  // --target msvc (EmitMsvc.cpp)
    bool linkFix = false;                               // --link: rewrite C that is undefined behaviour in a way that breaks the linked DLL
    size_t linkFixed = 0;                               // functions --link changed
    std::map<uint32_t, std::string> keptDecl;           // --bytes: the decompiled declaration of a function moved to bytes.S (rewrite())
    std::map<uint32_t, Fn> keptFns;                     // ... the function itself, until rewrite() derives that declaration
    std::map<uint32_t, std::string> leftOut;            // msvc: decompiled but not compilable by MSVC x64 (rva -> why); prototype kept
    size_t sharedCopies = 0, sharedHelpers = 0, sharedFns = 0;   // EmitInlined.h
    size_t editsUsed = 0;                               // functions written from the user's edits/<RVA>.c
    std::set<uint32_t> bytesRefs;                       // functions the original-machine-code side (bytes.S) calls: never `static`
    size_t handEdits = 0;                               // ... of them found changed in src/ since the last emit (CaptureHandEdits)
    size_t editsMerged = 0;                             // ... carried over to changed output by a three-way merge
    std::vector<uint32_t> editsRedo;                    // auto-fix's own edits that could not be: the new C is used, the edit kept as edits/<RVA>.old.c
    std::vector<uint32_t> editsStale;                   // ... whose edits/<RVA>.base.c no longer matches what emit generates
    std::map<uint32_t, FnFacts> facts;                  // machine-code facts per emitted function (EmitManifest.cpp)
    std::map<uint32_t, std::string> hvaLeft;            // HvaFunctions that are still C after HvaBytes (bytes failed): rva -> why
    std::map<uint32_t, std::string> msvcSrc;            // msvc: function text after the thread-local rewrite (only where it changed)
    size_t tlsSites = 0;
    std::map<std::pair<uint32_t, int64_t>, std::string> tlsVars;   // msvc: (index cell, block offset) -> type of every rm_tls_* used
    std::set<uint32_t> tlsStructCells;                    // msvc: index cells used as one struct variable (rm_tls_<cell>)
    std::map<uint32_t, std::vector<std::string>> tlsUse;   // msvc: rm_tls_* variables each function uses
    std::vector<FlagRegion> regions;                    // --flags-map
    std::string flagsFor(uint32_t rva) const;           // the smallest region holding rva ("" = none)
    std::string langFor(uint32_t rva) const;            // the smallest region holding rva that sets a language ("" = none)
    std::string tagFor(uint32_t rva) const;             // ... that sets a tag
    void splitGroupsByRegion();                         // msvc: a file holds one language and one tag (EmitManifest.cpp)
    void isolateHiddenNoReturn();
    void isolateTrivialCallees();                       // msvc: constant-result functions with callers share one file (no folding)                       // msvc: never-returning functions their callers call normally get their own file

    void load(const Ctx& c, const Options& o);
    void scan();
    uint32_t rvaOf(uint64_t va) const;
    void buildNames(const Ctx& c);
    void buildData(const Ctx& c);
    void buildGroups(const Ctx& c, const Options& o);
    void rewrite();
    std::string rewriteText(const Fn& f, const std::string& s);
    std::string dataExpr(Form k, uint32_t rva, bool amp, bool indexed, std::string& out, char next = 0);
    void markUserGlobals();                             // user-typed globals (EmitModel.cpp)
    std::string protoFor(uint32_t rva);                 // externs.h line for a code reference
    void write(const Options& o);
    std::string module;                                 // "haloreach.dll"
    std::string linkInfo;                               // one line for the summary (writeLink)
    void writeLink(const Options& o, const std::vector<std::string>& groupNames);   // link.rsp, exports.def, imports/*.def (EmitLink.cpp)
    std::string dllMakeRules() const;                   // Makefile `dll` target
    void writeDataImage(const std::string& dir);        // globals.S: every data section with symbolic pointers (EmitData.cpp)
    void writeResources(const std::string& dir);        // resources.res: the resource directory (.rsrc) for the linker (EmitResources.cpp)
    bool haveResources = false;                         // writeResources wrote resources.res (link.rsp adds it)
    size_t resourceCount = 0;                           // resource leaves written
    bool isReloc(uint32_t rva) const { return std::binary_search(pe.reloc64.begin(), pe.reloc64.end(), rva); }
    std::string msvcMakefile();                         // --target msvc (EmitWrite.cpp)
    std::string msvcVer, msvcOpt = "/O1", msvcGuess; MsvcBuildGuess msvcBuild;      // --target msvc: the toolset / optimisation the original was built with (GuessMsvcBuild)
};

std::string SourceFileOf(const std::string& literal);
std::string SanitizeName(const std::string& n);
std::string UniqueName(const std::string& n, uint64_t va, const std::unordered_set<std::string>& used);
std::unordered_set<std::string> TypeNamesOf(const std::string& header);
std::string NonCFunction(const dc::Image& im, uint32_t rva);   // why rva is not emitted as C ("" = it is)
std::unordered_set<std::string> PreludeNamesForEmit();
std::unordered_set<std::string> PreludeNamesOf(const std::string& prelude);
std::string PreludeText();
// --target msvc (EmitMsvc.cpp)
struct MsvcProto { std::string ret; std::vector<std::string> params; bool anyArgs = false; };   // params: pointer and scalar FP types ("" = no call-site adjustment); anyArgs: `(...)` / `(__RM_ANY)`
bool ParseMsvcProto(const std::string& line, std::string& name, MsvcProto& p);
std::string PreludeTextMsvc();
bool MsvcCrtName(const std::string& n);
void MsvcSetGlobalTypes(const std::string& externs);   // the globals' C types for MsvcPointerCasts (from the written externs.h)                 // the MSVC headers / compiler declare it with a real prototype
const std::unordered_set<std::string>& MsvcCrtNames();
std::string MsvcLeftOut(const std::string& raw);        // why MSVC x64 cannot compile dc's text ("" = it can)
std::string UncompilableAnyTarget(const std::string& raw);
int RunMsvcBuildVerb(int argc, char** argv);   // EmitRecompile.cpp: `reverseme msvcbuild`
int RunByteCmpVerb(const std::string& pePath, const std::string& module, const std::vector<std::pair<uint32_t, uint32_t>>& fns, int argc, char** argv);   // `reverseme bytecmp`   // why no target can (__asm with original registers, __cc3+)
// The toolset (Rich header: the C/C++ compiler build most objects were made with -> 14.16 / 14.29 / ..) and the optimisation
// (/O2 repeats the epilogue at each return, /O1 shares one: the share of functions with 2+ `pop; ret` epilogues) of a PE.
MsvcBuildGuess GuessMsvcBuild(const std::string& pePath);
struct MsvcProto;
std::string MsvcText(const std::string& s, const std::unordered_set<std::string>& owordNames,
                     const std::map<std::string, MsvcProto>& protos, bool calledRecursively);
struct MsvcTlsCtx {   // thread-local variables (EmitMsvc.cpp, MsvcTls)
    std::unordered_map<std::string, uint32_t> cell;          // data object name -> rva (the index cells)
    uint64_t base = 0;                                        // image base (index names carry the VA: dword_180C17B18)
    uint32_t ruleCell = 0;                                    // the TLS block's index cell: user rule, --tls-index-global or detected (0 = none)
    std::string ruleType;                                     // ... and its block struct as types.h spells it
    std::map<std::pair<uint32_t, int64_t>, std::string> vars; // (index cell, block offset) -> declared type
    std::set<uint32_t> structCells;                           // index cells whose block is the struct variable
    std::set<std::string> locals;                            // per function: locals holding the index global
    std::set<std::string> used;                               // variable names this function uses (per call; the caller clears it)
    std::set<int64_t> secrel;                                 // per function: block offsets the ORIGINAL loads (`mov r32, N`): variable bases
    size_t sites = 0, functions = 0;
};
void MsvcTlsVotes(const std::string& s, const MsvcTlsCtx& ctx, std::map<std::pair<std::string, uint32_t>, int>& votes);   // `*(T **)(gs + idx * 8)` uses
void MsvcSetFieldTypes(const std::string& header);        // struct member types from types.h (pointer-member copies, --target msvc)
std::string MsvcTls(const std::string& s, MsvcTlsCtx& ctx);   // dc's TLS reads as `rm_tls_*` variables (--target msvc)
bool MsvcGsBuffer(const std::string& text);              // /GS generates a cookie for this text by itself (an array / _OWORD local)
std::string MsvcVoidPtr(const std::string& s);           // `void *` -> `_UNKNOWN *` (no void* arithmetic in MSVC)
// per-function manifest (EmitManifest.cpp)
bool LoadFlagsMap(Model& m, const std::string& path);
void ComputeFacts(Model& m, const Ctx& c);
std::map<uint32_t, std::string> ContractCallees(Model& m, const Ctx& c, const std::set<uint32_t>& callers);   // EmitManifest.cpp
// C functions whose machine-code interface the C model cannot carry: __vectorcall HVA (XMMATRIX) arguments or results
// in xmm1-xmm3, and each C caller of one (EmitManifest.cpp). rva -> why.
std::map<uint32_t, std::string> HvaFunctions(Model& m, const Ctx& c);
void WriteManifest(Model& m, const Options& o);
// globals.S block labels (EmitData.cpp): each emitted section's initialised part and its `$b` zero tail; DataBlockOf gives
// the block an object's globals.S label sits in and its offset there (false: no label in globals.S)
std::string DataBlockLabel(const dc::Section& s, bool tail);
bool DataBlockOf(const Model& m, uint32_t r, std::string& label, uint32_t& off);
std::vector<std::pair<std::string, uint32_t>> DataBlocks(const Model& m);   // every block label and its rva
std::string RegListOf(uint32_t regs);                    // "rcx,r8,xmm1"

} // namespace emitall
