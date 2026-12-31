#pragma once
// EmitBytes.h — `emit --bytes*`: functions kept as their ORIGINAL machine code in a hybrid image
// (docs/EMIT.md, "Original bytes"). A selected function becomes a blob in bytes.S: the stock bytes under
// the function's own symbol, every field that points outside the blob re-expressed as a symbolic
// fixup, plus its unwind data (.pdata/.xdata copied, handler tables relocated) and the jump tables
// and C++ EH tables it owns.
#include "EmitLayout.h"
#include <cstdint>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

namespace emitall {

// One 32/64-bit field of a piece that names an address of the image
enum class FixKind : uint8_t {
    Rel32,      // call / jmp / jcc / RIP-relative operand: target - (field end + trail)
    Imgrel32,   // an image-relative RVA (jump table entry, base+index*4+disp32 operand, unwind data)
    Abs64,      // a relocated 64-bit pointer (a .reloc DIR64 entry)
};
struct Fixup {
    uint32_t off = 0;           // field offset inside the piece
    FixKind kind = FixKind::Rel32;
    uint8_t trail = 0;          // Rel32: bytes between the field end and the instruction end
    uint32_t target = 0;        // rva the field named in the original
    uint8_t what = 0;           // BytesPlan stat bucket (FixWhat)
    uint8_t acc = 0;            // data targets: width of the access (0 = unknown)
    bool endRef = false;        // names the END of a range (scope table End, chain parent end): resolves to the piece it ends
};
enum FixWhat : uint8_t { kCall, kJmp, kJcc, kRipData, kRipCode, kImgrel, kAbs64, kUnwind, kEhTable, kJumpTable, kWhatN };

// A contiguous range of the original image that is emitted verbatim
struct Piece {
    uint32_t rva = 0, size = 0;
    uint32_t root = 0;                  // owner function (the blob) for code; 0 for data
    bool code = false;
    bool pdata = false;                 // code: has its own RUNTIME_FUNCTION
    uint32_t unwind = 0;                // code with pdata: the UNWIND_INFO rva
    std::string section;                // data: ".xdata" | ".rdata"
    std::string sym;                    // code: global symbol; data: ".Lrmd_<rva>"
    std::string kind;                   // data: "unwind" | "funcinfo" | "jumptable" ...
    std::vector<Fixup> fix;             // sorted by off
    std::vector<std::pair<uint32_t, uint32_t>> raw;   // unanalysed gaps (offset, length): bytes no decoder reached
};

struct Blob {
    uint32_t root = 0;
    std::string why;                    // selection reasons, ';' joined
    std::string name;                   // the symbol of the entry
    std::vector<uint32_t> pieces;       // rvas of the code pieces, entry first
    std::vector<std::string> errors;    // why the blob cannot be emitted ("" = ok)
    size_t bytes = 0;
};

struct EhCount {                        // measured per function (EmitBytesEh.cpp)
    bool handler = false;               // some unwind info has a language handler
    bool cxx = false;                   // __CxxFrameHandler (FuncInfo) handler
    bool cxxCatch = false;              //   ... with try blocks (catch handlers)
    bool cxxCleanup = false;            //   ... with unwind-map actions only
    bool seh = false;                   // __C_specific_handler scope tables
    bool sehExcept = false, sehFinally = false;   //   ... filters/except bodies; finally/fault bodies
    bool gs = false;                    // __GSHandlerCheck* (cookie check; no user handlers)
    bool unknown = false;               // a handler whose identity or data layout is not known
};

struct BytesPlan {
    bool on = false;
    std::map<uint32_t, std::string> why;            // selected function rva -> reason
    std::map<uint32_t, Blob> blobs;
    std::map<uint32_t, Piece> pieces;               // by rva: code fragments and data pieces
    std::set<uint32_t> codeTargets, funcEntries;    // outside targets that name functions
    std::map<uint32_t, uint8_t> dataTargets;        // outside data targets -> access size
    std::map<uint32_t, EhCount> eh;                 // every function with unwind data (all of them, for the report)
    size_t fixes[kWhatN] = {};
    std::vector<std::string> unresolved;            // "blob: target" lines
    std::set<std::pair<uint32_t, uint32_t>> adj;    // (code piece, target) pairs joined by a short branch: placed with their original distance
    std::map<uint32_t, uint32_t> orphanEnd;         // code reached by a call that no function list covers: entry -> end
    std::map<uint32_t, uint32_t> delayStubs;        // delay-load import stubs (`lea rax,[slot]; jmp __tailMerge`): stub rva -> delay IAT slot rva; written as `jmp [__imp_X]`
    std::set<uint32_t> linkerMade;                  // delay-load helpers (__tailMerge) the linker generates under /DELAYLOAD: not emitted
    std::map<uint32_t, uint32_t> aliases;           // addresses in the middle of a blob the C side names as functions: rva -> owner function
    std::vector<std::pair<uint32_t, std::string>> failed;   // selected functions that stayed C (or omitted): why
    // the selection reasons, for the report
    std::map<std::string, size_t> reasonCount, reasonBytes;
};

// ---- selection (EmitBytesSel.cpp)
struct BytesSelect {
    bool all = false;
    std::vector<std::string> list;      // rvas / VAs / names, or a file of them
    std::vector<std::string> equiv;     // equiv.py jsonl files
    std::vector<std::string> ledger;    // ledger_v exports (jsonl / csv / tsv)
    std::string classes;                // --bytes-class (verdicts or raw classes)
    std::string eh = "none";            // none | catch | all
    bool any() const { return all || !list.empty() || !equiv.empty() || !ledger.empty() || eh != "none" || ehGiven; }
    bool ehGiven = false;
};
std::string EquivVerdictOf(const std::string& cls);   // equivalent | equivalent-soft | uncheckable | not-run | fault | differs
bool SelectBytes(const Ctx& c, const BytesSelect& s, std::map<uint32_t, std::string>& out, std::string& err);

// Library primitives (EmitBytesPrim.cpp): memcpy & co, the CRT start-up chain, stack probes; by name, pattern or user list
void SelectPrimitives(const Ctx& c, const dc::Image& im, uint32_t entry, const std::string& userFile,
                      std::map<uint32_t, std::string>& out, const std::map<uint32_t, std::string>& extraNames, bool byName = true);

// ---- unwind data and EH classification (EmitBytesEh.cpp)
enum class HandlerKind : uint8_t { None, Scope, ScopeGs, FuncInfo, FuncInfoGs, Gs, Unknown };
struct HandlerInfo { HandlerKind kind = HandlerKind::Unknown; std::string name; };
class EhScanner {
public:
    EhScanner(const dc::Image& im, const Ctx& c);
    HandlerInfo handler(uint32_t handlerRva);                  // cached identity of a language handler
    EhCount classify(uint32_t root);                           // measure one function (all fragments)
    // Adds the unwind-data pieces of one code piece to the plan; returns false (error set) when a
    // handler's data cannot be relocated. Extra code targets (funclets, scope table entries) are returned.
    bool unwindPieces(uint32_t unwind, BytesPlan& plan, std::vector<uint32_t>& codeEntries, std::string& err);
private:
    const dc::Image& im_;
    const Ctx& c_;
    std::map<uint32_t, HandlerInfo> hcache_;
    std::map<uint32_t, EhCount> classCache_;
    bool funcInfoPieces(uint32_t fi, BytesPlan& plan, std::vector<uint32_t>& entries, std::string& err);
    bool scopeTablePiece(uint32_t at, uint32_t& size, std::vector<Fixup>& fix, std::vector<uint32_t>& entries);
};
bool IsFuncInfoAt(const dc::Image& im, uint32_t rva);
std::map<std::string, uint32_t> IdentifyCrtHandlers(const dc::Image& im);   // CRT language handler name -> rva (static CRT, unnamed)
bool AddDataPiece(BytesPlan& plan, Piece p, std::string& err);       // fails when it collides with another piece
Piece MakeDataPiece(uint32_t rva, uint32_t size, const char* kind, const char* sec);

// ---- analysis and output (EmitBytesScan.cpp, EmitBytesWrite.cpp)
// Decode the selected functions: pieces, fixups, outside targets. Adds functions the selected ones need
// (funclets) to the plan. Call after Model::load, before names and data objects.
void AnalyzeBytes(Model& m, const Ctx& c, BytesPlan& plan, EhScanner& eh);
// After names and data objects exist: resolve every fixup to a symbol and write bytes.S, bytes.json,
// bytes_fixups.jsonl and bytes.link.txt next to the C tree.
bool WriteBytes(Model& m, const Ctx& c, const std::string& outDir, BytesPlan& plan);
// Code pieces that must stay at their original distance (short branches), in address order; every other piece is its own group.
std::vector<std::vector<uint32_t>> PieceGroups(const BytesPlan& plan);
void EhSurvey(const Ctx& c, const dc::Image& im, EhScanner& eh, const std::string& policy, BytesPlan& plan, bool print);
size_t DataPointerTargets(Model& m, const Ctx& c, BytesPlan& plan);   // code that data points at into the middle of a function or at no function
size_t ExtendBytes(Model& m, const Ctx& c, BytesPlan& plan, EhScanner& eh);   // after Model::scan: callees nobody defines
size_t HvaBytes(Model& m, const Ctx& c, BytesPlan& plan, EhScanner& eh);        // after ExtendBytes: __vectorcall HVA functions + their C callers
size_t ContractBytes(Model& m, const Ctx& c, BytesPlan& plan, EhScanner& eh);   // after ExtendBytes: callees original code holds to a register contract
bool PrepareBytes(Model& m, const Ctx& c, const Options& o, BytesPlan& plan, std::unique_ptr<EhScanner>& eh);
void WriteBytesRecord(Model& m, const Ctx& c, const Options& o, BytesPlan& plan);   // bytes.json, bytes_fixups.jsonl
void PrintBytesReport(Model& m, const Ctx& c, const Options& o, BytesPlan& plan, bool resolvedOk);
std::string BytesSymOf(const Model& m, uint32_t rva);       // the symbol the entry of function rva has in both worlds

} // namespace emitall
