#pragma once
//
// dc/Dc.h — the IR decompiler's public API.
//
// One Decompiler per binary. It owns the loaded image and a cache of callee
// summaries (arity, parameter kinds, return kind, noreturn). Per-function
// analysis asks for the summaries of its direct callees, computing them on
// demand (depth-limited, cycle-safe). A whole-program driver can instead walk
// the call graph bottom-up (SCCs, leaves first) calling summary(rva) so every
// summary is computed exactly once with complete callee information, then
// decompile() each function.
//
#include "dc/Image.h"
#include "dc/Inspection.h"
#include "dc/LineMap.h"
#include "dc/Passes.h"
#include "dc/Inline.h"
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace types { class Db; }

namespace dc {

/// decompile-all turns this on: the summary warm-up then prints `[warm] settled N/M` about once a second, so a front end
/// (the GUI's Recompile > Run check) can show progress through the minute or more before any function is written.
void SetWarmProgress(bool on);


struct DecompileOptions {
    const Inspection* inspect = nullptr;
    bool ir = false;         // print the optimised IR instead of C
    bool comments = true;    // allow the (few) explanatory comments
    bool siteMarks = false;  // append ` /*@<ip hex>*/` to each statement line (explain on a global finds a
                             // write site's statement with it; never set for `func`/compare output)
    // propagation (Bridge.cpp PropagateTypes): the user pointer types the decompiled function passes to its callees
    // (callee rva, argument) -> C type -> uses; filled while printing, null = not collecting
    std::map<std::pair<uint32_t, int>, std::map<std::string, int>>* flowObs = nullptr;
    bool nameLocals = true;  // readable output with user prototypes/types: locals take member / callee-parameter names (--no-name-locals)
    bool inlineMarks = false; // compilable output of decompile-all: ` /*@inl <helper rva> <conf> <matched> <len> .*/` ends the first statement of
                              // an inlined body (`?` for `.`: after the closing brace, no statement of its own); emit takes them out (EmitInlined.h)
    LineMap* lineMap = nullptr;   // filled by the printer when set (`func --linemap`); never changes the text
    bool compilable = false; // `func --compilable`: pointer arguments of direct calls cast to the callee's
                             // integer parameters, for a translation unit that prototypes every callee
    const std::function<void(const struct PrintedFn&)>* printed = nullptr;   // with lineMap: called once with what was printed (dc/Printed.h)
    bool showCookie = false; // `func --gs-cookie`: keep the MSVC /GS stack-cookie set-up and the
                             // __security_check_cookie epilogue check visible (elided by default)
};

struct VerifyReport {
    size_t insns = 0, lifted = 0, unsupported = 0, blocks = 0, bytes = 0;
    std::vector<std::string> problems;
    bool ok() const { return problems.empty(); }
};

class GoModule;
class SysvModule;
class Decompiler {
public:
    explicit Decompiler(std::shared_ptr<Image> im);
    std::shared_ptr<GoModule> go;      // a Go program: names, types and signatures from its own tables (GoAbi.h); null otherwise
    std::shared_ptr<SysvModule> sysv;  // a Linux program: what its functions take and return (SysvAbi.h); null otherwise
    const Image& image() const { return *im_; }

    // Display names (function / data rva -> name). Null = sub_<VA> / IDA-style data names.
    std::function<std::string(uint32_t)> fnName;
    std::function<std::string(uint32_t)> dataName;
    // On-demand callee summary recursion bound (REVERSEME_DC_DEPTH overrides). Effectively
    // unbounded: summaries are computed bottom-up along the whole call chain (on a big stack).
    int maxDepth = 100000;
    // Whole-program type DB (src/types, `--types`): when set, the C printer types parameters,
    // returns and pointer locals with its structs and prints field syntax (dc/EmitTypes.cpp).
    // The IR never depends on it.
    const types::Db* typeDb = nullptr;
    bool showCookie_ = false;          // set around the top function's analyze when `--gs-cookie`: keep /GS visible
    bool flowOn = false;               // typedParam also reads the derived argument types of the callees nobody typed (--propagate-types)
    // The struct type a function's parameter idx / return points to as dc prints it (-1 = an
    // integer). One rule for the callee's prototype and every caller's argument conversion.
    int typedParam(uint32_t rva, size_t idx, const std::vector<ParamInfo>& params) const;   // params: dc's (the callee summary's)
    int typedRet(uint32_t rva) const;
    static constexpr int kVoidPtr = -3;                 // typedParam/typedRet: a `void *` (no struct)
    std::string ptrTypeName(int code) const;            // "T *", "void *", "" (an integer)

    // Lift + SSA + calls + optimisation + signature. `depth` bounds callee summaries.
    // top: this analysis is what gets printed / reported; the ones computing a callee summary are not (closed-world devirtualisation
    // rewrites calls only in the former: a rewrite in every summary analysis grows the recursion cycles to most of the module)
    bool analyze(uint32_t rva, Function& fn, std::string& err, int depth, bool top = false, const Inspection* inspect = nullptr, std::string* snapshot = nullptr, LineMap* map = nullptr);
    // Callee summary (cached). Null while the callee is being analysed (recursion) or past the depth bound.
    const Summary* summary(uint32_t rva, int depth);   // summaryRaw() with the pointer classes of a library name (libAdjust)

    // Persist summaries across processes (SumCache.cpp): load `file` now if it matches this
    // binary (sha256) and this tool build; flushSummaryCache() writes new ones back.
    void enableSummaryCache(const std::string& file, const uint8_t sha256[32]);
    void flushSummaryCache();

    bool decompile(uint32_t rva, std::string& out, std::string& err, const DecompileOptions& o = {});
    // Every indirect call site of one function with the status Devirt.cpp reached (the `devirt` verb).
    bool virtualSites(uint32_t rva, std::vector<VSite>& out, std::string& err);
    void warmSummaries(const std::vector<uint32_t>& rvas, int jobs, bool isolate = false, size_t minTasks = 0);   // minTasks: do nothing unless at least that many summaries are unsettled below `rvas`   // the same, a call-graph level at a time across `jobs` forked workers (POSIX; jobs <= 1: serial)
    // A worker hands the summaries it settled (those not in `before`) to the process that forked it: Hdr | records, as the cache file.
    std::vector<uint8_t> exportSummaries(const std::unordered_set<uint32_t>& before) const;
    size_t absorbSummaries(const std::vector<uint8_t>& blob);   // adds the ones not held yet; returns how many
    size_t openBelow(uint32_t rva);
    // For a process that only prints a first, quick version (Cli.cpp `func --quick`): callees are looked at `depth` levels down, nothing is saved.
    void quickOnly(int depth) { quickDepth_ = depth; cacheFile_.clear(); }
    void reloadIfWritten();       // reloadSummaryCache when the file changed since this process last read it
    size_t reloadSummaryCache();   // summaries other processes persisted since this one loaded: added to the in-memory ones (never replacing)
    void warmSummaries(const std::vector<uint32_t>& rvas);   // settle every callee summary (then persist them): before forking sweep workers
    // Closed-world facts for `--devirt=cha` (VtFacts.h) and the sink a facts sweep collects observations into.
    void setDevirtFacts(std::shared_ptr<const ModuleFacts> f);   // (SumCache.cpp: moves to the summary file of those facts)
    const ModuleFacts* devirtFacts() const { return facts_.get(); }
    void setObsSink(std::vector<std::pair<uint32_t, VtObs>>* s) { obsSink_ = s; }
    // Lifter self-check: decoded instructions tile the blocks exactly, every
    // instruction is lifted or marked unsupported.
    bool verify(uint32_t rva, VerifyReport& rep, std::string& err);

private:
    bool decompileImpl(uint32_t rva, std::string& out, std::string& err, const DecompileOptions& o);
    bool verifyImpl(uint32_t rva, VerifyReport& rep, std::string& err);
    std::shared_ptr<Image> im_;
    std::shared_ptr<const ModuleFacts> facts_;
    uint32_t factsHash_ = 0;                  // facts_->hash(), computed once (syncMode runs on every top-level summary lookup)
    std::vector<std::pair<uint32_t, VtObs>>* obsSink_ = nullptr;
    std::unordered_map<uint32_t, Summary> sums_;
    std::function<const Summary*(uint32_t)> settled() const { return [this](uint32_t t) -> const Summary* { auto i = sums_.find(t); return i == sums_.end() ? nullptr : &i->second; }; }
    // Tarjan state of the on-demand summary search (see Dc.cpp, summary())
    struct Frame { uint32_t rva; int index, low; bool self; };
    std::vector<Frame> dfs_;                    // summary() analyses in progress
    std::unordered_map<uint32_t, int> open_;    // functions whose cycle is not closed yet -> DFS index
    std::vector<uint32_t> tstack_;
    int nextIdx_ = 0;
    std::unordered_set<uint32_t>* deps_ = nullptr;   // records the summaries an analysis reads
    bool settleCycle(std::vector<uint32_t> members, int depth);
    const Summary* summaryRaw(uint32_t rva, int depth);
    const Summary* libAdjust(uint32_t rva, const Summary* s);
    std::unordered_map<uint32_t, std::unique_ptr<Summary>> libAdj_;   // rva -> the summary with library pointer classes (null: none)
    // order-dependent summaries (computed with a provisional one somewhere below): never persisted
    std::unordered_set<uint32_t> volatile_, cached_;
    std::unordered_set<uint32_t> withoutTries_;   // functions whose try blocks the text could not express (TryCatch.cpp)
    std::vector<char> volStack_;          // per summary() in progress: "used something volatile"
    void markVolatile() { if (!volStack_.empty()) volStack_.back() = 1; }
    std::string cacheFile_;
    std::vector<uint8_t> cacheHdr_;
    // summaries depend on the output mode (compilable: void returns no caller reads, RetUse.h): a mode
    // change drops the in-memory ones and moves to that mode's cache file (<sha16>.dcsum / .c.dcsum)
    int sumMode_ = -1;
    void syncMode();
    std::string modeFile(const std::string& file) const;
    size_t cacheDirty_ = 0, cacheLoaded_ = 0;
    int quickDepth_ = 0;     // quickOnly()
    int64_t cacheSeen_ = 0;   // the summary file as last read: its write time and size, mixed
public:
    // Readable output prints void for a function every direct caller ignores (RetUse.h): the set comes from the module scan,
    // persisted next to the summaries (<sha16>.dcvoid) so a single `func` does not repeat it.
    bool callersIgnoreResult(uint32_t rva);
    // Inlined bodies the module scan (Inline.h) found in function `rva`, confidence medium and up; the scan runs once per
    // module (persisted next to the summaries, <sha16>.dcinl). Null: none / the scan is off (REVERSEME_DC_NO_INLINES).
    const std::vector<InlineSite>* inlineSites(uint32_t rva);
    void primeInlines() { inlineSites(0); }
    // A module-wide result persisted next to the summaries: <sha16>.<tag> = header (binary sha256, this tool build) | key u64 | payload.
    // `key` must name everything else the payload depends on; a mismatch (or no cache file) reads as a miss.
    bool loadBlob(const char* tag, uint64_t key, std::vector<uint8_t>& payload);
    void saveBlob(const char* tag, uint64_t key, const std::vector<uint8_t>& payload);
    // The whole module scan for `fns` / `o`, from the persisted copy (<sha16>.i<options hash>.dcisc) when it is current, else computed and persisted.
    InlineScan scanInlinesCached(const std::vector<std::pair<uint32_t, uint32_t>>& fns, const InlineOptions& o);
private:
    std::unordered_map<uint32_t, std::vector<InlineSite>> inl_;
    bool inlLoaded_ = false;
    std::unordered_set<uint32_t> ignoredBy_;
    bool ignoredLoaded_ = false;
};

// The order callee summaries can be settled in parallel (WarmPlan.cpp): result[k] = the functions (one per recursive cycle) whose callees
// are all in levels below k, for everything reachable from `rvas`; `extents` = the functions (begin, end) whose code is scanned for calls.
std::vector<std::vector<uint32_t>> PlanWarmLevels(const Image& im, const std::vector<uint32_t>& rvas, std::vector<std::pair<uint32_t, uint32_t>> extents,
                                                  std::vector<std::vector<uint32_t>>* weights = nullptr);   // weights[k][i]: code bytes of task i of level k

// Run f on a thread with a 1 GiB stack (deep callee-summary recursion); inline when already on one.
void OnBigStack(const std::function<void()>& f);

// Process-wide decompiler per PE path.
Decompiler* ForPath(const std::string& path, std::string& err);

// Debug dump of the IR.
std::string FormatIr(const Function& fn, LineMap* map = nullptr);
std::string FormatExpr(const Function& fn, const EP& e);

} // namespace dc
