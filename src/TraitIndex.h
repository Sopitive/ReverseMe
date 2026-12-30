#pragma once
// ---------------------------------------------------------------------------
// TraitIndex.h  --  glue between the live trait scanner and the persistent
//                   index in BinaryCache.h.   Plan items C.1 / C.2 / C.3.
//
// Include from Cli.cpp AFTER `struct FnTraits` and `ScanFnTraits(...)` are
// defined: everything here is expressed in terms of THOSE, deliberately, so the
// index can only ever contain what the live scanner produces.
//
// THE SHAPE OF THE GUARANTEE
//   The index is consulted per FUNCTION RANGE, never wholesale. `digest --where`
//   still forms its scan set exactly as before (analyzer functions coalesced with
//   .pdata, plus .pdata-only ranges) and then, for each range, asks the index for
//   a record with that exact [begin,end). A hit is used; a MISS falls straight
//   through to the live disassembly of that one range. So:
//
//     * a stale, partial, or differently-built index cannot remove a function
//       from the answer -- worst case every range misses and the command is
//       exactly as slow, and as correct, as it was before;
//     * the coverage numbers the verb prints (scanned bytes / % of exec section /
//       analyzer vs .pdata provenance) are still computed from the live scan set,
//       not read out of the cache, so the cache cannot quietly change them;
//     * whenever the cache was bypassed or only partly used, the command SAYS SO
//       on stdout. Silence means the answer came from the index and the index
//       matched the binary's sha256 and this exact tool build.
//
//   `--verify` runs both paths for every function and compares the extracted
//   traits field by field AND the resulting predicate verdicts. That is the
//   check that keeps the two evaluators (live `EvalWherePred` over std::set, and
//   `idx::EvalIndexed` over mapped sorted spans) from silently drifting apart.
// ---------------------------------------------------------------------------

#include "platform_compat.h"
#include "help/Help.h"   // UsageHint: usage errors exit 2 and point at `reverseme help <verb>`
#define REVERSEME_BINCACHE_IMPL 1
#include "BinaryCache.h"
#include "sha256.h"        // rm_sha256_hex_file — replaces the bcrypt-backed annot::Sha256File

#include <thread>
#include <atomic>
#include <mutex>
#include <chrono>

namespace idx {

// ---------------------------------------------------------------------------
// FnTraits  <->  on-disk record
// ---------------------------------------------------------------------------

// A function's traits, flattened for the writer. Produced by a worker thread,
// consumed serially by the Builder (which owns the string pool and is not
// thread-safe by design).
struct Packed {
    uint32_t begin = 0, end = 0, size = 0, indirect = 0, insns = 0, flags = 0;
    int64_t  constRetVal = 0;
    std::vector<int64_t> span[bincache::SP_COUNT];
    std::vector<std::string> strs;
    bool filled = false;
};

inline void PackTraits(const FnTraits& t, uint32_t begin, uint32_t end, bool fromAnalyzer, Packed& p) {
    p.begin = begin; p.end = end;
    p.size = t.size; p.indirect = t.indirect; p.insns = t.insns;
    p.constRetVal = t.constRetVal;
    p.flags = 0;
    if (t.onlyRet)     p.flags |= bincache::FF_ONLY_RET;
    if (t.constRet)    p.flags |= bincache::FF_CONST_RET;
    if (t.thunk)       p.flags |= bincache::FF_THUNK;
    if (t.hasBackEdge) p.flags |= bincache::FF_BACK_EDGE;
    if (fromAnalyzer)  p.flags |= bincache::FF_FROM_ANALYZER;
    // std::set iterates ascending, which is exactly the order the reader's
    // binary search needs; no sort is performed here so that a future container
    // change cannot silently produce an unsorted span.
    auto cp64 = [](const std::set<int64_t>& s, std::vector<int64_t>& v) { v.assign(s.begin(), s.end()); };
    auto cp32 = [](const std::set<uint32_t>& s, std::vector<int64_t>& v) { v.clear(); v.reserve(s.size()); for (uint32_t x : s) v.push_back((int64_t)x); };
    cp64(t.dispAll, p.span[bincache::SP_DISP_ALL]);
    cp64(t.dispR,   p.span[bincache::SP_DISP_R]);
    cp64(t.dispW,   p.span[bincache::SP_DISP_W]);
    cp64(t.imms,    p.span[bincache::SP_IMM]);
    cp32(t.callTargets, p.span[bincache::SP_CALL]);
    cp64(t.vslots,  p.span[bincache::SP_VSLOT]);
    cp32(t.globals, p.span[bincache::SP_GLOBAL]);
    cp64(t.bitSet,  p.span[bincache::SP_BITSET]);
    cp64(t.bitTest, p.span[bincache::SP_BITTEST]);
    p.strs = t.strings;
    p.filled = true;
}

inline void Append(bincache::Builder& B, const Packed& p) {
    bincache::FnEntry fe{};
    fe.begin = p.begin; fe.end = p.end; fe.size = p.size;
    fe.indirect = p.indirect; fe.insns = p.insns; fe.flags = p.flags;
    fe.constRetVal = p.constRetVal;
    for (int s = 0; s < bincache::SP_COUNT; ++s) B.addSpan(fe, s, p.span[s]);
    B.addStrings(fe, p.strs);
    B.fns.push_back(fe);
}

// Rebuild a FnTraits from a mapped record. Used ONLY by --verify (and by any
// future caller that genuinely needs the std::set form) -- the fast path never
// materialises sets, it queries the mapped spans directly.
inline void Unpack(const bincache::View& v, const bincache::FnEntry& fe, FnTraits& t) {
    t = FnTraits();
    t.size = fe.size; t.indirect = fe.indirect; t.insns = fe.insns;
    t.constRetVal = fe.constRetVal;
    t.onlyRet     = (fe.flags & bincache::FF_ONLY_RET)  != 0;
    t.constRet    = (fe.flags & bincache::FF_CONST_RET) != 0;
    t.thunk       = (fe.flags & bincache::FF_THUNK)     != 0;
    t.hasBackEdge = (fe.flags & bincache::FF_BACK_EDGE) != 0;
    auto ld64 = [&](int sp, std::set<int64_t>& s) { uint32_t n = 0; const int64_t* a = v.span(fe, sp, n);
        for (uint32_t i = 0; i < n; ++i) s.insert(a[i]); };
    auto ld32 = [&](int sp, std::set<uint32_t>& s) { uint32_t n = 0; const int64_t* a = v.span(fe, sp, n);
        for (uint32_t i = 0; i < n; ++i) s.insert((uint32_t)a[i]); };
    ld64(bincache::SP_DISP_ALL, t.dispAll);
    ld64(bincache::SP_DISP_R,   t.dispR);
    ld64(bincache::SP_DISP_W,   t.dispW);
    ld64(bincache::SP_IMM,      t.imms);
    ld32(bincache::SP_CALL,     t.callTargets);
    ld64(bincache::SP_VSLOT,    t.vslots);
    ld32(bincache::SP_GLOBAL,   t.globals);
    ld64(bincache::SP_BITSET,   t.bitSet);
    ld64(bincache::SP_BITTEST,  t.bitTest);
    for (uint32_t i = 0; i < fe.strCnt; ++i) { const char* s = v.str(fe, i); t.strings.push_back(s ? s : ""); }
    // Derived exactly as the live scanner derives it, so a round trip is identity.
    if (t.hasBackEdge) t.loopTripImms = t.imms;
}

// Field-by-field structural comparison. Returns "" when identical, else a
// human-readable list of every field that differs (never just the first).
inline std::string DiffTraits(const FnTraits& a, const FnTraits& b) {
    std::string d;
    auto setDiff = [&](const char* nm, const std::set<int64_t>& x, const std::set<int64_t>& y) {
        if (x == y) return;
        d += std::string(d.empty() ? "" : "; ") + nm + " differs (" + std::to_string(x.size()) + " vs " + std::to_string(y.size()) + ")"; };
    auto setDiff32 = [&](const char* nm, const std::set<uint32_t>& x, const std::set<uint32_t>& y) {
        if (x == y) return;
        d += std::string(d.empty() ? "" : "; ") + nm + " differs (" + std::to_string(x.size()) + " vs " + std::to_string(y.size()) + ")"; };
    auto sc = [&](const char* nm, long long x, long long y) {
        if (x == y) return;
        d += std::string(d.empty() ? "" : "; ") + nm + " " + std::to_string(x) + " vs " + std::to_string(y); };
    sc("size", a.size, b.size); sc("indirect", a.indirect, b.indirect); sc("insns", a.insns, b.insns);
    sc("onlyRet", a.onlyRet, b.onlyRet); sc("constRet", a.constRet, b.constRet);
    sc("constRetVal", a.constRetVal, b.constRetVal);
    sc("thunk", a.thunk, b.thunk); sc("hasBackEdge", a.hasBackEdge, b.hasBackEdge);
    setDiff("dispAll", a.dispAll, b.dispAll); setDiff("dispR", a.dispR, b.dispR); setDiff("dispW", a.dispW, b.dispW);
    setDiff("imms", a.imms, b.imms); setDiff("vslots", a.vslots, b.vslots);
    setDiff("bitSet", a.bitSet, b.bitSet); setDiff("bitTest", a.bitTest, b.bitTest);
    setDiff("loopTripImms", a.loopTripImms, b.loopTripImms);
    setDiff32("callTargets", a.callTargets, b.callTargets); setDiff32("globals", a.globals, b.globals);
    if (a.strings != b.strings)
        d += std::string(d.empty() ? "" : "; ") + "strings differ (" + std::to_string(a.strings.size()) + " vs " + std::to_string(b.strings.size()) + ")";
    return d;
}

// ---------------------------------------------------------------------------
// predicate evaluation straight off the mapped index
// ---------------------------------------------------------------------------
// This MIRRORS EvalWherePred(). It is a second implementation on purpose -- the
// point of the index is to avoid materialising std::sets -- and `--verify`
// exists precisely to prove the two agree on every function, not just on the
// ones that happened to match.
inline bool EvalIndexed(const WherePred& p, const bincache::View& v, const bincache::FnEntry& fe,
                        const std::string& fnName, const std::set<std::string>& fnTags) {
    bool hit = false;
    auto inSpan = [&](int sp) { return p.haveNum && v.has(fe, sp, p.num); };
    if      (p.key == "touches")  hit = inSpan(bincache::SP_DISP_ALL);
    else if (p.key == "reads")    hit = inSpan(bincache::SP_DISP_R);
    else if (p.key == "writes")   hit = inSpan(bincache::SP_DISP_W);
    else if (p.key == "imm")      hit = inSpan(bincache::SP_IMM);
    else if (p.key == "vcall")    hit = inSpan(bincache::SP_VSLOT);
    else if (p.key == "calls")    hit = p.haveNum && v.has(fe, bincache::SP_CALL,   (int64_t)(uint32_t)p.num);
    else if (p.key == "global")   hit = p.haveNum && v.has(fe, bincache::SP_GLOBAL, (int64_t)(uint32_t)p.num);
    else if (p.key == "string") { for (uint32_t i = 0; i < fe.strCnt; ++i) { const char* s = v.str(fe, i);
            if (s && WhereTextMatch(p, std::string(s))) { hit = true; break; } } }
    else if (p.key == "name")   hit = WhereTextMatch(p, rmnames::Bare(fnName));   // guesses match by their stored name
    else if (p.key == "tag")      hit = fnTags.count(p.val) != 0;
    else if (p.key == "size")     hit = p.haveNum && (p.cmpDir > 0 ? (int64_t)fe.size > p.num : p.cmpDir < 0 ? (int64_t)fe.size < p.num : (int64_t)fe.size == p.num);
    else if (p.key == "indirect") hit = p.haveNum && (p.cmpDir > 0 ? (int64_t)fe.indirect > p.num : p.cmpDir < 0 ? (int64_t)fe.indirect < p.num : (int64_t)fe.indirect == p.num);
    return p.neg ? !hit : hit;
}

// ---------------------------------------------------------------------------
// the scan set
// ---------------------------------------------------------------------------
// MIRRORS the construction inside RunDigest's --where block: analyzer functions,
// each widened to its coalesced .pdata extent when that extent contains it, plus
// every .pdata RUNTIME_FUNCTION that no analyzer range already covers.
//
// It is duplicated rather than shared because RunDigest is being edited
// concurrently and a large restructure there is not worth the risk. That is SAFE
// here and nowhere else: if the two ever disagree, the index simply has no
// record for the range RunDigest asks about, RunDigest disassembles it live, and
// the count of live-scanned ranges is printed. Divergence costs speed, never
// correctness.
inline void BuildScanSet(const std::vector<uint8_t>& img, const std::vector<decpp::Sec>& dSecs,
                         const NativeAnalyze::Report& rep,
                         std::vector<std::pair<uint32_t, uint32_t>>& scanSet,
                         std::vector<std::pair<uint32_t, uint32_t>>& analyzerRanges,
                         size_t& fromAnalyzer, size_t& fromPdata) {
    scanSet.clear(); analyzerRanges.clear(); fromAnalyzer = 0; fromPdata = 0;
    std::set<uint32_t> haveStart;
    for (auto& fe : rep.functions) {
        if (fe.endRva <= fe.beginRva || fe.endRva - fe.beginRva > 0x40000) continue;
        if (!haveStart.insert(fe.beginRva).second) continue;
        uint32_t b2 = fe.beginRva, e2 = fe.endRva, cs2 = 0, ce2 = 0;
        if (decpp::pdataBounds(img, dSecs, b2, cs2, ce2) && ce2 > e2 && cs2 <= b2 && b2 < ce2 && ce2 - b2 <= 0x40000) e2 = ce2;
        scanSet.push_back({ b2, e2 });
    }
    std::sort(scanSet.begin(), scanSet.end());
    analyzerRanges = scanSet;
    fromAnalyzer = scanSet.size();
    size_t pdOff = 0, nent = 0;
    if (decpp::pdataArray(img, dSecs, pdOff, nent))
        for (size_t i = 0; i < nent; ++i) {
            uint32_t pb = 0, pe2 = 0;
            std::memcpy(&pb, &img[pdOff + i * 12], 4); std::memcpy(&pe2, &img[pdOff + i * 12 + 4], 4);
            if (pe2 <= pb || pe2 - pb > 0x40000) continue;
            if (haveStart.count(pb)) continue;
            auto it = std::upper_bound(scanSet.begin(), scanSet.end(), std::make_pair(pb, (uint32_t)0xFFFFFFFFu));
            if (it != scanSet.begin()) { auto pv = *(it - 1); if (pb >= pv.first && pb < pv.second) continue; }
            haveStart.insert(pb); scanSet.push_back({ pb, pe2 }); ++fromPdata;
        }
    std::sort(scanSet.begin(), scanSet.end());
}

inline int JobsDefault(int jobs) {
    if (jobs > 0) return jobs > 32 ? 32 : jobs;
    // REVERSEME_JOBS env caps worker threads globally (CPU throttle).
    { const char* b = std::getenv("REVERSEME_JOBS");
      if (b && *b) { int e = atoi(b); if (e > 0) return e > 32 ? 32 : e; } }
    unsigned hw = std::thread::hardware_concurrency();
    int j = hw > 3 ? (int)(hw - 2) : 1;
    return j > 32 ? 32 : j;
}

// C.3: parallel trait extraction. One capstone handle PER THREAD (a csh is not
// safe to share) and a lock-free work index; the results land in a pre-sized
// vector so the output order is the scan-set order regardless of scheduling.
inline bool ScanSetParallel(const std::vector<uint8_t>& img, const std::vector<ExSec>& secs, uint64_t base,
                            const std::vector<std::pair<uint32_t, uint32_t>>& scanSet,
                            const std::vector<std::pair<uint32_t, uint32_t>>& analyzerRanges,
                            const std::map<uint32_t, std::string>& strAt,
                            int jobs, std::vector<Packed>& out, bool progress) {
    out.assign(scanSet.size(), Packed());
    std::atomic<size_t> next{ 0 };
    std::atomic<size_t> done{ 0 };
    std::atomic<int> failures{ 0 };
    auto worker = [&]() {
        csh h = 0;
        if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) { ++failures; return; }
        cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
        for (;;) {
            size_t i = next.fetch_add(1);
            if (i >= scanSet.size()) break;
            const auto& fr = scanSet[i];
            FnTraits t;
            ScanFnTraits(h, img, secs, base, fr.first, fr.second, strAt, t);
            bool fromA = std::binary_search(analyzerRanges.begin(), analyzerRanges.end(), fr);
            PackTraits(t, fr.first, fr.second, fromA, out[i]);
            size_t d = ++done;
            if (progress && (d % 2000 == 0)) fprintf(stderr, "  indexed %zu/%zu…\r", d, scanSet.size());
        }
        cs_close(&h);
    };
    int J = JobsDefault(jobs);
    if (J <= 1) worker();
    else { std::vector<std::thread> ts; for (int i = 0; i < J; ++i) ts.emplace_back(worker); for (auto& t : ts) t.join(); }
    if (progress) fprintf(stderr, "%50s\r", "");
    return failures.load() == 0;
}

// ---------------------------------------------------------------------------
// WhereCache -- what `digest --where` actually talks to
// ---------------------------------------------------------------------------
// Three jobs, in one object so RunDigest only grows a handful of lines:
//   1. open + validate the index for this exact binary and this exact tool build;
//   2. answer per-range lookups, counting hits and misses honestly;
//   3. when there was no usable index, record what the live scan found and write
//      one, so the NEXT query is fast. Building is a side effect of a query that
//      had to do the work anyway -- it never makes a first query slower than the
//      scan it already had to run, beyond the write itself.
// The indirect-edge region (IndirectEdges.h) for the functions already in B.
inline bool AddIndirect(bincache::Builder& B, const std::vector<uint8_t>& img, const std::vector<ExSec>& secs, uint64_t base, int jobs,
                        iedge::Stats* st = nullptr) {
    std::vector<std::pair<uint32_t, uint32_t>> ranges; for (auto& fe : B.fns) ranges.push_back({ fe.begin, fe.end });
    std::sort(ranges.begin(), ranges.end());
    if (!iedge::ComputeAll(img, secs, base, ranges, jobs, B.ind, st)) return false;
    B.h.flags |= bincache::HF_INDIRECT; return true;
}
inline bool AddIndirect(bincache::Builder& B, const std::string& pePath, uint64_t base) {
    std::vector<uint8_t> img; std::vector<ExSec> secs;
    if (pePath.empty() || !LoadPeImage(pePath, img, secs)) return false;
    return AddIndirect(B, img, secs, base, 0);
}

struct WhereCache {
    bincache::View view;
    bool   enabled = true;              // --no-cache turns this whole thing off
    bool   verify  = false;             // --verify: run BOTH paths and compare
    bool   autoBuild = true;
    std::string sha, idxPath, bypassWhy, pePathU8;
    uint64_t binSize = 0;
    size_t served = 0, liveScanned = 0;
    // --verify accounting
    size_t vChecked = 0, vTraitDiff = 0, vVerdictDiff = 0;
    std::vector<std::string> vDetail;
    // auto-build accumulation
    std::vector<Packed> pending;
    bool wroteIndex = false; std::string writeErr;
    bool builtNow = false;

    void open(const std::string& pePath) {
        pePathU8 = pePath;
        if (!enabled) { bypassWhy = "--no-cache"; return; }
        const char* nc = std::getenv("REVERSEME_NO_CACHE");
        if (nc && nc[0] == '1') {
            enabled = false; bypassWhy = "REVERSEME_NO_CACHE=1"; return; }
        std::error_code ec; binSize = (uint64_t)std::filesystem::file_size(std::filesystem::path(pePath), ec);
        if (ec) binSize = 0;
        sha = rm_sha256_hex_file(pePath.c_str());
        if (sha.empty()) { enabled = false; bypassWhy = "cannot hash the binary"; return; }
        idxPath = bincache::PathForSha(sha);
        if (!view.Open(sha, binSize)) bypassWhy = view.why;
        const char* na = std::getenv("REVERSEME_NO_AUTOINDEX");
        if (na && na[0] == '1') autoBuild = false;
    }

    // A record is only usable when BOTH ends of the range match what the caller
    // is about to scan. A same-start-different-end record describes a different
    // body and must not answer for this one.
    const bincache::FnEntry* get(uint32_t b, uint32_t e) {
        if (!view.ok) return nullptr;
        const bincache::FnEntry* fe = view.find(b);
        if (!fe || fe->end != e) return nullptr;
        if (!verify) ++served;         // in --verify mode nothing is "served": both paths run
        return fe;
    }

    void noteLive(uint32_t b, uint32_t e, const FnTraits& t, bool fromAnalyzer) {
        if (!verify) ++liveScanned;
        if (!enabled || view.ok || !autoBuild) return;
        Packed p; PackTraits(t, b, e, fromAnalyzer, p);
        pending.push_back(std::move(p));
    }

    void checkVerify(uint32_t rva, const bincache::FnEntry& fe, const FnTraits& live,
                     const std::vector<WherePred>& preds, const std::string& fnName,
                     const std::set<std::string>& tags) {
        ++vChecked;
        FnTraits cached; Unpack(view, fe, cached);
        std::string d = DiffTraits(live, cached);
        if (!d.empty()) { ++vTraitDiff; if (vDetail.size() < 40) {
            char b[64]; snprintf(b, sizeof b, "+0x%X", rva);
            vDetail.push_back(std::string("traits ") + b + ": " + d); } }
        for (auto& p : preds) {
            bool a = EvalWherePred(p, live, rva, fnName, tags);
            bool c = EvalIndexed(p, view, fe, fnName, tags);
            if (a != c) { ++vVerdictDiff; if (vDetail.size() < 40) {
                char b[96]; snprintf(b, sizeof b, "+0x%X", rva);
                vDetail.push_back(std::string("verdict ") + b + " on " + p.key + ":" + p.val
                                  + " live=" + (a ? "match" : "no") + " index=" + (c ? "match" : "no")); } }
        }
    }

    // Called once, after the scan loop, with the coverage numbers the verb
    // computed live. They are STORED, never used as a substitute for computing
    // them -- the index must not be able to change a reported coverage figure.
    void finish(uint64_t scannedBytes, uint64_t execBytes, uint32_t fromAnalyzer, uint32_t fromPdata,
                uint64_t imageBase) {
        if (!enabled || view.ok || !autoBuild || pending.empty()) return;
        bincache::Builder B;
        B.h.fileSize     = binSize;
        B.h.imageBase    = imageBase;
        B.h.scannedBytes = scannedBytes;
        B.h.execBytes    = execBytes;
        B.h.fromAnalyzer = fromAnalyzer;
        B.h.fromPdata    = fromPdata;
        for (auto& p : pending) Append(B, p);
        AddIndirect(B, pePathU8, imageBase);
        wroteIndex = B.Write(sha, writeErr);
        builtNow = true;
    }

    // The honesty line. Printed by `digest --where` before its result header.
    void report() const {
        if (!enabled) {
            printf("// NOTE: analysis cache BYPASSED (%s) -- every function was disassembled live.\n", bypassWhy.c_str());
            return;
        }
        if (view.ok && verify) {
            printf("// index: --verify — every function was BOTH disassembled live and looked up in %s; the answer printed below is the LIVE one.\n",
                   view.path.c_str());
        } else if (view.ok) {
            char when[32] = "?";
            { time_t t = (time_t)view.hdr->builtUnix; struct tm g; if (gmtime_s(&g, &t) == 0) strftime(when, sizeof when, "%Y-%m-%dT%H:%MZ", &g); }
            if (liveScanned == 0)
                printf("// index: %zu function(s) served from %s (built %s).\n", served, view.path.c_str(), when);
            else
                printf("// index: %zu of %zu function(s) served from %s (built %s); %zu range(s) were NOT in the index and were disassembled live.\n",
                       served, served + liveScanned, view.path.c_str(), when, liveScanned);
        } else {
            printf("// NOTE: analysis cache BYPASSED (%s) -- ran the full live scan, so this answer is exactly the uncached one.\n",
                   bypassWhy.c_str());
            if (builtNow && wroteIndex)
                printf("// wrote %s (%zu functions); the next --where on this binary will use it.\n", idxPath.c_str(), pending.size());
            else if (builtNow && !wroteIndex)
                printf("// could not write the index (%s); nothing was cached.\n", writeErr.c_str());
        }
        if (verify) {
            printf("// --verify: compared %zu function(s) both ways -- %zu trait difference(s), %zu predicate-verdict difference(s).\n",
                   vChecked, vTraitDiff, vVerdictDiff);
            if (vChecked == 0)
                printf("//   (nothing to compare: there was no usable index, so only the live path ran.)\n");
            for (auto& d : vDetail) printf("//   DIFF %s\n", d.c_str());
            if (vTraitDiff + vVerdictDiff > vDetail.size())
                printf("//   %zu more difference(s) suppressed.\n", vTraitDiff + vVerdictDiff - vDetail.size());
            if (vChecked && !vTraitDiff && !vVerdictDiff)
                printf("//   PASS: the index and the live scan are identical on every function and every predicate.\n");
        }
    }
};

} // namespace idx

// ---------------------------------------------------------------------------
//  rm index <module>  --  build (or re-build) the persistent analysis index
// ---------------------------------------------------------------------------
//   index <module> [--jobs N] [--force] [--verify] [--dll <path>]
//
// Second run on an unchanged binary is a no-op: the sha256 in the header still
// matches the file on disk and the tool build is the same, so there is nothing
// to do and it says so instead of silently rewriting 20 MB.
static int RunIndex(int argc, char** argv) {
    std::string dllOverride; int jobs = 0; bool force = false, doVerify = false, quiet = false;
    std::vector<std::string> pos;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if      (a == "--jobs" && i + 1 < argc) jobs = atoi(argv[++i]);
        else if (a == "--force" || a == "--rebuild") force = true;
        else if (a == "--verify") doVerify = true;
        else if (a == "--quiet")  quiet = true;
        else if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i];
        else pos.push_back(a); }
    if (pos.empty()) { std::cerr << "usage: reverseme index <module> [--jobs N] [--force] [--verify] [--dll <path>]\n"; return rmhelp::UsageHint("index"); }

    std::string moduleName = ResolveModuleName(pos[0]);
    std::string path; uint64_t base = 0;      // UTF-8 path (de-widened; libstdc++ ifstream needs narrow)
    if (!dllOverride.empty()) { path = dllOverride; if (!ReadPeImageBase(path, base)) { std::cerr << "[ERROR] can't read --dll path\n"; return 2; } }
    else if (!FindModulePath(moduleName, path, base)) { std::cerr << "[ERROR] couldn't find " << moduleName << " on disk. Pass --dll <path>.\n"; return 2; }

    std::error_code ec;
    uint64_t binSize = (uint64_t)std::filesystem::file_size(std::filesystem::path(path), ec);
    if (ec) binSize = 0;
    auto t0 = std::chrono::steady_clock::now();
    std::string sha = rm_sha256_hex_file(path.c_str());
    if (sha.empty()) { std::cerr << "[ERROR] cannot hash " << path << "; refusing to write an index that is not pinned to a build.\n"; return 2; }
    auto tHash = std::chrono::steady_clock::now();

    printf("index %s\n", moduleName.c_str());
    printf("  binary     %s\n", path.c_str());
    printf("  sha256     %s… (%llu bytes)\n", sha.substr(0, 16).c_str(), (unsigned long long)binSize);
    printf("  index      %s\n", bincache::PathForSha(sha).c_str());

    // Already current? Then this is a no-op unless --force / --verify says otherwise.
    bool upToDate = false;
    {
        bincache::View v;
        if (v.Open(sha, binSize)) {
            char when[32] = "?";
            { time_t t = (time_t)v.hdr->builtUnix; struct tm g; if (gmtime_s(&g, &t) == 0) strftime(when, sizeof when, "%Y-%m-%dT%H:%M:%SZ", &g); }
            upToDate = true;
            printf("  UP TO DATE — the sha256 in the index header matches the file on disk and the tool build is unchanged; nothing to do.\n");
            printf("             %u function(s), built %s, %llu bytes on disk.\n",
                   v.hdr->fnCount, when, (unsigned long long)v.hdr->totalSize);
            if (!force && !doVerify) { printf("             (use --force to rebuild anyway, --verify to re-check it against a live scan.)\n"); return 0; }
            if (force) printf("  rebuilding — --force\n");
            else       printf("  --verify   checking the EXISTING index against a fresh live scan (not rebuilding).\n");
        } else {
            printf("  rebuilding — %s\n", v.why.c_str());
        }
    }
    const bool rebuild = !upToDate || force;

    std::string pe = path, err;
    NativeAnalyze::Report rep;
    if (!NativeAnalyze::Analyze(pe, rep, err)) { std::cerr << "[ERROR] analyze failed: " << err << "\n"; return 3; }
    std::vector<uint8_t> img; std::vector<ExSec> secs;
    if (!LoadPeImage(path, img, secs)) { std::cerr << "[ERROR] couldn't load PE image bytes\n"; return 2; }
    std::vector<decpp::Sec> dSecs; for (auto& s : secs) dSecs.push_back({ s.va, 0u, s.rp, s.rs, s.ch });
    std::map<uint32_t, std::string> strAt;
    for (auto& se : rep.strings) if (se.value.size() >= 4) strAt[se.rva] = se.value;
    AddRecordStrings(img, secs, base, strAt);   // MUST match RunDigest's whereStrAt
    auto tAnalyze = std::chrono::steady_clock::now();

    std::vector<std::pair<uint32_t, uint32_t>> scanSet, analyzerRanges;
    size_t fromAnalyzer = 0, fromPdata = 0;
    idx::BuildScanSet(img, dSecs, rep, scanSet, analyzerRanges, fromAnalyzer, fromPdata);
    uint64_t scannedBytes = 0; for (auto& r : scanSet) scannedBytes += (r.second - r.first);
    uint64_t execBytes = 0;    for (auto& s : secs) if (s.ch & 0x20000000u) execBytes += s.rs;

    int J = idx::JobsDefault(jobs);
    printf("  scanning   %zu range(s) (%zu analyzer + %zu .pdata-only), %llu of %llu executable byte(s) (%.1f%%), %d job(s)…\n",
           scanSet.size(), fromAnalyzer, fromPdata, (unsigned long long)scannedBytes, (unsigned long long)execBytes,
           execBytes ? 100.0 * (double)scannedBytes / (double)execBytes : 0.0, J);

    auto ms = [](auto a, auto b) { return (double)std::chrono::duration_cast<std::chrono::milliseconds>(b - a).count(); };
    auto tScan = tAnalyze, tWrite = tAnalyze;
    if (rebuild) {
        std::vector<idx::Packed> packed;
        bool scanOk = idx::ScanSetParallel(img, secs, base, scanSet, analyzerRanges, strAt, J, packed, !quiet);
        if (!scanOk) { std::cerr << "[ERROR] capstone init failed in a worker; refusing to write a partial index.\n"; return 4; }
        tScan = std::chrono::steady_clock::now();

        bincache::Builder B;
        B.h.fileSize = binSize; B.h.imageBase = base;
        B.h.scannedBytes = scannedBytes; B.h.execBytes = execBytes;
        B.h.fromAnalyzer = (uint32_t)fromAnalyzer; B.h.fromPdata = (uint32_t)fromPdata;
        for (auto& p : packed) { if (!p.filled) { std::cerr << "[ERROR] a range was never scanned; refusing to write a partial index.\n"; return 4; } idx::Append(B, p); }
        iedge::Stats ist;
        if (!idx::AddIndirect(B, img, secs, base, J, &ist)) { std::cerr << "[ERROR] indirect-edge pass failed (capstone); refusing to write an index without it.\n"; return 4; }
        printf("  indirect   %zu edge(s): %zu vtable slot, %zu vcall (exact), %zu vcall candidate, %zu fn-ptr table, %zu address-taken, %zu data_ptr\n"
               "             %zu RTTI vtable(s), %zu fn-ptr table(s), %zu this-typed method(s); %zu vcall site(s): %zu exact, %zu candidate set(s) (of %zu through a this-typed `this`)\n",
               B.ind.size(), ist.byKind[iedge::K_VTSLOT], ist.byKind[iedge::K_VCALL], ist.byKind[iedge::K_VCAND], ist.byKind[iedge::K_TABLE],
               ist.byKind[iedge::K_ADDR], ist.byKind[iedge::K_DATAPTR], ist.vtables, ist.tables, ist.thisTyped, ist.vsites, ist.vexact, ist.vcand, ist.vthis);
        std::string werr;
        if (!B.Write(sha, werr)) { std::cerr << "[ERROR] cannot write index: " << werr << "\n"; return 5; }
        tWrite = std::chrono::steady_clock::now();
    }

    bincache::View v2;
    if (!v2.Open(sha, binSize)) { std::cerr << "[ERROR] the index will not re-open: " << v2.why << "\n"; return 5; }
    if (rebuild) {
        printf("  WROTE      %u function(s), %llu bytes.\n", v2.hdr->fnCount, (unsigned long long)v2.hdr->totalSize);
        printf("  timing     sha256 %.0f ms | analyze+load %.0f ms | scan %.0f ms | write %.0f ms | total %.0f ms\n",
               ms(t0, tHash), ms(tHash, tAnalyze), ms(tAnalyze, tScan), ms(tScan, tWrite), ms(t0, tWrite));
    }

    if (doVerify) {
        // Round-trip proof: disassemble every range AGAIN and compare the mapped
        // record field-by-field with what the live scanner produces. This is what
        // makes "the index is what the scanner said" a checked claim rather than
        // an assumption about the serializer.
        printf("  --verify   re-scanning every range and comparing field by field…\n");
        std::vector<idx::Packed> again;
        idx::ScanSetParallel(img, secs, base, scanSet, analyzerRanges, strAt, J, again, !quiet);
        size_t checked = 0, missing = 0, diff = 0; std::vector<std::string> detail;
        for (size_t i = 0; i < scanSet.size(); ++i) {
            const bincache::FnEntry* fe = v2.find(scanSet[i].first);
            if (!fe || fe->end != scanSet[i].second) { ++missing;
                if (detail.size() < 20) { char b[64]; snprintf(b, sizeof b, "+0x%X: no record in the index", scanSet[i].first); detail.push_back(b); }
                continue; }
            ++checked;
            // Compare the packed live form against the packed form of the record.
            idx::Packed fromIdx;
            { FnTraits t; idx::Unpack(v2, *fe, t);
              idx::PackTraits(t, fe->begin, fe->end, (fe->flags & bincache::FF_FROM_ANALYZER) != 0, fromIdx); }
            const idx::Packed& L = again[i];
            std::string d;
            if (L.size != fromIdx.size)         d += "size ";
            if (L.indirect != fromIdx.indirect) d += "indirect ";
            if (L.insns != fromIdx.insns)       d += "insns ";
            if (L.flags != fromIdx.flags)       d += "flags ";
            if (L.constRetVal != fromIdx.constRetVal) d += "constRetVal ";
            for (int s = 0; s < bincache::SP_COUNT; ++s)
                if (L.span[s] != fromIdx.span[s]) { char nb[24]; snprintf(nb, sizeof nb, "span%d ", s); d += nb; }
            if (L.strs != fromIdx.strs) d += "strings ";
            if (!d.empty()) { ++diff;
                if (detail.size() < 20) { char b[64]; snprintf(b, sizeof b, "+0x%X: ", scanSet[i].first); detail.push_back(std::string(b) + d); } }
        }
        {   // the indirect-edge region, recomputed from the indexed ranges
            bincache::Builder IB; for (uint32_t i = 0; i < v2.hdr->fnCount; ++i) IB.fns.push_back(v2.fns[i]);
            idx::AddIndirect(IB, img, secs, base, J);
            std::sort(IB.ind.begin(), IB.ind.end(), [](const bincache::IndRec& a, const bincache::IndRec& b) {
                return a.src != b.src ? a.src < b.src : a.dst != b.dst ? a.dst < b.dst : a.kind != b.kind ? a.kind < b.kind
                     : a.site != b.site ? a.site < b.site : a.aux != b.aux ? a.aux < b.aux : a.slot < b.slot; });
            bool same = IB.ind.size() == v2.hdr->indCount &&
                        (IB.ind.empty() || memcmp(IB.ind.data(), v2.ind, IB.ind.size() * sizeof(bincache::IndRec)) == 0);
            printf("  --verify   indirect edges: %zu recomputed vs %llu indexed -- %s\n", IB.ind.size(),
                   (unsigned long long)v2.hdr->indCount, same ? "identical" : "DIFFERENT");
            if (!same) ++diff;
        }
        printf("  --verify   %zu range(s) compared, %zu missing from the index, %zu with ANY difference.\n",
               checked, missing, diff);
        for (auto& d : detail) printf("             DIFF %s\n", d.c_str());
        if (missing + diff > detail.size()) printf("             %zu more suppressed.\n", missing + diff - detail.size());
        if (!missing && !diff) printf("             PASS — the index reproduces the live scan exactly.\n");
        else return 6;
    }
    return 0;
}
