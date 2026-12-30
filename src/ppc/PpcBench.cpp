#include "PpcBench.h"
#include "PpcAnalysis.h"
#include "PpcMap.h"
#include "PpcFmt.h"
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <set>

namespace ppc {

namespace {

struct Cov { uint64_t inTable = 0, words = 0, valid = 0, zero = 0, invalidInFn = 0, invalidOutFn = 0, inThunk = 0; };

Cov Coverage(const Analysis& A) {
    Cov c; const Image& im = *A.img;
    for (auto& s : im.secs) {
        if (!s.exec()) continue;
        uint32_t len = std::min(s.rawsize, s.vsize ? s.vsize : s.rawsize);
        const uint8_t* p = im.at(s.va, 4); if (!p) continue;
        for (uint32_t o = 0; o + 4 <= len; o += 4) {
            uint32_t w = Be32(p + o); c.words++;
            { bool tab = false; for (auto& t : A.tables) if (s.va + o >= t.table && s.va + o < t.table + 4 * t.targets.size()) { tab = true; break; }
              if (tab) { c.inTable++; continue; } }
            if (Decode(w, im.va(s.va + o)).valid()) { c.valid++; continue; }
            if (w == 0) { c.zero++; continue; }
            const Fn* f = A.fnAt(s.va + o);
            if (f && (f->how & DF_THUNK)) c.inThunk++;
            else if (f) c.invalidInFn++; else c.invalidOutFn++;
        }
    }
    return c;
}

struct Score { size_t tp = 0, fp = 0, fn = 0; double p() const { return tp + fp ? 100.0 * tp / (tp + fp) : 0; } double r() const { return tp + fn ? 100.0 * tp / (tp + fn) : 0; } };

Score Compare(const std::set<uint32_t>& found, const std::set<uint32_t>& truth, std::vector<uint32_t>* fps, std::vector<uint32_t>* fns) {
    Score s;
    for (uint32_t a : found) { if (truth.count(a)) s.tp++; else { s.fp++; if (fps && fps->size() < 40) fps->push_back(a); } }
    for (uint32_t a : truth) if (!found.count(a)) { s.fn++; if (fns && fns->size() < 40) fns->push_back(a); }
    return s;
}

}  // namespace

int RunBench(const std::string& pePath, const std::string& mapPath, bool json, bool verbose) {
    std::string err;
    auto t0 = std::chrono::steady_clock::now();
    auto im = Image::Get(pePath, err);
    if (!im) { fprintf(stderr, "[ERROR] %s\n", err.c_str()); return 2; }
    auto A = BuildAnalysis(im);
    double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    std::map<uint32_t, MapSym> map;
    bool haveMap = !mapPath.empty() && ReadMapFunctions(mapPath, map);
    std::set<uint32_t> truthFn, truthAll, pd, found, foundAll;
    for (auto& kv : map) { truthAll.insert(kv.first); if (!kv.second.funclet) truthFn.insert(kv.first); }
    for (auto& r : im->pdata) pd.insert(im->va(r.begin));
    size_t funclets = 0, thunks = 0, bytesCovered = 0;
    for (auto& f : A->fns) {
        foundAll.insert(im->va(f.b));
        if (f.how & DF_FUNCLET) { funclets++; continue; }
        found.insert(im->va(f.b));
        if (f.how & DF_THUNK) thunks++;
        bytesCovered += f.e - f.b;
    }
    Cov cov = Coverage(*A);
    // call-graph sanity
    size_t calls = 0, callsToStart = 0, callsToThunk = 0, callsMid = 0, callsNone = 0, tails = 0, tailsToStart = 0;
    std::vector<uint32_t> badCalls, badT;
    for (auto& e : A->edges) {
        const Fn* t = A->fnAt(e.target);
        bool isStart = t && t->b == e.target;
        if (e.kind == EK_CALL) {
            calls++;
            if (isStart) { callsToStart++; if (t->how & DF_THUNK) callsToThunk++; }
            else if (t) { callsMid++; if (badCalls.size() < 20) badCalls.push_back(e.site); badT.push_back(e.target); }
            else callsNone++;
        } else if (e.kind == EK_TAIL) { tails++; if (isStart) tailsToStart++; }
    }
    std::vector<uint32_t> fps, fns, pfps, pfns;
    Score sFound = Compare(found, truthFn, &fps, &fns);
    Score sPd = Compare(pd, truthFn, &pfps, &pfns);
    Score sAll = Compare(foundAll, truthAll, nullptr, nullptr);
    Score fnMissLeaf;
    printf("// ppc bench  %s  (%.2fs)\n", pePath.c_str(), secs);
    printf("image: base 0x%X, %zu sections, %zu .pdata entries, entry 0x%X\n", (unsigned)im->base, im->secs.size(), im->pdata.size(), im->va(im->entry));
    printf("decoder: %llu text words: %llu valid (%.3f%%), %llu inline jump-table words (data), %llu zero padding, %llu in import thunks, %llu undecodable inside functions, %llu undecodable outside\n",
           (unsigned long long)cov.words, (unsigned long long)cov.valid, cov.words ? 100.0 * cov.valid / cov.words : 0.0, (unsigned long long)cov.inTable,
           (unsigned long long)cov.zero, (unsigned long long)cov.inThunk, (unsigned long long)cov.invalidInFn, (unsigned long long)cov.invalidOutFn);
    printf("functions: %zu discovered (%zu pdata, %zu thunks, %zu funclets), %zu code bytes\n", A->fns.size(), im->pdata.size(), thunks, funclets, bytesCovered);
    printf("call graph: %zu bl calls: %zu to a function start (%zu to import thunks), %zu into the middle of a function, %zu to no function; %zu tail branches (%zu to a start)\n",
           calls, callsToStart, callsToThunk, callsMid, callsNone, tails, tailsToStart);
    { size_t k[8] = {0}; for (auto& r : A->refs) if (r.kind < 8) k[r.kind]++;
      size_t tt = 0; for (auto& t : A->tables) tt += t.targets.size();
      printf("xrefs: %zu (call %zu, tail %zu, cond-jump %zu, address-formed %zu, read %zu, write %zu, data pointer %zu); %zu jump tables (%zu targets); %zu strings; %zu EH records\n",
             A->refs.size(), k[RK_CALL], k[RK_TAIL], k[RK_JUMP], k[RK_ADDR], k[RK_READ], k[RK_WRITE], k[RK_DATA], A->tables.size(), tt, A->strings.size(), A->eh.size()); }
    if (haveMap) {
        printf("map truth: %zu function symbols (%zu funclets)\n", truthAll.size(), truthAll.size() - truthFn.size());
        printf("  .pdata only : precision %.2f%%  recall %.2f%%  (tp %zu fp %zu fn %zu)\n", sPd.p(), sPd.r(), sPd.tp, sPd.fp, sPd.fn);
        printf("  discovered  : precision %.2f%%  recall %.2f%%  (tp %zu fp %zu fn %zu)\n", sFound.p(), sFound.r(), sFound.tp, sFound.fp, sFound.fn);
        printf("  incl. funclets vs all map functions: precision %.2f%%  recall %.2f%%\n", sAll.p(), sAll.r());
        size_t byHow[8] = {0}, byHowTp[8] = {0};
        for (auto& f : A->fns) { if (f.how & DF_FUNCLET) continue; uint32_t va = im->va(f.b);
            int k = (f.how & DF_PDATA) ? 0 : (f.how & DF_THUNK) ? 1 : (f.how & DF_CALL) ? 2 : (f.how & DF_TAIL) ? 3 : (f.how & DF_ENTRY) ? 4 : (f.how & DF_PTR) ? 5 : 6;
            byHow[k]++; if (truthFn.count(va)) byHowTp[k]++; }
        static const char* nm[] = {"pdata", "thunk", "bl target", "tail target", "entry", "pointer", "gap sweep"};
        for (int k = 0; k < 7; k++) if (byHow[k]) printf("    %-12s %7zu found, %.2f%% correct\n", nm[k], byHow[k], 100.0 * byHowTp[k] / byHow[k]);
        if (verbose) {
            std::map<std::string, size_t> hist; std::map<std::string, uint32_t> ex;
            for (size_t i = 0; i < A->fns.size(); i++) { const Fn& f = A->fns[i];
                if ((f.how & DF_FUNCLET) || truthFn.count(im->va(f.b)) || (f.how & DF_PDATA)) continue;
                Insn pv; std::string pk = "-"; uint32_t r = f.b; while (r > 0) { r -= 4; uint32_t w; if (!im->u32(r, w)) break; if (w) { pv = Decode(w, im->va(r)); pk = pv.valid() ? FullMnemonic(pv) : "data"; break; } }
                Insn first; Fetch(*im, f.b, first);
                char k[160]; snprintf(k, sizeof k, "how=%X prev=%s len=%u first=%s", f.how, pk.c_str(), std::min<uint32_t>((f.e - f.b) / 4, 6), first.mnem);
                hist[k]++; ex[k] = im->va(f.b); }
            std::vector<std::pair<size_t, std::string>> hv; for (auto& kv : hist) hv.push_back({kv.second, kv.first});
            std::sort(hv.rbegin(), hv.rend());
            printf("  false-positive classes:\n"); for (size_t i = 0; i < hv.size() && i < 25; i++) printf("    %6zu  %s  e.g. %X\n", hv[i].first, hv[i].second.c_str(), ex[hv[i].second]);
            printf("  sample false positives:"); for (auto a : fps) { auto it = map.find(a); printf(" %X", a); (void)it; } printf("\n");
            printf("  sample misses:"); for (auto a : fns) printf(" %X(%s)", a, map[a].name.substr(0, 24).c_str()); printf("\n");
            printf("  calls into mid-function:"); for (size_t i = 0; i < badCalls.size(); i++) { const Fn* t = A->fnAt(badT[i]); printf(" %X->%X(in %X how %X)", im->va(badCalls[i]), im->va(badT[i]), t ? im->va(t->b) : 0, t ? t->how : 0); } printf("\n");
        }
    }
    (void)json;
    return 0;
}

}  // namespace ppc
