#include "PpcDiscover.h"
#include <algorithm>
#include <mutex>

namespace ppc {
using namespace disc;

namespace {

// the word before `t` ends the previous function: zero padding or an unconditional terminator
bool PrevIsBoundary(const Image& im, uint32_t t) {
    if (t < 4) return false;
    uint32_t w;
    if (!im.u32(t - 4, w)) return false;
    if (w == 0) return true;
    Insn in = Decode(w, im.va(t - 4));
    return in.valid() && (IsReturn(in) || IsUncondBranch(in)) && !in.lk;
}

// collect call/tail/pointer candidate starts: rva -> DF_* bits
void Candidates(const Image& im, const std::vector<Span>& spans, const std::vector<RawBr>& br,
                std::map<uint32_t, uint32_t>& c) {
    auto exec = [&](uint32_t r) { for (auto& s : spans) if (r >= s.b && r < s.e) return true; return false; };
    for (auto& b : br) {
        if (!b.lk && b.cond) continue;
        uint32_t t = b.target;
        if ((t & 3) || !exec(t)) continue;
        if (auto p = im.pdataAt(t)) if (p->begin != t) { if (b.lk) c[t] |= DF_CALL | DF_ALT; continue; }
        if (b.lk) c[t] |= DF_CALL;
        else if (!(b.site >= t && b.site < t + 4)) {                   // plain b: remember as tail candidate
            if (!PrevIsBoundary(im, t)) continue;
            const RtFn* from = im.pdataAt(b.site);
            if (from && t >= from->begin && t < from->end()) continue; // inside its own pdata function
            c[t] |= DF_TAIL;
        }
    }
}

void PtrCandidates(const Image& im, const std::vector<Span>& spans, std::map<uint32_t, uint32_t>& c) {
    uint32_t lo = spans.empty() ? 0 : spans.front().b, hi = spans.empty() ? 0 : spans.back().e;
    for (auto& s : im.secs) {
        if (s.exec() || s.rawsize < 4) continue;
        const uint8_t* p = im.at(s.va, 4);
        if (!p) continue;
        uint32_t n = std::min(s.rawsize, s.vsize ? s.vsize : s.rawsize) / 4;
        for (uint32_t i = 0; i < n; i++) {
            uint32_t v = Be32(p + i * 4);
            if (v < im.base + lo || v >= im.base + hi || (v & 3)) continue;
            c[v - (uint32_t)im.base] |= DF_PTR;
        }
    }
}

}  // namespace

std::shared_ptr<Analysis> BuildAnalysis(std::shared_ptr<const Image> img) {
    auto A = std::make_shared<Analysis>();
    A->img = img;
    const Image& im = *img;
    auto spans = ExecSpans(im);
    FindThunks(im, spans, A->thunks);
    std::vector<Fn> fixed;
    for (auto& r : im.pdata) { Fn f; f.b = r.begin; f.e = r.end(); f.how = DF_PDATA; f.prolog = r.prolog; f.eh = r.eh; fixed.push_back(f); }
    for (auto& t : A->thunks) { Fn f; f.b = t.rva; f.e = t.rva + 16; f.how = DF_THUNK; fixed.push_back(f); }
    std::sort(fixed.begin(), fixed.end(), [](const Fn& a, const Fn& b) { return a.b < b.b; });
    // drop pdata entries that overlap a predecessor (corrupt data), keep order
    { std::vector<Fn> k; for (auto& f : fixed) { if (!k.empty() && f.b < k.back().e) continue; k.push_back(f); } fixed.swap(k); }
    auto raw = ScanBranches(im, spans);
    std::map<uint32_t, uint32_t> cand;
    Candidates(im, spans, raw, cand);
    if (im.entry) cand[im.entry] |= DF_ENTRY;
    std::map<uint32_t, uint32_t> ptrs;
    PtrCandidates(im, spans, ptrs);
    std::set<uint32_t> starts;
    for (auto& f : fixed) starts.insert(f.b);
    // tail-branch targets are provenance only: a `b` back into a gap function (a loop) must not split it
    for (auto& c : cand) if (!(c.second & DF_ALT) && (c.second & ~DF_TAIL)) starts.insert(c.first);
    std::vector<uint32_t> sv(starts.begin(), starts.end());
    std::vector<Fn> out = fixed;
    size_t fi = 0;
    for (auto& sp : spans) {
        uint32_t cur = sp.b;
        while (cur < sp.e) {
            while (fi < fixed.size() && fixed[fi].e <= cur) fi++;
            if (fi < fixed.size() && fixed[fi].b <= cur) { cur = fixed[fi].e; continue; }
            uint32_t w = Be32(sp.p + (cur - sp.b));
            if (w == 0) { cur += 4; continue; }
            uint32_t nextFixed = fi < fixed.size() ? fixed[fi].b : sp.e;
            auto it = std::upper_bound(sv.begin(), sv.end(), cur);
            uint32_t limit = std::min({nextFixed, sp.e, it == sv.end() ? sp.e : *it});
            Extent x = ExtentFrom(im, cur, limit, starts);
            if (x.bad || x.end <= cur) { cur += 4; continue; }
            if (!x.terminated && x.end - cur <= 8 && !cand.count(cur)) { cur += 4; continue; }   // data prefix before a function
            Fn f; f.b = cur; f.e = x.end;
            auto ci = cand.find(cur);
            f.how = ci != cand.end() ? ci->second : DF_GAP;
            out.push_back(f);
            cur = x.end;
        }
    }
    for (auto& c : cand) if (c.second & DF_ALT) {
        const RtFn* p = im.pdataAt(c.first);
        if (!p) continue;
        Fn f; f.b = c.first; f.e = p->end(); f.how = c.second; f.parent = p->begin; out.push_back(f);
    }
    std::sort(out.begin(), out.end(), [](const Fn& a, const Fn& b) { return a.b < b.b; });
    for (auto& f : out) { auto pi = ptrs.find(f.b); if (pi != ptrs.end()) f.how |= DF_PTR; }
    A->fns.swap(out);
    FinishAnalysis(*A, raw);
    return A;
}

std::shared_ptr<const Analysis> GetAnalysis(const std::string& path, std::string& err) {
    static std::mutex mu; static std::map<std::string, std::shared_ptr<const Analysis>> cache;
    std::lock_guard<std::mutex> g(mu);
    auto it = cache.find(path);
    if (it != cache.end()) return it->second;
    auto im = Image::Get(path, err);
    if (!im) return nullptr;
    auto a = BuildAnalysis(im);
    cache[path] = a;
    return a;
}

}  // namespace ppc
