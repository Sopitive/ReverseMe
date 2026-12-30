#pragma once
// ---------------------------------------------------------------------------
// CallGraph.h  --  callers / callees / calltree / callpath, NATIVE, from the index
//
// WHY THIS EXISTS
//   `callees`, `calltree`, `callpath` and `xref` were the last verbs that still
//   needed the Ghidra bridge. Meanwhile the trait index (.reverseme/cache/*.idx)
//   has carried every function's direct call targets since C.1 -- the same
//   edges Ghidra would report -- and `digest --where calls:X` was already
//   answering "who calls X" from it in half a second. Nothing joined those two
//   facts, so an agent on Linux, or on Windows with the bridge cold, either
//   walked the graph one `--where calls:` at a time or gave up. Building the
//   in-degree of 36 callees by hand this way took 36 invocations; this header
//   answers it in one.
//
// WHAT THE GRAPH IS, EXACTLY
//   Direct `call imm` and tail-`jmp imm` edges, as recorded by ScanFnTraits at
//   index-build time (out/in), PLUS the indirect edges of IndirectEdges.h
//   (iout/iin): vtable slots, virtual calls with a locally known vtable,
//   this-typed candidate sets, function-pointer tables and address-taken
//   functions, each labelled with its kind. Calls through pointers with no
//   static evidence are still absent, so a missing path is not proof of
//   unreachability -- `reach` says so. Edge targets are call-site targets, which
//   for a direct call is the callee's start; a target that is not an indexed
//   function start (a .pdata continuation, or code outside any range) is kept
//   as a leaf and printed as such rather than dropped.
//
// NAMES
//   The index carries no names. Names come from the annotation store (`tag
//   --name`, `registrations --apply`) via LoadProjectLabels, else `sub_<VA>`.
// ---------------------------------------------------------------------------

#include <string>
#include <vector>
#include <map>
#include <unordered_map>
#include <set>
#include <deque>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include "BinaryCache.h"

namespace cg {

struct Graph {
    std::unordered_map<uint32_t, std::vector<uint32_t>> out, in;
    std::unordered_map<uint32_t, uint32_t> size;          // fn start -> size (0 == not an indexed start)
    size_t edges = 0;
    // INDIRECT edges (IndirectEdges.h; index region IndRec): by source and by target.
    // `iout` has no data edges (vtable slots have no source function).
    std::unordered_map<uint32_t, std::vector<bincache::IndRec>> iout, iin;
    size_t iedges = 0; bool haveIndirect = false;

    void Load(const bincache::View& v) {
        out.clear(); in.clear(); size.clear(); edges = 0;
        for (uint32_t i = 0; i < v.hdr->fnCount; ++i) {
            const bincache::FnEntry& fe = v.fns[i];
            size[fe.begin] = fe.size;
            uint32_t n = 0; const int64_t* a = v.span(fe, bincache::SP_CALL, n);
            auto& o = out[fe.begin];
            for (uint32_t k = 0; k < n; ++k) {
                uint32_t t = (uint32_t)a[k];
                o.push_back(t); in[t].push_back(fe.begin); ++edges;
            }
        }
        haveIndirect = (v.hdr->flags & bincache::HF_INDIRECT) != 0;
        iout.clear(); iin.clear(); iedges = 0;
        for (uint64_t i = 0; haveIndirect && i < v.hdr->indCount; ++i) {
            const bincache::IndRec& r = v.ind[i];
            if (r.src) iout[r.src].push_back(r);
            iin[r.dst].push_back(r); ++iedges;
        }
        AddDevirtEdges(v);
        for (auto& kv : out) { auto& x = kv.second; std::sort(x.begin(), x.end()); x.erase(std::unique(x.begin(), x.end()), x.end()); }
        for (auto& kv : in)  { auto& x = kv.second; std::sort(x.begin(), x.end()); x.erase(std::unique(x.begin(), x.end()), x.end()); }
    }
    // Edges the decompiler's devirtualisation resolved (`devirt <module> --index` writes <cache>/<sha16>.dcdv): same record layout as
    // the index region, merged when no index record already says the same thing. Absent file = nothing added.
    size_t devirtEdges = 0;
    void AddDevirtEdges(const bincache::View& v) {
        devirtEdges = 0;
        std::string hex; static const char* H = "0123456789abcdef";
        for (int i = 0; i < 8; ++i) { hex += H[v.hdr->sha256[i] >> 4]; hex += H[v.hdr->sha256[i] & 15]; }
        FILE* f = fopen((bincache::BinCacheDir(hex) + "/" + hex + ".dcdv").c_str(), "rb"); if (!f) return;
        std::vector<uint8_t> b; uint8_t tmp[65536]; size_t n;
        while ((n = fread(tmp, 1, sizeof tmp, f)) > 0) b.insert(b.end(), tmp, tmp + n);
        fclose(f);
        static const uint8_t magic[8] = { 'D', 'C', 'D', 'V', 0, 0, 0, 1 };
        if (b.size() < 44 || memcmp(b.data(), magic, 8) || memcmp(b.data() + 8, v.hdr->sha256, 32)) return;
        uint32_t cnt; memcpy(&cnt, b.data() + 40, 4);
        if (b.size() != 44 + (size_t)cnt * sizeof(bincache::IndRec)) return;
        auto same = [&](const bincache::IndRec& a, const bincache::IndRec& r) { return a.site == r.site && a.dst == r.dst && a.kind >= 1 && a.kind <= 3; };   // the index already says this site reaches dst
        for (uint32_t i = 0; i < cnt; ++i) {
            bincache::IndRec r; memcpy(&r, b.data() + 44 + (size_t)i * sizeof r, sizeof r);
            bool dup = false; for (auto& e : IOut(r.src)) if (same(e, r)) { dup = true; break; }
            if (dup) continue;
            iout[r.src].push_back(r); iin[r.dst].push_back(r); ++iedges; ++devirtEdges; haveIndirect = true;
        }
    }
    const std::vector<uint32_t>& Out(uint32_t r) const { static const std::vector<uint32_t> e; auto it = out.find(r); return it == out.end() ? e : it->second; }
    const std::vector<uint32_t>& In (uint32_t r) const { static const std::vector<uint32_t> e; auto it = in.find(r);  return it == in.end()  ? e : it->second; }
    const std::vector<bincache::IndRec>& IOut(uint32_t r) const { static const std::vector<bincache::IndRec> e; auto it = iout.find(r); return it == iout.end() ? e : it->second; }
    const std::vector<bincache::IndRec>& IIn (uint32_t r) const { static const std::vector<bincache::IndRec> e; auto it = iin.find(r);  return it == iin.end()  ? e : it->second; }
    // call-like indirect successors / predecessors (vcall, candidate, table), deduplicated
    std::vector<uint32_t> ICallOut(uint32_t r) const { std::vector<uint32_t> v; for (auto& e : IOut(r)) if (e.kind >= 1 && e.kind <= 3) v.push_back(e.dst);
        std::sort(v.begin(), v.end()); v.erase(std::unique(v.begin(), v.end()), v.end()); return v; }
    std::vector<uint32_t> ICallIn(uint32_t r) const { std::vector<uint32_t> v; for (auto& e : IIn(r)) if (e.src && e.kind >= 1 && e.kind <= 3) v.push_back(e.src);
        std::sort(v.begin(), v.end()); v.erase(std::unique(v.begin(), v.end()), v.end()); return v; }
    size_t InDeg(uint32_t r) const { return In(r).size(); }
    bool IsFn(uint32_t r) const { return size.count(r) != 0; }

    // Shortest path by BFS over direct edges. `up` walks callers instead.
    bool Path(uint32_t from, uint32_t to, int maxDepth, bool up, std::vector<uint32_t>& path, size_t* explored, bool indirect = false) const {
        std::unordered_map<uint32_t, uint32_t> prev; std::deque<std::pair<uint32_t,int>> q;
        prev[from] = from; q.push_back({ from, 0 }); size_t seen = 0;
        while (!q.empty()) {
            auto [cur, d] = q.front(); q.pop_front(); ++seen;
            if (cur == to) {
                for (uint32_t x = to; ; x = prev[x]) { path.push_back(x); if (x == from) break; }
                std::reverse(path.begin(), path.end()); if (explored) *explored = seen; return true;
            }
            if (d >= maxDepth) continue;
            for (uint32_t n : (up ? In(cur) : Out(cur)))
                if (!prev.count(n)) { prev[n] = cur; q.push_back({ n, d + 1 }); }
            if (indirect) for (uint32_t n : (up ? ICallIn(cur) : ICallOut(cur)))
                if (!prev.count(n)) { prev[n] = cur; q.push_back({ n, d + 1 }); }
        }
        if (explored) *explored = seen; return false;
    }
};

// Utility hubs -- assert handlers, allocators, string helpers -- have hundreds
// or thousands of callers. A tree walk that expands them explodes and says
// nothing; they are shown but not descended into unless asked.
static const size_t kHubInDegree = 200;

} // namespace cg
