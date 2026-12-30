// hermes/HbcIndex.cpp -- the one-pass whole-bundle index (string references, closure tree, Metro module table).
#include "hermes/HbcIndex.h"
#include <algorithm>
#include <chrono>
#include <cstring>
namespace hbc {

bool IsClosureName(const char* n) { return !strncmp(n, "CreateClosure", 13) || !strncmp(n, "CreateGenerator", 15) || !strncmp(n, "CreateAsyncClosure", 18); }
static bool IsClosureOp(const char* n) { return IsClosureName(n); }

void Index::Build(const Bundle& b) {
    auto t0 = std::chrono::steady_clock::now(); const uint32_t nf = (uint32_t)b.funcs.size();
    parent.assign(nf, kNone); strRefs.clear(); mods.clear(); modOf.assign(nf, -1); modById.clear(); insnCount = 0;
    for (const Func& f : b.funcs) {
        Insn in; uint32_t off = 0; uint64_t last = ~0ull;
        while (off < f.size && b.Decode(f, off, in) && !in.bad) {
            const OpInfo& oi = in.Info(); ++insnCount;
            for (int i = 0; oi.kinds[i]; ++i) {
                char k = oi.kinds[i];
                if (k == 'S') { uint64_t key = ((uint64_t)in.v[i] << 32) | f.id; if (key != last) strRefs.push_back(key); last = key; }
                else if (k == 'F' && in.v[i] < nf && IsClosureOp(oi.name) && parent[in.v[i]] == kNone && in.v[i] != f.id) parent[in.v[i]] = f.id;
            }
            off += in.len;
        }
    }
    std::sort(strRefs.begin(), strRefs.end()); strRefs.erase(std::unique(strRefs.begin(), strRefs.end()), strRefs.end());
    uint32_t dsid = kNone; for (uint32_t i = 0; i < b.strs.size(); ++i) if (b.Str(i) == "__d") { dsid = i; break; }
    if (dsid != kNone) for (uint32_t fn : FuncsOf(dsid)) ScanDefines(b, fn, dsid);
    for (uint32_t i = 0; i < mods.size(); ++i) { modById[mods[i].id] = i; modOf[mods[i].fn] = (int32_t)i; }
    for (uint32_t f = 0; f < nf; ++f) {                        // ownership: nearest ancestor that is a module factory
        if (modOf[f] >= 0) continue;
        uint32_t p = parent[f]; int hops = 0; int32_t m = -1;
        while (p != kNone && hops++ < 64) { if (modOf[p] >= 0) { m = modOf[p]; break; } p = parent[p]; }
        modOf[f] = m;
    }
    modFuncCount.assign(mods.size(), 0); for (int32_t m : modOf) if (m >= 0) ++modFuncCount[m];
    ComputeHints(b);
    seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
}

std::vector<uint32_t> Index::FuncsOf(uint32_t strId) const {
    std::vector<uint32_t> r; auto it = std::lower_bound(strRefs.begin(), strRefs.end(), (uint64_t)strId << 32);
    for (; it != strRefs.end() && (*it >> 32) == strId; ++it) r.push_back((uint32_t)*it);
    return r;
}

std::string Index::ModLabel(const Bundle&, int32_t mi) const {
    if (mi < 0 || (size_t)mi >= mods.size()) return "-";
    const Module& m = mods[mi]; return "#" + std::to_string(m.id) + (m.hint.empty() ? "" : " (" + m.hint + ")");
}

} // namespace hbc
