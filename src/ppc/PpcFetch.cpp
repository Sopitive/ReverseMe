#include "PpcAnalysis.h"
#include <algorithm>
#include <cstdio>

namespace ppc {

bool Fetch(const Image& im, uint32_t rva, Insn& out) {
    uint32_t w;
    if (!im.u32(rva, w)) return false;
    out = Decode(w, im.va(rva));
    return true;
}

const Fn* Analysis::fnAt(uint32_t rva) const {
    size_t lo = 0, hi = fns.size();
    while (lo < hi) { size_t m = (lo + hi) / 2; if (fns[m].b <= rva) lo = m + 1; else hi = m; }
    // funclets may nest after their owner: walk back to the nearest range containing rva
    for (size_t i = lo; i-- > 0 && i + 64 > lo;) if (rva >= fns[i].b && rva < fns[i].e) return &fns[i];
    return nullptr;
}
const Fn* Analysis::ownerAt(uint32_t rva) const {
    const Fn* f = fnAt(rva);
    for (int i = 0; f && f->parent && i < 4; i++) { const Fn* p = fnStart(f->parent); if (!p) break; f = p; }
    return f;
}
const Fn* Analysis::fnStart(uint32_t rva) const {
    size_t lo = 0, hi = fns.size();
    while (lo < hi) { size_t m = (lo + hi) / 2; if (fns[m].b < rva) lo = m + 1; else hi = m; }
    return lo < fns.size() && fns[lo].b == rva ? &fns[lo] : nullptr;
}
std::pair<const Ref*, const Ref*> Analysis::refsTo(uint32_t rva) const {
    auto lo = std::lower_bound(refs.begin(), refs.end(), rva, [](const Ref& r, uint32_t v) { return r.target < v; });
    auto hi = lo;
    while (hi != refs.end() && hi->target == rva) ++hi;
    return {refs.data() + (lo - refs.begin()), refs.data() + (hi - refs.begin())};
}
const StringRef* Analysis::stringAt(uint32_t rva) const {
    auto it = std::lower_bound(strings.begin(), strings.end(), rva, [](const StringRef& s, uint32_t v) { return s.rva < v; });
    return it != strings.end() && it->rva == rva ? &*it : nullptr;
}
const Vtable* Analysis::vtableAt(uint32_t rva) const {
    auto it = std::upper_bound(vtables.begin(), vtables.end(), rva, [](uint32_t r, const Vtable& v) { return r < v.rva; });
    if (it == vtables.begin()) return nullptr;
    --it;
    return rva < it->rva + 4 * it->fns.size() ? &*it : nullptr;
}
const Thunk* Analysis::thunkAt(uint32_t rva) const {
    size_t lo = 0, hi = thunks.size();
    while (lo < hi) { size_t m = (lo + hi) / 2; if (thunks[m].rva < rva) lo = m + 1; else hi = m; }
    return lo < thunks.size() && thunks[lo].rva == rva ? &thunks[lo] : nullptr;
}
std::string Analysis::nameOf(uint32_t rva) const {
    if (nameHook) { std::string h = nameHook(rva); if (!h.empty()) return h; }
    auto it = names.find(rva);
    if (it != names.end()) return it->second;
    char b[48];
    if (auto t = thunkAt(rva)) { snprintf(b, sizeof b, "Ordinal_%u", t->ordinal); return b; }
    snprintf(b, sizeof b, "sub_%08X", img->va(rva));
    return b;
}

}  // namespace ppc
