// cls/InferDisc.cpp -- the prefilter: every `lea r64,[rip+X]` whose X is (or may be) a vtable. One pass over the executable bytes.
#include "cls/InferCtx.h"

namespace rmcls {

// X looks like a vtable: a read-only/data cell whose first qword points at a function start.
static bool LooksLikeVtable(Ctx& c, uint32_t x, std::unordered_map<uint32_t, bool>& memo) {
    auto m = memo.find(x); if (m != memo.end()) return m->second;
    bool ok = false; const dc::Section* s = c.im.sectionOf(x);
    if (s && !s->exec() && (x & 7) == 0 && c.im.valid(x, 8)) {
        uint64_t p = c.im.u64(x); uint32_t r = c.im.vaToRva(p); ok = r != 0xFFFFFFFFu && c.isStart(r);
        if (ok && x >= 8) { /* a real COL pointer before it would make it an RTTI vtable: those are already in vtSet */ }
    }
    return memo[x] = ok;
}

void Discover(Ctx& c) {
    std::unordered_map<uint32_t, bool> memo;
    for (const dc::Section& s : c.im.secs) {
        if (!s.exec()) continue;
        uint32_t len = std::min<uint32_t>(std::max(s.vsize, s.rawsize), (uint32_t)c.im.img.size() - s.va); const uint8_t* b = &c.im.img[s.va];
        for (uint32_t i = 0; i + 7 <= len; ++i) {
            if ((b[i] != 0x48 && b[i] != 0x4C) || b[i + 1] != 0x8D || (b[i + 2] & 0xC7) != 0x05) continue;
            int32_t d; memcpy(&d, b + i + 3, 4); uint32_t site = s.va + i, t = site + 7 + (uint32_t)d;
            if (t >= c.im.img.size()) continue;
            if (c.vtSet.count(t)) { c.sites.push_back({ site, t }); continue; }
            if (LooksLikeVtable(c, t, memo)) { c.vtSet.insert(t); c.sites.push_back({ site, t }); }
        }
    }
    c.st.sites = c.sites.size();
}

}  // namespace rmcls
