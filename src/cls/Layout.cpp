// cls/Layout.cpp -- LayoutFns.
#include "cls/Layout.h"
#include "cls/Walk2.h"

namespace rmcls {

bool LayoutFns(const std::string& pePath, const FnList& ranges, const std::vector<uint32_t>& fns, std::vector<FieldUse>& out, std::string& err) {
    dc::Image im; if (!im.load(pePath, err)) return false;
    void* cs = WalkOpen(); if (!cs) { err = "capstone init failed"; return false; }
    std::unordered_set<uint32_t> vtSet; std::map<int32_t, FieldUse> rows;
    for (uint32_t f : fns) {
        auto it = std::lower_bound(ranges.begin(), ranges.end(), std::make_pair(f, 0u)); uint32_t end = it != ranges.end() && it->first == f ? it->second : f;
        if (end <= f) { const dc::RuntimeFn* p = im.pdataAt(f); if (p && p->begin == f) end = p->end; }
        FnScan s = WalkFn(im, cs, f, end, vtSet, true);
        for (const Acc& a : s.acc) {
            if (a.off < 0 || a.off > 0x20000) continue;
            FieldUse& r = rows[a.off]; r.off = a.off; r.size = std::max<uint32_t>(r.size, a.size);
            if (a.kind == 'r') ++r.reads; else if (a.kind == 'w') ++r.writes; else if (a.kind == 'm') { ++r.reads; ++r.writes; } else ++r.addr;
            std::string& k = r.fns[f]; char c = a.kind == 'm' ? 'm' : a.kind; if (k.find(c) == std::string::npos) k += c;
        }
    }
    for (auto& kv : rows) out.push_back(kv.second);
    WalkClose(cs); return true;
}

}  // namespace rmcls
