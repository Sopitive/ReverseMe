// etw/TraceLogSites.cpp -- link TraceLogging blobs to the functions that use them (RIP-relative lea scan, no full disassembly).
#include "etw/TraceLog.h"
#include "pex/CodeIdx.h"
#include <algorithm>
#include <map>
#include <set>

namespace etw {

static bool IsWriteImport(const std::string& n) {
    return n.compare(0, 10, "EventWrite") == 0 || n.compare(0, 13, "EtwEventWrite") == 0 || n.compare(0, 8, "EtwWrite") == 0 ||
           n == "TraceLoggingWriteTransfer" || n == "_tlgWriteTransfer";
}
static bool IsRegisterImport(const std::string& n) {
    return n == "EventRegister" || n == "EtwEventRegister" || n == "EtwRegister" || n == "EventSetInformation" || n == "EtwSetInformation" ||
           n == "EtwEventSetInformation" || n == "EventUnregister";
}

template <class V> static int RangeOf(const std::vector<V>& v, uint32_t t) {          // v sorted by rva, blobs disjoint
    int lo = 0, hi = (int)v.size() - 1, r = -1;
    while (lo <= hi) { int m = (lo + hi) / 2; if (v[m].rva <= t) { r = m; lo = m + 1; } else hi = m - 1; }
    return r >= 0 && t < v[r].rva + v[r].size ? r : -1;
}

void LinkTraceLoggingSites(const libsig::Image& im, TlResult& out) {
    pex::CodeIdx ci; if (!ci.Build(im)) return;
    std::sort(out.events.begin(), out.events.end(), [](const TlEvent& a, const TlEvent& b) { return a.rva < b.rva; });
    std::sort(out.providers.begin(), out.providers.end(), [](const TlProvider& a, const TlProvider& b) { return a.rva < b.rva; });
    std::map<uint64_t, int> metaVa;                                   // VA of ProviderMetadataPtr target -> provider
    for (size_t i = 0; i < out.providers.size(); ++i) metaVa[im.base + out.providers[i].rva + 17] = (int)i;
    std::map<uint32_t, int> handleOf;                                 // handle rva -> provider
    for (uint32_t loc : im.relocs) {
        auto it = metaVa.find(ci.U64(loc)); if (it == metaVa.end() || loc < 8) continue;
        handleOf[loc - 8] = it->second; out.providers[it->second].handles.push_back(loc - 8);
    }
    std::map<uint32_t, std::set<int>> fnProv;                         // function -> providers it names (handle or provider blob)
    pex::ForEachLea(ci, [&](uint32_t insn, uint32_t t) {
        uint32_t fn = ci.HeadAt(insn); if (!fn) return;
        int e = RangeOf(out.events, t);
        if (e >= 0) { TlSite s; s.fn = fn; s.insn = insn; out.events[e].sites.push_back(s); return; }
        auto h = handleOf.find(t); if (h != handleOf.end()) { fnProv[fn].insert(h->second); return; }
        int p = RangeOf(out.providers, t); if (p >= 0) fnProv[fn].insert(p);
    });
    std::set<uint32_t> writes, regs;
    pex::ForEachIatCall(ci, [&](uint32_t insn, const std::string& n) {
        uint32_t fn = ci.HeadAt(insn); if (!fn) return;
        if (IsWriteImport(n)) writes.insert(fn); else if (IsRegisterImport(n)) regs.insert(fn);
    });
    for (auto& e : out.events) {
        std::set<uint32_t> seen;
        std::vector<TlSite> keep;
        for (auto& s : e.sites) { if (!seen.insert(s.fn).second) continue; s.callsWrite = writes.count(s.fn) > 0; keep.push_back(s); }
        e.sites = keep;
        std::set<int> ps; for (auto& s : e.sites) { auto it = fnProv.find(s.fn); if (it != fnProv.end()) ps.insert(it->second.begin(), it->second.end()); }
        if (ps.size() == 1) e.provider = *ps.begin(); else if (out.providers.size() == 1) e.provider = 0;
    }
    for (uint32_t r : regs) { auto it = fnProv.find(r); if (it != fnProv.end()) for (int p : it->second) out.providers[p].registerFns.push_back(r); }
}

} // namespace etw
