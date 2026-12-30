// etw/ManifestSites.cpp -- which functions register a manifest provider and which write its events.
//
// A manifest compiler (mc.exe) emits `const GUID <provider>` and one `const EVENT_DESCRIPTOR <event>` per event (16 bytes:
// id u16, version, channel, level, opcode, task u16, keyword u64) into read-only data. Code reaches both with a RIP-relative
// lea, so a lea whose target holds 16 bytes equal to a manifest event is a call site of that event, and a lea of the GUID in a
// function that calls EventRegister is its registration.
#include "etw/Load.h"
#include "pex/CodeIdx.h"
#include <cstring>
#include <map>
#include <set>
#include <tuple>

namespace etw {

namespace {
using Key = std::tuple<uint16_t, uint8_t, uint8_t, uint8_t, uint8_t, uint16_t, uint64_t>;
}

bool LinkManifestSites(const std::string& path, ModuleEtw& out, std::string& err) {
    if (out.providers.empty()) return true;
    libsig::Image im; if (!im.Load(path, err)) return false;
    pex::CodeIdx ci; if (!ci.Build(im)) { err = "cannot index the image"; return false; }
    { auto h = ci.HeadSizes(); out.fnSize.insert(h.begin(), h.end()); }
    std::map<Key, std::vector<std::pair<int, int>>> byDesc; std::map<std::string, int> byGuid;
    for (size_t p = 0; p < out.providers.size(); ++p) {
        byGuid[out.providers[p].guid] = (int)p;
        for (size_t e = 0; e < out.providers[p].events.size(); ++e) { const Event& v = out.providers[p].events[e];
            byDesc[Key(v.id, v.version, v.channel, v.level, v.opcode, v.task, v.keywords)].push_back({ (int)p, (int)e }); }
    }
    std::map<uint32_t, std::set<int>> fnGuid; std::set<std::tuple<int, int, uint32_t>> seen;
    pex::ForEachLea(ci, [&](uint32_t insn, uint32_t t) {
        if (ci.InCode(t) || !im.In(t, 16)) return;
        uint32_t fn = ci.HeadAt(insn); if (!fn) return;
        const uint8_t* b = &im.img[t];
        uint8_t gb[16]; memcpy(gb, b, 16);
        auto g = byGuid.find(FormatGuid(gb)); if (g != byGuid.end()) { fnGuid[fn].insert(g->second); return; }
        uint64_t kw; memcpy(&kw, b + 8, 8);
        auto it = byDesc.find(Key((uint16_t)(b[0] | b[1] << 8), b[2], b[3], b[4], b[5], (uint16_t)(b[6] | b[7] << 8), kw));
        if (it == byDesc.end()) return;
        for (auto& pe : it->second) if (seen.insert({ pe.first, pe.second, fn }).second) { MSite s; s.provider = pe.first; s.event = pe.second; s.fn = fn; s.insn = insn; out.msites.push_back(s); }
    });
    std::set<uint32_t> writes, regs;
    pex::ForEachIatCall(ci, [&](uint32_t insn, const std::string& n) {
        uint32_t fn = ci.HeadAt(insn); if (!fn) return;
        if (n.compare(0, 10, "EventWrite") == 0 || n.compare(0, 13, "EtwEventWrite") == 0 || n.compare(0, 8, "EtwWrite") == 0) writes.insert(fn);
        else if (n == "EventRegister" || n == "EtwEventRegister" || n == "EtwRegister") regs.insert(fn);
    });
    for (auto& s : out.msites) s.callsWrite = writes.count(s.fn) > 0;
    for (auto& kv : fnGuid) if (regs.count(kv.first)) for (int p : kv.second) { MReg r; r.provider = p; r.fn = kv.first; out.mregs.push_back(r); }
    return true;
}

} // namespace etw
