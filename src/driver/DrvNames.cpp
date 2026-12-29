// driver/Names.cpp -- NT object-manager names in the image: device, symbolic link, driver object, registry, SDDL strings.
// Found as UTF-16 string literals in the data sections, then tied to the functions that load their address (lea) and to
// the naming APIs those functions call (IoCreateDevice, IoCreateSymbolicLink, ...).
#include "driver/Analyze.h"
#include <algorithm>

namespace drv {

static const char* Classify(const std::string& s) {
    static const struct { const char* pre; const char* kind; } t[] = {
        {"\\Device\\", "device"}, {"\\DosDevices\\", "symlink"}, {"\\??\\", "symlink"}, {"\\GLOBAL??\\", "symlink"}, {"\\Driver\\", "driver object"},
        {"\\FileSystem\\", "driver object"}, {"\\Registry\\", "registry key"}, {"\\BaseNamedObjects\\", "named object"}, {"\\Callback\\", "callback object"},
        {"\\KernelObjects\\", "named object"}, {"\\ObjectTypes\\", "object type"}, {"\\Sessions\\", "session path"}, {"\\SystemRoot\\", "path"}, {"\\Global\\", "named object"} };
    for (auto& e : t) if (!s.compare(0, strlen(e.pre), e.pre) && s.size() > strlen(e.pre)) return e.kind;
    if (s.size() > 8 && s.compare(0, 2, "D:") == 0 && s.find("(A;") != std::string::npos) return "SDDL";
    return nullptr;
}

void FindNames(Ctx& c) {
    Report& R = *c.R; const auto& g = c.im.img;
    std::vector<DevName> found;
    for (auto& s : c.im.secs) {
        if (s.name == ".reloc" || s.name == ".pdata") continue;
        uint64_t end = std::min<uint64_t>((uint64_t)s.va + s.vs, g.size());
        for (uint64_t i = (s.va + 1) & ~1ull; i + 12 < end; i += 2) {
            if (!((g[i] == '\\' || g[i] == 'D') && g[i + 1] == 0)) continue;
            if (i >= 2 && g[i - 2] >= 0x20 && g[i - 2] < 0x7F && g[i - 1] == 0) continue;           // inside a longer string
            std::string t = c.ci.WStr((uint32_t)i, 300); if (t.size() < 6) continue;
            const char* k = Classify(t); if (!k && !(t[0] == '\\' && t.size() >= 5 && t.size() <= 80)) continue;
            DevName d; d.text = t; d.kind = k ? k : ""; d.rva = (uint32_t)i; found.push_back(d);
        }
    }
    std::sort(found.begin(), found.end(), [](const DevName& a, const DevName& b) { return a.rva < b.rva; });
    std::map<uint32_t, std::set<uint32_t>> refs;
    pex::ForEachLea(c.ci, [&](uint32_t insn, uint32_t t) {
        auto it = std::upper_bound(found.begin(), found.end(), t, [](uint32_t v, const DevName& d) { return v < d.rva; });
        if (it == found.begin()) return; --it;
        if (t < it->rva + (it->text.size() + 1) * 2) { uint32_t fn = c.ci.HeadAt(insn); if (fn) refs[it->rva].insert(fn); }
    });
    static const char* const apis[] = { "IoCreateDevice", "IoCreateDeviceSecure", "IoCreateSymbolicLink", "IoDeleteSymbolicLink", "IoRegisterDeviceInterface", "RtlInitUnicodeString",
        "WdfDeviceInitAssignName", "WdfDeviceCreateSymbolicLink", "ZwOpenKey", "ZwCreateKey", "IoCreateSymbolicLinkEx", "FltCreateCommunicationPort", "FltBuildDefaultSecurityDescriptor" };
    for (auto& d : found) {
        for (uint32_t fn : refs[d.rva]) {
            d.fns.push_back(fn);
            const pex::Fn* f = c.ci.FnAt(fn);
            for (auto a : apis) { auto it = c.callsOf.find(a); if (it == c.callsOf.end() || !f) continue;
                for (uint32_t site : it->second) if (site >= f->begin && site < f->end && std::find(d.apis.begin(), d.apis.end(), a) == d.apis.end()) d.apis.push_back(a); }
        }
        if (d.kind.empty()) {                                    // an unclassified \Something is a name only where it is handed to a naming API
            bool port = false, other = false;
            for (auto& a : d.apis) { if (a == "FltCreateCommunicationPort") port = true; else if (a != "RtlInitUnicodeString" && a != "ZwOpenKey" && a != "ZwCreateKey") other = true; }
            if (port) d.kind = "comm port"; else if (other) d.kind = "device-ish name"; else continue;
        }
        R.names.push_back(d);
    }
}

} // namespace drv
