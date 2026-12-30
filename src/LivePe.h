// LivePe.h — read a mapped PE image's export table out of a live process.
//
// Used by the ptrace agent (to find kernel32/kernelbase!VirtualAlloc for the displaced-step
// scratch block) and by the instrument host (Module.getExportByName / enumerateExports).
// Process access is a callback, so the same code serves process_vm_readv (Linux) and
// ReadProcessMemory (Windows). Forwarded exports ("KERNELBASE.VirtualAlloc") are returned as
// the forwarder string so the caller can resolve them against another module.
#pragma once
#include <cstdint>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

namespace livepe {

using ReadFn = std::function<bool(uint64_t addr, void* dst, size_t n)>;

struct Export { std::string name; uint32_t rva = 0; uint16_t ordinal = 0; std::string forward; };

// Every named export of the image at `base`. Empty on any read failure.
inline std::vector<Export> Exports(const ReadFn& rd, uint64_t base) {
    std::vector<Export> out;
    uint16_t mz = 0; uint32_t lfanew = 0, sig = 0;
    if (!rd(base, &mz, 2) || mz != 0x5A4D || !rd(base + 0x3C, &lfanew, 4)) return out;
    if (!rd(base + lfanew, &sig, 4) || sig != 0x4550) return out;
    uint16_t magic = 0; uint64_t opt = base + lfanew + 24;
    if (!rd(opt, &magic, 2)) return out;
    uint32_t dd[2] = {};
    if (!rd(opt + (magic == 0x20b ? 112 : 96), dd, 8) || !dd[0] || !dd[1]) return out;
    uint32_t hdr[10] = {};
    if (!rd(base + dd[0], hdr, 40)) return out;
    uint32_t nFuncs = hdr[5], nNames = hdr[6], aFuncs = hdr[7], aNames = hdr[8], aOrd = hdr[9], ordBase = hdr[4];
    if (nFuncs > 200000 || nNames > 200000) return out;
    std::vector<uint32_t> funcs(nFuncs), names(nNames); std::vector<uint16_t> ords(nNames);
    if (nFuncs && !rd(base + aFuncs, funcs.data(), 4ull * nFuncs)) return out;
    if (nNames && (!rd(base + aNames, names.data(), 4ull * nNames) || !rd(base + aOrd, ords.data(), 2ull * nNames))) return out;
    auto str = [&](uint64_t a) { std::string s; char b[64];
        for (int k = 0; k < 16; ++k) { if (!rd(a + 64ull * k, b, sizeof b)) break;
            size_t l = strnlen(b, sizeof b); s.append(b, l); if (l < sizeof b) break; } return s; };
    for (uint32_t i = 0; i < nNames; ++i) {
        if (ords[i] >= nFuncs) continue;
        Export e; e.rva = funcs[ords[i]]; e.ordinal = (uint16_t)(ords[i] + ordBase);
        e.name = str(base + names[i]);
        if (e.rva >= dd[0] && e.rva < dd[0] + dd[1]) e.forward = str(base + e.rva);
        if (!e.name.empty()) out.push_back(e);
    }
    return out;
}

// One export by exact name; false when absent. `forward` is set for a forwarder.
inline bool Find(const ReadFn& rd, uint64_t base, const std::string& name, uint32_t& rva, std::string& forward) {
    for (auto& e : Exports(rd, base)) if (e.name == name) { rva = e.rva; forward = e.forward; return true; }
    return false;
}

} // namespace livepe
