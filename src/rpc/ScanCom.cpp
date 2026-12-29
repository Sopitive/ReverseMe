// rpc/ScanCom.cpp -- ProxyFileInfo (COM proxy/stub DLL): the IID table, names and per-interface method counts.
#include "rpc/Scan.h"

namespace rpcx {

static bool InImg(const Img& m, uint64_t at, uint32_t& t) { return m.ptr(at, t); }

// One ProxyFileInfo at rva. strict: also demand the layout details the data scan relies on. Returns the number of interfaces added.
size_t AddProxyFileInfo(const Img& m, Result& r, uint32_t rva, bool strict) {
    uint32_t pv = 0, sv = 0, nm = 0, lk = 0; uint16_t ts = m.u16(rva + 40), tv = m.u16(rva + 42);
    if (ts == 0 || ts > 4096 || (strict && (tv < 1 || tv > 3))) return 0;
    if (!InImg(m, rva, pv) || (strict && (!InImg(m, rva + 32, lk) || !m.isExec(lk)))) return 0;
    if (strict && !(m.u64(rva + 56) == 0 && m.u64(rva + 64) == 0 && m.u64(rva + 72) == 0)) return 0;
    for (auto& f : r.ifaces) if (f.pfiRva == rva) return 0;
    InImg(m, rva + 8, sv); InImg(m, rva + 16, nm);
    uint32_t v0 = 0, iid0 = 0; if (!InImg(m, pv, v0) || !InImg(m, v0 + 8, iid0) || m.guid(iid0).empty()) return 0;   // CInterfaceProxyVtbl.piid
    size_t added = 0;
    for (uint32_t i = 0; i < ts; ++i) {
        uint32_t pvt = 0, svt = 0, iidp = 0, namep = 0, info = 0;
        if (!InImg(m, pv + 8ull * i, pvt)) break;
        if (sv) InImg(m, sv + 8ull * i, svt);
        if (!InImg(m, pvt + 8, iidp)) continue;
        if (nm) { uint32_t np = 0; if (InImg(m, nm + 8ull * i, np)) namep = np; }
        Iface f; f.kind = "com"; f.uuid = m.guid(iidp); f.pfiRva = rva; f.proxyVtblRva = pvt; f.stubVtblRva = svt; f.transfer = "NDR32";
        f.name = namep ? m.cstr(namep, 128) : ""; if (!f.name.empty()) f.nameSrc = "proxy name table"; f.rva = iidp;
        if (svt) {
            f.nProcs = m.u32(svt + 16); f.countBasis = "stub DispatchTableCount";
            if (InImg(m, svt + 8, info)) { f.infoRva = info; f.serverLayout = true; }
        }
        if (!f.infoRva && InImg(m, pvt, info)) { f.infoRva = info; f.serverLayout = false; }
        f.stubless = f.infoRva != 0;
        if (f.uuid.empty()) continue;
        r.ifaces.push_back(f); ++added;
    }
    return added;
}

// The array of ProxyFileInfo pointers passed to NdrDllGetClassObject / NdrDllRegisterProxy (null-terminated).
void AddProxyFileList(const Img& m, Result& r, uint32_t list) {
    for (uint32_t i = 0; i < 4096; ++i) { uint32_t p = 0; if (!InImg(m, list + 8ull * i, p)) break; AddProxyFileInfo(m, r, p, false); }   // null-terminated; combined proxy DLLs list hundreds
}

void FindComProxies(const Img& m, Result& r) {
    for (auto& s : m.pe.sections) {
        if (s.chars & 0x20000000u) continue;
        uint32_t span = std::min(s.vsize ? std::max(s.vsize, s.rawsize) : s.rawsize, s.rawsize);
        for (uint32_t o = 0; o + 80 <= span; o += 8) if (AddProxyFileInfo(m, r, s.vaddr + o, true)) o += 72;
    }
}

} // namespace rpcx
