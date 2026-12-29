// rpc/ScanIface.cpp -- find RPC_SERVER_INTERFACE / RPC_CLIENT_INTERFACE (both are 0x60 bytes on 64-bit).
#include "rpc/Scan.h"

namespace rpcx {

static const char* kNdr32 = "8a885d04-1ceb-11c9-9fe8-08002b104860";
static const char* kNdr64 = "71710533-beba-4937-8319-b5dbef9ccc36";
bool IsNdr32(const std::string& g) { return g == kNdr32; }
bool IsNdr64(const std::string& g) { return g == kNdr64; }

std::string ShortId(const Iface& f) { return wa::Fmt("%s_v%u", f.uuid.substr(0, 8).c_str(), f.major); }
std::string Ident(std::string s) { for (auto& c : s) if (!isalnum((unsigned char)c) && c != '_') c = '_'; return s; }
std::string IfaceLabel(const Iface& f) { return f.name.empty() ? "Rpc_" + ShortId(f) : f.name; }

static bool PtrOrNull(const Img& m, uint32_t at) { if (!m.u64(at)) return true; uint32_t t; return m.ptr(at, t); }

// Parses the 0x60-byte RPC_SERVER_INTERFACE / RPC_CLIENT_INTERFACE at rva. false if it is not one.
bool ParseIface(const Img& m, uint32_t rva, Iface& f) {
    const uint8_t* p = m.at(rva, 0x60);
    if (!p || wa::R32(p) != 0x60) return false;
    std::string ts = m.guid(rva + 24); if (!IsNdr32(ts) && !IsNdr64(ts)) return false;
    std::string id = m.guid(rva + 4); if (id.empty() || id == "00000000-0000-0000-0000-000000000000") return false;
    if (!PtrOrNull(m, rva + 48) || !PtrOrNull(m, rva + 64) || !PtrOrNull(m, rva + 72) || !PtrOrNull(m, rva + 80)) return false;
    f = Iface(); f.uuid = id; f.major = wa::R16(p + 20); f.minor = wa::R16(p + 22); f.rva = rva;
    f.transfer = IsNdr64(ts) ? "NDR64" : "NDR32"; f.flags = wa::R32(p + 88);
    uint32_t disp = 0, info = 0; m.ptr(rva + 48, disp); m.ptr(rva + 80, info); m.ptr(rva + 72, f.mgrEpvRva);
    f.dispRva = disp; f.infoRva = info;
    f.kind = disp ? "server" : "client"; f.serverLayout = disp != 0;
    uint32_t ec = wa::R32(p + 56), ep = 0; m.ptr(rva + 64, ep);
    for (uint32_t i = 0; ep && i < ec && i < 32; ++i) {
        uint32_t a = 0, b = 0; m.ptr(ep + 16ull * i, a); m.ptr(ep + 16ull * i + 8, b);
        f.endpoints.push_back({ m.cstr(a), m.cstr(b) });
    }
    return true;
}

void FindRpcInterfaces(const Img& m, Result& r) {
    for (auto& s : m.pe.sections) {
        if (s.chars & 0x20000000u) continue;                                      // not code
        for (uint32_t o = 0; o + 0x60 <= s.rawsize && o + 0x60 <= std::max(s.vsize, s.rawsize); o += 8) {
            Iface f; if (ParseIface(m, s.vaddr + o, f)) r.ifaces.push_back(f);
        }
    }
}

} // namespace rpcx
