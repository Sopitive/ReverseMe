// rpc/ScanStrings.cpp -- ALPC port names (\RPC Control\...), string bindings and protocol-sequence literals.
#include "rpc/Scan.h"
#include <set>

namespace rpcx {

namespace {
bool FileOffToRva(const Img& m, size_t off, uint32_t& rva) {
    for (auto& s : m.pe.sections) if (off >= s.rawptr && off < (uint64_t)s.rawptr + s.rawsize) { rva = s.vaddr + (uint32_t)(off - s.rawptr); return true; }
    return false;
}
std::string Widen(const std::string& a) { std::string o; for (char c : a) { o += c; o += '\0'; } return o; }

// all occurrences of needle (ASCII or UTF-16) -> text of the string that contains it
void Find(const Img& m, const std::string& hay, const std::string& needle, bool wide, const char* kind, std::set<std::string>& seen, std::vector<StrHit>& out, bool exact) {
    std::string pat = wide ? Widen(needle) : needle;
    for (size_t pos = hay.find(pat); pos != std::string::npos; pos = hay.find(pat, pos + 1)) {
        uint32_t rva; if (!FileOffToRva(m, pos, rva)) continue;
        std::string t = wide ? m.wstr(rva, 300) : m.cstr(rva, 300);
        if (t.empty() || (exact && t != needle)) continue;
        if (!seen.insert(std::string(kind) + t).second) continue;
        out.push_back({ kind, t, rva });
    }
}
} // namespace

// RPC_ENDPOINT_TEMPLATEW / A (RpcServerInterfaceGroupCreate*): { u32 Version = 1; ProtSeq*; Endpoint*; SecurityDescriptor*; u32 Backlog }
static void FindEndpointTemplates(const Img& m, std::vector<StrHit>& out, std::set<std::string>& seen) {
    for (auto& s : m.pe.sections) {
        if (s.chars & 0x20000000u) continue;
        for (uint32_t o = 0; o + 40 <= s.rawsize; o += 8) {
            uint32_t rva = s.vaddr + o; const uint8_t* p = m.at(rva, 40);
            if (!p || wa::R32(p) != 1 || wa::R32(p + 4) != 0) continue;
            uint32_t a = 0, b = 0; if (!m.ptr(rva + 8, a) || !m.ptr(rva + 16, b)) continue;
            for (int wide = 1; wide >= 0; --wide) {
                std::string ps = wide ? m.wstr(a, 40) : m.cstr(a, 40), ep = wide ? m.wstr(b, 200) : m.cstr(b, 200);
                if (ps.compare(0, 2, "nc") != 0 || ep.empty()) continue;
                std::string t = ps + ":" + ep; if (seen.insert("endpoint" + t).second) out.push_back({ "endpoint", t, rva });
                break;
            }
        }
    }
}

void FindStrings(const Img& m, Result& r) {
    std::set<std::string> seen; std::vector<StrHit> v; const std::string hay((const char*)m.f.data(), m.f.size());
    for (int w = 0; w < 2; ++w) {
        Find(m, hay, "\\RPC Control\\", w, "alpc-port", seen, v, false);
        for (const char* p : { "ncalrpc:[", "ncacn_np:", "ncacn_ip_tcp:", "ncacn_http:", "ncadg_ip_udp:", "ncacn_hvsocket:" }) Find(m, hay, p, w, "binding", seen, v, false);
        for (const char* p : { "ncalrpc", "ncacn_np", "ncacn_ip_tcp", "ncacn_http", "ncacn_hvsocket" }) Find(m, hay, p, w, "protseq", seen, v, true);
    }
    FindEndpointTemplates(m, v, seen);
    for (auto& x : v) r.strings.push_back(x);
}

} // namespace rpcx
