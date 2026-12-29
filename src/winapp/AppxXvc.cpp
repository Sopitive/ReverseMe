// winapp/AppxXvc.cpp -- XVC / MSIXVC / XVD container IDENTIFICATION: the publicly documented 'msft-xvd' header
// fields (community xvdtool layout). No decryption, no keys, no hash or signature validation.
#include "winapp/AppxRead.h"
#include <fstream>

namespace wa {

static std::string Guid(const uint8_t* p) {
    return Fmt("%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X", R32(p), R16(p + 4), R16(p + 6), p[8], p[9], p[10], p[11], p[12], p[13], p[14], p[15]);
}

bool ReadXvcHeader(const std::string& path, AppxPackage& p, std::string& err) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) { err = "cannot open " + path; return false; }
    uint64_t size = (uint64_t)f.tellg(); size_t n = (size_t)std::min<uint64_t>(size, 65536);
    std::vector<uint8_t> b(n); f.seekg(0); f.read((char*)b.data(), (std::streamsize)n);
    if (n < 16) { err = "file too small to be an XVC/MSIXVC container"; return false; }
    p.sourceKind = "xvc"; p.info.push_back({ "file_size", std::to_string(size) });
    std::string head; for (int i = 0; i < 16; ++i) head += Fmt("%02x", b[i]); p.info.push_back({ "first_16_bytes", head });
    static const char* magics[] = { "msft-xvd", "msixvc", "MSIXVC", "XVC" };
    bool xvd = false;
    for (const char* m : magics) { size_t l = strlen(m);
        for (size_t i = 0; i + l <= n; ++i) if (!memcmp(&b[i], m, l)) { p.info.push_back({ std::string("magic_") + m, "offset " + Hex(i) }); if (!strcmp(m, "msft-xvd") && i == 0x200) xvd = true; break; } }
    bool any = false; for (auto& kv : p.info) if (kv.first.compare(0, 6, "magic_") == 0) any = true;
    if (!any) { err = path + ": not an XVC/MSIXVC/XVD container (no known magic in the first 64 KiB) and not a manifest"; return false; }
    if (!xvd || n < 0x2A0) { p.info.push_back({ "layout", "unrecognised: no 'msft-xvd' header at 0x200; only the magics above were located" }); return true; }
    const uint8_t* h = &b[0x200];
    p.info.push_back({ "layout", "xvd header at 0x200 (identification fields only)" });
    p.info.push_back({ "volume_flags", Hex(R32(h + 0x08)) });
    p.info.push_back({ "format_version", std::to_string(R32(h + 0x0C)) });
    p.info.push_back({ "created_utc", FileTimeStr(R64(h + 0x10)) });
    p.info.push_back({ "drive_size", std::to_string(R64(h + 0x18)) });
    p.info.push_back({ "vduid", Guid(h + 0x20) });
    p.info.push_back({ "uduid", Guid(h + 0x30) });
    uint32_t ty = R32(h + 0x80);
    p.info.push_back({ "xvd_type", std::to_string(ty) + (ty == 0 ? " (fixed)" : ty == 1 ? " (dynamic)" : "") });
    p.info.push_back({ "content_type", std::to_string(R32(h + 0x84)) });
    p.info.push_back({ "embedded_xvd_length", std::to_string(R32(h + 0x88)) });
    p.info.push_back({ "user_data_length", std::to_string(R32(h + 0x8C)) });
    p.info.push_back({ "xvc_data_length", std::to_string(R32(h + 0x90)) });
    p.info.push_back({ "dynamic_header_length", std::to_string(R32(h + 0x94)) });
    p.info.push_back({ "block_size", std::to_string(R32(h + 0x98)) });
    return true;
}

} // namespace wa
