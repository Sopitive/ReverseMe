// driver/Imports.cpp -- the import table with DLL names, grouped by kernel subsystem.
#include "driver/Analyze.h"
#include <cstring>

namespace drv {

std::vector<Import> ReadImports(const libsig::Image& im) {
    std::vector<Import> out; const auto& g = im.img;
    auto u32 = [&](uint32_t o) { uint32_t v = 0; if (o + 4 <= g.size()) memcpy(&v, &g[o], 4); return v; };
    auto u64 = [&](uint32_t o) { uint64_t v = 0; if (o + 8 <= g.size()) memcpy(&v, &g[o], 8); return v; };
    if (g.size() < 0x200) return out;
    uint32_t opt = u32(0x3C) + 24, dir = u32(opt + 112 + 8), nd = u32(opt + 108);
    if (nd < 2 || !dir) return out;
    for (uint32_t d = dir; im.In(d, 20); d += 20) {
        uint32_t ilt = u32(d), nameRva = u32(d + 12), iat = u32(d + 16);
        if (!nameRva && !iat) break;
        std::string dll; for (uint32_t i = nameRva; im.In(i, 1) && g[i] && dll.size() < 64; ++i) dll += (char)g[i];
        uint32_t look = ilt ? ilt : iat;
        for (uint32_t k = 0; im.In(look + 8 * k, 8) && k < 20000; ++k) {
            uint64_t e = u64(look + 8 * k); if (!e) break;
            Import m; m.dll = dll; m.slot = iat + 8 * k;
            if (e >> 63) m.name = "#" + std::to_string(e & 0xFFFF);
            else for (uint32_t i = (uint32_t)e + 2; im.In(i, 1) && g[i] && m.name.size() < 200; ++i) m.name += (char)g[i];
            out.push_back(m);
        }
    }
    return out;
}

// Kernel subsystem of an exported routine, from its prefix (Ke = kernel, Io = I/O manager, ...).
std::string Subsystem(const std::string& n) {
    static const struct { const char* pre; const char* label; } t[] = {
        {"Ke", "kernel (Ke)"}, {"Ex", "executive (Ex)"}, {"Io", "I/O manager (Io)"}, {"Mm", "memory manager (Mm)"}, {"Ob", "object manager (Ob)"},
        {"Ps", "process/thread (Ps)"}, {"Se", "security (Se)"}, {"Cm", "registry (Cm)"}, {"Zw", "system services (Zw/Nt)"}, {"Nt", "system services (Zw/Nt)"},
        {"Rtl", "runtime library (Rtl)"}, {"Etw", "ETW (Etw)"}, {"Po", "power (Po)"}, {"FsRtl", "file system runtime (FsRtl)"}, {"Obf", "object manager (Ob)"}, {"Iof", "I/O manager (Io)"}, {"Exp", "executive (Ex)"}, {"Kei", "kernel (Ke)"}, {"Ki", "kernel (Ke)"}, {"Hal", "HAL (Hal)"}, {"Flt", "filter manager (Flt)"},
        {"Wdf", "KMDF (Wdf)"}, {"Ndis", "NDIS (Ndis)"}, {"Hal", "HAL (Hal)"}, {"Wmi", "WMI (Wmi)"}, {"Tm", "transactions (Tm)"}, {"Dbg", "debug (Dbg)"},
        {"Cc", "cache manager (Cc)"}, {"Kd", "kernel debugger (Kd)"}, {"Ci", "code integrity (Ci)"}, {"Fwps", "filtering platform (Fwps)"}, {"Fwpm", "filtering platform (Fwpm)"},
        {"Wsk", "winsock kernel (Wsk)"}, {"Pc", "port class (Pc)"}, {"Ks", "kernel streaming (Ks)"}, {"Usb", "USB (Usb)"}, {"Hid", "HID (Hid)"}, {"Stor", "storport (Stor)"},
        {"Scsi", "scsiport (Scsi)"}, {"Dxgk", "display (Dxgk)"}, {"Vf", "driver verifier (Vf)"}, {"Pnp", "PnP (Pnp)"}, {"Acpi", "ACPI (Acpi)"}, {"Wpp", "WPP tracing (Wpp)"},
        {"Tl", "TraceLogging (Tl)"}, {"Tdi", "TDI (Tdi)"}, {"Lsa", "LSA (Lsa)"}, {"Rtlp", "runtime library (Rtl)"}, {"Sm", "store manager (Sm)"}, {"Vsl", "secure kernel (Vsl)"},
        {"Hv", "hypervisor (Hv)"}, {"Pcw", "performance counters (Pcw)"}, {"Mi", "memory manager (Mi)"}, {"Ndk", "NDK (Ndk)"}, {"Nsi", "network store (Nsi)"}, {"Ke", "kernel (Ke)"}};
    for (auto& e : t) { size_t l = strlen(e.pre); if (n.size() > l && !n.compare(0, l, e.pre) && isupper((unsigned char)n[l])) return e.label; }
    if (n.size() && n[0] == '_') return "C runtime / compiler support";
    static const char* crt[] = { "memcpy", "memset", "memmove", "memcmp", "strlen", "strcmp", "strncmp", "strcpy", "strncpy", "wcslen", "wcscmp", "wcsncmp", "wcscpy", "wcsncpy",
        "wcsstr", "strstr", "strchr", "wcschr", "swprintf_s", "sprintf_s", "vsnprintf", "_vsnwprintf", "_snwprintf", "_wcsicmp", "_stricmp", "toupper", "tolower", "wcsrchr", "strrchr", "__C_specific_handler" };
    for (auto c : crt) if (n == c) return "C runtime / compiler support";
    return "other";
}

} // namespace drv
