// winapp/PeImports.cpp -- import directories (names only) and the capability tags derived from them.
#include "winapp/PeLite.h"

namespace wa {

static const char* kFnPrefixes[] = {
    "RpcServer", "NdrClientCall", "NdrAsyncClientCall", "NdrServerCall", "NdrAsyncServerCall", "NdrDcom", "RpcBinding", "RpcStringBinding", "RpcEp",
    "CoCreateInstance", "CoGetClassObject", "CoRegisterClassObject", "CoInitialize", "CoSetProxyBlanket", "CoImpersonate",
    "RoGetActivationFactory", "RoActivateInstance", "RoRegisterActivationFactories", "RoInitialize", "WindowsCreateString", "RoGetServerActivatableClasses",
    "CryptProtect", "CryptUnprotect", "BCrypt", "NCrypt", "CertOpen", "CertFind", "CryptMsg", "CryptVerify", "CryptSign",
    "WinHttp", "InternetOpen", "InternetConnect", "HttpSendRequest", "HttpOpenRequest", "WSAStartup", "WSASocket", "getaddrinfo",
    "AcquireCredentialsHandle", "InitializeSecurityContext", "AcceptSecurityContext", "LsaRegisterLogonProcess", "LsaLogonUser", "LogonUser", "ImpersonateNamedPipe",
    "StartServiceCtrlDispatcher", "RegisterServiceCtrlHandler", "SetServiceStatus", "OpenSCManager", "CreateService", "ChangeServiceConfig",
    "Tbsi_", "EventRegister", "EventWrite", "TraceLogging", "RegisterTraceGuids", "EtwEventRegister", "TlgWrite",
    "PackageIdFromFullName", "GetPackage", "GetCurrentPackage", "AppXGet", "SHGetKnownFolderPath", "AccountsSettings",
    "OpenProcessToken", "AdjustTokenPrivileges", "DuplicateToken", "CreateRestrictedToken", "CheckTokenMembership",
    "NtDeviceIoControlFile", "DeviceIoControl", "CreateNamedPipe", "NtAlpc", "AlpcInitializeMessageAttribute",
};

static bool Interesting(const std::string& n) {
    for (const char* p : kFnPrefixes) if (n.compare(0, strlen(p), p) == 0) return true;
    return false;
}

static void ReadDesc(FileCache& fc, PeInfo& p, uint32_t oft, uint32_t ft) {
    uint32_t th = oft ? oft : ft; uint64_t o = RvaToOff(p, th); if (!o) return;
    size_t sz = p.is64 ? 8 : 4;
    for (int i = 0; i < 20000; ++i) {
        uint8_t b[8] = {}; if (!fc.read(o + sz * i, b, sz)) break;
        uint64_t v = sz == 8 ? R64(b) : R32(b); if (!v) break;
        if (v >> (sz * 8 - 1)) continue;                              // by ordinal
        uint64_t no = RvaToOff(p, (uint32_t)v); if (!no) continue;
        std::string n = fc.cstr(no + 2, 120); if (Interesting(n)) p.importFns.insert(n);
    }
}

void ReadImports(FileCache& fc, PeInfo& p) {
    uint32_t rva = p.dir[1][0], sz = p.dir[1][1]; uint64_t off = rva ? RvaToOff(p, rva) : 0;
    for (uint32_t i = 0; off && i < 600 && (i + 1) * 20 <= std::max<uint32_t>(sz, 20); ++i) {
        uint8_t d[20]; if (!fc.read(off + 20ull * i, d, 20)) break;
        if (!R32(d + 12) && !R32(d + 16)) break;
        uint64_t no = RvaToOff(p, R32(d + 12)); if (!no) continue;
        p.importDlls.push_back(Lower(fc.cstr(no, 128)));
        ReadDesc(fc, p, R32(d), R32(d + 16));
    }
    uint32_t drva = p.dir[13][0]; uint64_t doff = drva ? RvaToOff(p, drva) : 0;   // delay-load: names only
    for (uint32_t i = 0; doff && i < 300; ++i) {
        uint8_t d[32]; if (!fc.read(doff + 32ull * i, d, 32) || !R32(d + 4)) break;
        uint32_t nr = R32(d + 4); uint64_t no = RvaToOff(p, (R32(d) & 1) ? nr : nr);
        if (no) p.delayDlls.push_back(Lower(fc.cstr(no, 128)));
    }
}

static bool Has(const PeInfo& p, const char* sub) {
    for (auto& d : p.importDlls) if (d.find(sub) != std::string::npos) return true;
    for (auto& d : p.delayDlls) if (d.find(sub) != std::string::npos) return true;
    return false;
}
static bool Fn(const PeInfo& p, const char* pre) { for (auto& f : p.importFns) if (f.compare(0, strlen(pre), pre) == 0) return true; return false; }
static bool Exp(const PeInfo& p, const char* n) { for (auto& e : p.exports) if (e == n) return true; return false; }

void ComputeTags(PeInfo& p, const std::string& fileName) {
    auto& t = p.tags;
    if (Has(p, "rpcrt4") || Fn(p, "Rpc") || Fn(p, "Ndr")) t.insert("rpc");
    if (Fn(p, "RpcServerRegisterIf") || Fn(p, "NdrServerCall") || Fn(p, "NdrAsyncServerCall")) t.insert("rpc-server");
    if (Has(p, "ole32") || Has(p, "combase") || Fn(p, "Co")) t.insert("com");
    if (Exp(p, "DllGetClassObject")) t.insert("com-server");
    if (Fn(p, "Ro") || Fn(p, "WindowsCreateString")) t.insert("winrt");
    if (Exp(p, "DllGetActivationFactory")) { t.insert("winrt-server"); p.winrtServer = true; }
    if (Has(p, "bcrypt") || Has(p, "ncrypt") || Has(p, "crypt32") || Has(p, "cryptsp") || Fn(p, "Crypt") || Fn(p, "BCrypt") || Fn(p, "NCrypt")) t.insert("crypto");
    if (Has(p, "winhttp") || Has(p, "wininet") || Has(p, "ws2_32") || Has(p, "httpapi") || Has(p, "mswsock") || Has(p, "dnsapi") || Has(p, "winsock")) t.insert("net");
    if (Exp(p, "ServiceMain") || Exp(p, "SvchostPushServiceGlobals") || Fn(p, "StartServiceCtrlDispatcher") || Fn(p, "RegisterServiceCtrlHandler")) t.insert("service");
    if (Has(p, "secur32") || Has(p, "sspicli") || Has(p, "authz") || Fn(p, "Lsa") || Fn(p, "AcquireCredentialsHandle") || Fn(p, "InitializeSecurityContext")) t.insert("auth");
    if (Has(p, "tbs.dll") || Fn(p, "Tbsi_")) t.insert("tpm");
    if (Fn(p, "EventRegister") || Fn(p, "TraceLogging") || Fn(p, "Tlg") || Fn(p, "EtwEventRegister")) t.insert("etw");
    if (Has(p, "ntoskrnl") || Has(p, "hal.dll") || Has(p, "wdfldr") || Has(p, "fltmgr") || Has(p, "ksecdd") || Has(p, "wdf01000")) t.insert("kernel");
    if (Fn(p, "NtAlpc") || Fn(p, "Alpc")) t.insert("alpc");
    if (Fn(p, "CreateNamedPipe")) t.insert("pipe");
    if (Fn(p, "GetPackage") || Fn(p, "GetCurrentPackage") || Fn(p, "PackageId") || Has(p, "kernel.appcore") || Has(p, "appxdeployment")) t.insert("package");
    if (Has(p, "xgameruntime") || Has(p, "gamingservices") || Has(p, "xblauth") || fileName.find("Xbl") != std::string::npos) t.insert("xbox");
    if (p.dotnet) t.insert("dotnet");
    p.isDriver = p.subsystem == 1 && (t.count("kernel") || IEnds(fileName, ".sys"));
    if (p.dotnet && IEnds(fileName, ".winmd")) p.winmd = true;
}

} // namespace wa
