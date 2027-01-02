#pragma once
// `triage`: the first look at a PE file that analysts otherwise get from pestudio, PE-bear, Detect It Easy, sigcheck
// and binwalk -- file hashes, imphash, Rich hash, build facts, mitigations, Authenticode signature, packer /
// compiler / installer identification, section and sliding-window entropy, overlay, embedded files, notable imports,
// and header anomalies. One screen, or --json. `triage <m> entropy` prints the entropy profile in detail.
// Included into Cli.cpp after ResourcesVerb.h (uses AnnotTarget, pefile, rmhelp, rmjson).
#include "elf/ElfPe.h"
#include <algorithm>
#include <cmath>
#include <ctime>
#include <filesystem>
#include <map>
#include <set>
#include <cstring>
#include "../PeFile.h"
#include "../rm_json.h"
#include "../help/Help.h"
#include "Hash.h"
#include "Authenticode.h"
#include "OrdLookup.h"

namespace triage {

inline double Entropy(const uint8_t* p, size_t n) {
    if (!n) return 0;
    size_t c[256] = {}; for (size_t i = 0; i < n; ++i) ++c[p[i]];
    double e = 0; for (size_t k : c) if (k) { double q = (double)k / n; e -= q * std::log2(q); }
    return e;
}

struct Section { std::string name; uint32_t va, vsize, raw, rawsize, ch; double ent; std::string md5; std::vector<std::string> notes; };
struct Import { std::string dll, name; uint16_t ord = 0; bool byOrd = false, delay = false; };
struct Hit { uint32_t off; std::string what, where; };
struct Region { uint32_t from, to; double ent; std::string where; };

struct Report {
    std::string path, module; uint64_t size = 0;
    std::string md5, sha1, sha256, imphash, richhash;
    bool elf = false, elfLibrary = false;
    std::string kind;                                   // "PE32+ x64 DLL"
    uint16_t machine = 0, subsystem = 0, dllch = 0, characteristics = 0; uint32_t timestamp = 0, entry = 0;
    uint32_t sizeOfImage = 0, sizeOfHeaders = 0, checksum = 0, checksumCalc = 0; uint8_t linkMaj = 0, linkMin = 0;
    bool repro = false, dotnet = false; std::string pdbPath, pdbId;
    std::string exportName; uint32_t exportCount = 0; int tlsCallbacks = 0;
    std::vector<pefile::Rich> rich;
    std::vector<Section> secs; double fileEnt = 0; std::vector<double> profile; std::vector<Region> hot;
    uint32_t overlayOff = 0, overlaySize = 0; double overlayEnt = 0; std::string overlayWhat;
    Signature sig;
    std::vector<Import> imports; int importDlls = 0;
    std::map<std::string, std::vector<std::string>> notable;
    std::vector<Hit> embedded; std::vector<std::string> ident, anomalies;
};

inline std::string Lower(std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s; }
inline std::string CStr(const pefile::Pe& pe, uint32_t off, size_t max = 512) {
    std::string s; while (pe.ok(off, 1) && pe.d[off] && s.size() < max) s += (char)pe.d[off++]; return s;
}
inline std::string RvaStr(const pefile::Pe& pe, uint32_t rva, size_t max = 512) { uint32_t o; return pe.off(rva, o) ? CStr(pe, o, max) : ""; }
inline const char* MachineName(uint16_t m) {
    switch (m) { case 0x8664: return "x64"; case 0x14c: return "x86"; case 0xAA64: return "ARM64"; case 0x1c4: return "ARM";
                 case 0x200: return "IA-64"; case 0xA641: return "ARM64EC"; default: return "unknown machine"; }
}
inline const char* SubsystemName(uint16_t s) {
    switch (s) { case 1: return "native"; case 2: return "GUI"; case 3: return "console"; case 9: return "Windows CE"; case 10: return "EFI application";
                 case 11: return "EFI boot driver"; case 12: return "EFI runtime driver"; case 14: return "Xbox"; case 16: return "boot application"; default: return "other"; }
}
inline std::string SecWhere(const Report& r, uint32_t off) {
    for (auto& s : r.secs) if (off >= s.raw && off < s.raw + s.rawsize) return s.name;
    if (r.sig.present && off >= r.sig.certOff && off < (uint64_t)r.sig.certOff + r.sig.certSize) return "certificate table";
    if (r.overlaySize && off >= r.overlayOff) return "overlay";
    return off < r.sizeOfHeaders ? "headers" : "";
}
inline std::string Utc(uint32_t t) { time_t tt = t; char b[32]; std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &tt);
#else
    gmtime_r(&tt, &tm);
#endif
    strftime(b, sizeof b, "%Y-%m-%d %H:%M:%S UTC", &tm); return b; }

// PE checksum (as computed by the loader for drivers / MapFileAndCheckSum)
inline uint32_t PeChecksum(const std::vector<uint8_t>& d, uint32_t csumOff) {
    uint64_t sum = 0; size_t n = d.size();
    for (size_t i = 0; i + 1 < n; i += 2) { if (i == csumOff || i == csumOff + 2) continue; sum += (uint32_t)(d[i] | d[i + 1] << 8); sum = (sum & 0xFFFF) + (sum >> 16); }
    if (n & 1) { sum += d[n - 1]; sum = (sum & 0xFFFF) + (sum >> 16); }
    sum = (sum & 0xFFFF) + (sum >> 16);
    return (uint32_t)(sum + n);
}

// imports (and delay imports) with pefile's imphash rules
inline void ReadImports(const pefile::Pe& pe, Report& r) {
    const uint32_t tsz = pe.pe32plus ? 8 : 4; const uint64_t ordFlag = pe.pe32plus ? 0x8000000000000000ull : 0x80000000ull;
    auto thunks = [&](uint32_t rva, const std::string& dll, bool delay) {
        for (int i = 0; i < 20000 && rva; ++i, rva += tsz) {
            uint32_t o; if (!pe.off(rva, o) || !pe.ok(o, tsz)) break;
            uint64_t v = pe.pe32plus ? ((uint64_t)pe.u32(o + 4) << 32 | pe.u32(o)) : pe.u32(o);
            if (!v) break;
            Import im; im.dll = dll; im.delay = delay;
            if (v & ordFlag) { im.byOrd = true; im.ord = (uint16_t)v; }
            else im.name = RvaStr(pe, (uint32_t)(v & 0x7FFFFFFF) + 2, 256);
            r.imports.push_back(im);
        }
    };
    uint32_t rva = pe.dir[1][0];
    for (int i = 0; rva && i < 4096; ++i, rva += 20) {
        uint32_t o; if (!pe.off(rva, o) || !pe.ok(o, 20)) break;
        uint32_t oft = pe.u32(o), name = pe.u32(o + 12), ft = pe.u32(o + 16);
        if (!oft && !name && !ft) break;
        std::string dll = RvaStr(pe, name, 256); ++r.importDlls;
        thunks(oft ? oft : ft, dll, false);
    }
    rva = pe.dir[13][0];                                            // delay imports: attrs, name, hmod, IAT, INT
    for (int i = 0; rva && i < 4096; ++i, rva += 32) {
        uint32_t o; if (!pe.off(rva, o) || !pe.ok(o, 32)) break;
        uint32_t attrs = pe.u32(o), name = pe.u32(o + 4), intr = pe.u32(o + 16);
        if (!name && !intr) break;
        uint32_t base = attrs & 1 ? 0 : (uint32_t)pe.imageBase;     // old VA-based descriptors
        std::string dll = RvaStr(pe, name - base, 256); ++r.importDlls;
        thunks(intr - base, dll, true);
    }
    std::string s;
    for (auto& im : r.imports) {
        if (im.delay) continue;
        std::string lib = Lower(im.dll); auto dot = lib.rfind('.');
        if (dot != std::string::npos) { std::string ext = lib.substr(dot + 1); if (ext == "ocx" || ext == "sys" || ext == "dll") lib = lib.substr(0, dot); }
        std::string fn;
        if (im.byOrd) {
            std::string dl = Lower(im.dll);
            for (auto& e : kOrdNames) if (e.ord == im.ord && dl == e.dll) { fn = e.name; break; }
            if (fn.empty()) fn = "ord" + std::to_string(im.ord);
        } else fn = im.name;
        if (fn.empty()) continue;
        if (!s.empty()) s += ',';
        s += lib + "." + Lower(fn);
    }
    if (!r.imports.empty()) r.imphash = Md5Hex(s.data(), s.size());
}

// APIs that say something about behaviour (the short list pestudio / capa users look at first)
inline void Notable(Report& r) {
    static const std::pair<const char*, std::vector<const char*>> kCats[] = {
        { "process access / injection", { "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "QueueUserAPC", "NtQueueApcThread",
                                 "SetThreadContext", "NtUnmapViewOfSection", "ZwUnmapViewOfSection", "NtMapViewOfSection", "RtlCreateUserThread", "OpenProcess" } },
        { "anti-debugging", { "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "NtSetInformationThread", "ZwQueryInformationProcess", "NtQuerySystemInformation" } },
        { "dynamic API resolution", { "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "GetProcAddress", "LdrLoadDll", "LdrGetProcedureAddress" } },
        { "executable memory", { "VirtualAlloc", "VirtualProtect", "VirtualProtectEx", "NtProtectVirtualMemory", "NtAllocateVirtualMemory" } },
        { "network", { "WSAStartup", "socket", "connect", "send", "recv", "InternetOpenA", "InternetOpenW", "InternetOpenUrlA", "InternetOpenUrlW", "HttpSendRequestA", "HttpSendRequestW",
                       "WinHttpOpen", "WinHttpSendRequest", "URLDownloadToFileA", "URLDownloadToFileW", "getaddrinfo", "gethostbyname", "DnsQuery_A", "DnsQuery_W" } },
        { "cryptography", { "CryptEncrypt", "CryptDecrypt", "CryptAcquireContextA", "CryptAcquireContextW", "CryptGenKey", "CryptImportKey", "BCryptEncrypt", "BCryptDecrypt",
                            "BCryptOpenAlgorithmProvider", "CryptProtectData", "CryptUnprotectData", "CryptStringToBinaryA", "CryptStringToBinaryW" } },
        { "persistence / services", { "RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA", "RegCreateKeyExW", "CreateServiceA", "CreateServiceW", "StartServiceA", "StartServiceW",
                                      "ChangeServiceConfigA", "ChangeServiceConfigW" } },
        { "input capture", { "SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyState", "GetRawInputData", "RegisterRawInputDevices" } },
        { "screen / clipboard", { "BitBlt", "GetDC", "GetClipboardData", "OpenClipboard" } },
        { "privileges / tokens", { "AdjustTokenPrivileges", "OpenProcessToken", "LookupPrivilegeValueA", "LookupPrivilegeValueW", "ImpersonateLoggedOnUser", "DuplicateTokenEx" } },
        { "process / command execution", { "CreateProcessA", "CreateProcessW", "WinExec", "ShellExecuteA", "ShellExecuteW", "ShellExecuteExA", "ShellExecuteExW", "CreateProcessAsUserW" } },
        { "drivers / kernel", { "DeviceIoControl", "NtLoadDriver", "ZwLoadDriver", "MmGetSystemRoutineAddress", "ObRegisterCallbacks", "PsSetCreateProcessNotifyRoutine" } },
    };
    std::set<std::string> have; for (auto& im : r.imports) if (!im.name.empty()) have.insert(im.name);
    for (auto& [cat, names] : kCats) for (auto* n : names) if (have.count(n)) r.notable[cat].push_back(n);
}

// packers, protectors, compilers, installers: evidence-based, each line says why
inline void Identify(const pefile::Pe& pe, Report& r) {
    auto secName = [&](const char* n) { for (auto& s : r.secs) if (s.name == n) return true; return false; };
    auto has = [&](const char* needle, size_t from = 0, size_t to = SIZE_MAX) {
        size_t n = strlen(needle); to = std::min(to, pe.d.size());
        return from < to && std::search(pe.d.begin() + from, pe.d.begin() + to, needle, needle + n) != pe.d.begin() + to;
    };
    struct S { const char* sec; const char* what; };
    static const S kSecs[] = {
        { "UPX0", "UPX packer" }, { "UPX1", "UPX packer" }, { ".aspack", "ASPack packer" }, { ".adata", "ASPack / ASProtect" }, { ".vmp0", "VMProtect" }, { ".vmp1", "VMProtect" },
        { ".vmp2", "VMProtect" }, { ".themida", "Themida / WinLicense" }, { ".winlice", "Themida / WinLicense" }, { ".enigma1", "Enigma Protector" }, { ".enigma2", "Enigma Protector" },
        { ".MPRESS1", "MPRESS packer" }, { ".MPRESS2", "MPRESS packer" }, { ".petite", "Petite packer" }, { ".nsp0", "NsPack" }, { ".nsp1", "NsPack" }, { "pec1", "PECompact" },
        { ".pec", "PECompact" }, { "PEC2", "PECompact" }, { ".perplex", "Perplex PE protector" }, { ".svkp", "SVKP protector" }, { ".boom", "The Boomerang protector" },
        { ".ndata", "NSIS installer" }, { ".arxan", "Arxan / GuardIT" }, { ".bind", "Steam DRM (SteamStub)" }, { ".ecode", "Easy Code / E language" }, { ".sxdata", "" },
        { ".gfids", "" }, { ".textbss", "MSVC incremental link (debug build)" }, { ".symtab", "Go (symbol table section)" }, { ".rustc", "Rust" }, { ".CRT", "" },
        { ".00cfg", "" }, { "CODE", "Delphi / C++Builder" }, { ".didata", "Delphi / C++Builder" }, { ".imrsiv", "" }, { ".retplne", "" }, { ".voltbl", "" },
    };
    std::set<std::string> said;
    auto add = [&](const std::string& s) { if (!s.empty() && said.insert(s.substr(0, s.find("  ["))).second) r.ident.push_back(s); };
    for (auto& k : kSecs) if (*k.what && secName(k.sec)) add(std::string(k.what) + "  [section " + k.sec + "]");
    if (r.dotnet) add(".NET (CLR) assembly  [CLR header]");
    if (!r.rich.empty()) {
        // the linker entry names the toolset that produced the image; the compiler with most objects says what built
        // the bulk of the code (static libraries often come from other versions)
        uint32_t linkB = 0, topB = 0, topN = 0; bool ltcg = false;
        std::map<uint32_t, uint32_t> byBuild;
        for (auto& e : r.rich) {
            if (e.prodid == 258) linkB = std::max(linkB, e.build);
            if (e.prodid == 260 || e.prodid == 261 || e.prodid == 264 || e.prodid == 265) { byBuild[e.build] += e.count; if (e.prodid >= 264) ltcg = true; }
        }
        for (auto& [b, n] : byBuild) if (n > topN) { topN = n; topB = b; }
        auto tool = [](uint32_t b) { std::string t = pefile::ToolsetHint(b); return std::to_string(b) + (t.empty() ? "" : " = " + t); };
        if (linkB) add("Microsoft Visual C++ linker build " + tool(linkB) + (ltcg ? ", LTCG" : "") + "  [Rich header]");
        if (topB && topB != linkB) add("most objects compiled by MSVC build " + tool(topB) + " (" + std::to_string(topN) + " objects)  [Rich header]");
        if (!linkB && !topB) add("Microsoft toolchain  [Rich header]");
    } else if (!r.dotnet && !secName("CODE") && !secName(".didata") && !has("Embarcadero") && !has("Borland")) {
        bool longNames = false; for (auto& x : r.secs) if (x.name.size() > 1 && x.name[0] == '/' && isdigit((unsigned char)x.name[1])) longNames = true;
        if (r.linkMaj == 2 || longNames || (secName(".CRT") && secName(".tls")))
            add("GNU toolchain: MinGW-w64 / GCC or Clang with GNU ld  [" + std::string(r.linkMaj == 2 ? "linker version 2.x" : longNames ? "COFF long section names" : ".CRT + .tls") + ", no Rich header]");
        else if (r.linkMaj >= 14) add("Microsoft link or LLVM lld without a Rich header  [linker version " + std::to_string(r.linkMaj) + ".x]");
    }
    if (has("Go build ID: \"") || has("\xff Go buildinf:")) add("Go  [build ID / buildinfo]");
    if (has("/rustc/") || has("\\rustc\\")) add("Rust  [rustc source paths]");
    if (has("Embarcadero") || has("Borland")) add("Delphi / C++Builder  [vendor string]");
    if (has("MEI\x0c\x0b\x0a\x0b\x0e")) add("PyInstaller bundle  [MEI cookie]");
    else if (has("PyInstaller")) add("PyInstaller bundle  [PyInstaller strings]");
    if (has("NUITKA_ONEFILE_PARENT") || has("__nuitka_")) add("Nuitka (compiled Python)  [Nuitka runtime strings]");
    if (has("AU3!EA06")) add("AutoIt compiled script");
    if (has("electron.asar") || has("Electron")) {} // too common in strings to claim
    if (r.overlaySize) {
        size_t a = r.overlayOff, b = std::min<size_t>(pe.d.size(), (size_t)r.overlayOff + 0x10000);
        if (has("NullsoftInst", a, b)) add("NSIS installer  [overlay]");
        if (has("Inno Setup Setup Data", a, pe.d.size()) || has("Inno Setup Setup Data")) add("Inno Setup installer");
        if (has("7z\xbc\xaf\x27\x1c", a, b)) add("7-Zip SFX archive  [overlay]");
        if (has("Rar!\x1a\x07", a, b)) add("RAR SFX archive  [overlay]");
        if (has("MSCF\0\0\0\0", a, b)) add("CAB archive  [overlay]");
        if (has("PK\x03\x04", a, b)) add("ZIP archive  [overlay]");
        if (has("WixBurn") || has(".wixburn")) add("WiX Burn bundle");
    }
    if (secName(".wixburn")) add("WiX Burn bundle  [section .wixburn]");
    if (has("InstallShield")) add("InstallShield  [vendor string]");
    // generic packing evidence
    int hi = 0, wx = 0; for (auto& s : r.secs) { if (s.ent >= 7.2 && s.rawsize >= 1024) ++hi; if ((s.ch & 0x20000000) && (s.ch & 0x80000000)) ++wx; }
    bool fewImports = r.imports.size() > 0 && r.imports.size() <= 12 && r.notable.count("dynamic API resolution");
    if (hi && (wx || fewImports)) add("probably packed or encrypted: " + std::to_string(hi) + " high-entropy section(s)" + (wx ? ", writable+executable section" : "") + (fewImports ? ", few imports with LoadLibrary/GetProcAddress" : ""));
}

inline void Embedded(const pefile::Pe& pe, Report& r) {
    const auto& d = pe.d;
    for (size_t i = 1; i + 0x40 < d.size() && r.embedded.size() < 32; ++i) {
        if (d[i] == 'M' && d[i + 1] == 'Z') {
            uint32_t lf = pe.u32(i + 0x3C);
            if (lf >= 0x40 && lf < 0x1000 && i + lf + 4 <= d.size() && !memcmp(&d[i + lf], "PE\0\0", 4)) {
                uint16_t m = pe.u16(i + lf + 4); r.embedded.push_back({ (uint32_t)i, std::string("PE file (") + MachineName(m) + ")", SecWhere(r, (uint32_t)i) });
            }
        } else if (d[i] == 'P' && d[i + 1] == 'K' && d[i + 2] == 3 && d[i + 3] == 4 && pe.u16(i + 4) <= 63 && r.overlaySize && i >= r.overlayOff) {
            r.embedded.push_back({ (uint32_t)i, "ZIP archive", SecWhere(r, (uint32_t)i) }); i += 30;
        } else if (!memcmp(&d[i], "7z\xbc\xaf\x27\x1c", 6)) r.embedded.push_back({ (uint32_t)i, "7-Zip archive", SecWhere(r, (uint32_t)i) });
        else if (!memcmp(&d[i], "Rar!\x1a\x07", 6)) r.embedded.push_back({ (uint32_t)i, "RAR archive", SecWhere(r, (uint32_t)i) });
        else if (!memcmp(&d[i], "MSCF\0\0\0\0", 8)) r.embedded.push_back({ (uint32_t)i, "CAB archive", SecWhere(r, (uint32_t)i) });
        else if (d[i] == 0x1f && d[i + 1] == 0x8b && d[i + 2] == 8 && d[i + 3] < 0x20 && r.overlaySize && i >= r.overlayOff) r.embedded.push_back({ (uint32_t)i, "gzip stream", SecWhere(r, (uint32_t)i) });
        else if (!memcmp(&d[i], "\x7f" "ELF", 4) && d[i + 4] >= 1 && d[i + 4] <= 2 && d[i + 5] >= 1 && d[i + 5] <= 2) r.embedded.push_back({ (uint32_t)i, "ELF file", SecWhere(r, (uint32_t)i) });
    }
}

inline bool Analyse(const std::string& path, Report& r, int cols, uint32_t window, std::string& err) {
    pefile::Pe pe; const bool loaded = pefile::Load(path, pe, err), elf = !loaded && rmelf::IsX64Elf(pe.d.data(), pe.d.size());
    if (!loaded && !elf) return false;
    const auto& d = pe.d; r.path = path; r.size = d.size();
    r.md5 = Md5Hex(d.data(), d.size()); r.sha1 = Sha1Hex(d.data(), d.size()); r.sha256 = rm_sha256_hex(d.data(), d.size());
    if (elf) { std::vector<uint8_t> flat; err.clear(); if (!rmelf::ToPe(d, flat, err)) return false; r.elf = true; r.elfLibrary = d[16] == 3 && !pe.u32(24); pe.d.swap(flat); if (!pefile::Parse(pe, err)) return false; }
    const uint32_t opt = pe.nt + 24;
    r.machine = pe.machine; r.timestamp = pe.u32(pe.nt + 8); r.characteristics = pe.u16(pe.nt + 22);
    r.linkMaj = pe.ok(opt + 3, 1) ? d[opt + 2] : 0; r.linkMin = pe.ok(opt + 3, 1) ? d[opt + 3] : 0;
    r.entry = pe.u32(opt + 16); r.sizeOfImage = pe.u32(opt + 56); r.sizeOfHeaders = pe.u32(opt + 60); r.checksum = pe.u32(opt + 64);
    r.subsystem = pe.u16(opt + 68); r.dllch = pe.u16(opt + 70);
    r.checksumCalc = PeChecksum(d, opt + 64);
    r.dotnet = pe.dir[14][0] != 0;
    bool dll = r.characteristics & 0x2000;
    r.kind = std::string(pe.pe32plus ? "PE32+ " : "PE32 ") + MachineName(r.machine) + (dll ? " DLL" : r.subsystem == 1 ? " driver/native" : " executable") + ", " + SubsystemName(r.subsystem) + " subsystem";
    if (r.elf) r.kind = std::string("ELF64 x64 ") + (r.elfLibrary ? "library" : "program") + ", Linux; sections and addresses as this tool maps them";
    // sections
    uint32_t endOfSecs = r.sizeOfHeaders;
    for (auto& s : pe.secs) {
        Section x; x.name = std::string(s.name, strnlen(s.name, 8)); x.va = s.va; x.vsize = s.vsize; x.raw = s.raw; x.rawsize = s.rawsize; x.ch = s.ch;
        size_t a = std::min<size_t>(s.raw, d.size()), b = std::min<size_t>((size_t)s.raw + s.rawsize, d.size());
        x.ent = Entropy(d.data() + a, b - a); x.md5 = Md5Hex(d.data() + a, b - a);
        bool W = s.ch & 0x80000000, X = s.ch & 0x20000000;
        if (W && X) x.notes.push_back("writable+executable");
        if (x.ent >= 7.2 && s.rawsize >= 1024) x.notes.push_back("high entropy: compressed or encrypted");
        if (!s.rawsize && s.vsize) x.notes.push_back("no file data (filled at run time)");
        else if (s.vsize > (uint64_t)s.rawsize * 4 && s.vsize > 0x10000 && X) x.notes.push_back("much larger in memory than on disk");
        if ((size_t)s.raw + s.rawsize > d.size()) x.notes.push_back("raw data runs past the end of the file");
        if (X && r.entry >= s.va && r.entry < s.va + std::max(s.vsize, s.rawsize)) x.notes.push_back("entry point");
        if (s.rawsize && s.raw + s.rawsize > endOfSecs) endOfSecs = s.raw + s.rawsize;
        r.secs.push_back(x);
    }
    // Authenticode (the certificate table is a FILE offset, normally at the end, outside every section)
    uint32_t ddOff = opt + (pe.pe32plus ? 112 : 96), secDirOff = ddOff + 4 * 8;
    if (pe.dir[4][0] && pe.dir[4][1]) {
        auto& sg = r.sig; sg.present = true; sg.certOff = pe.dir[4][0]; sg.certSize = pe.dir[4][1];
        if (pe.ok(sg.certOff, 8)) {
            uint32_t len = pe.u32(sg.certOff); sg.revision = pe.u16(sg.certOff + 4); sg.type = pe.u16(sg.certOff + 6);
            if (sg.type == 2 && len > 8 && pe.ok(sg.certOff, len)) {
                ParsePkcs7(d.data() + sg.certOff + 8, len - 8, sg); sg.parsed = !sg.signedDigest.empty();
                if (!sg.digestAlg.empty()) { sg.fileDigest = AuthenticodeDigest(d, opt + 64, secDirOff, sg.certOff, sg.certSize, sg.digestAlg); sg.digestMatch = sg.fileDigest == sg.signedDigest; }
            } else sg.note = "certificate type " + std::to_string(sg.type) + " (not PKCS#7)";
        } else sg.note = "certificate table points outside the file";
    }
    // overlay: past the last section's raw data, excluding a certificate table that sits there
    uint64_t ovEnd = d.size();
    if (r.sig.present && r.sig.certOff >= endOfSecs && (uint64_t)r.sig.certOff + r.sig.certSize >= d.size()) ovEnd = r.sig.certOff;
    if (ovEnd > endOfSecs) {
        r.overlayOff = endOfSecs; r.overlaySize = (uint32_t)(ovEnd - endOfSecs);
        r.overlayEnt = Entropy(d.data() + r.overlayOff, r.overlaySize);
        bool zeros = std::all_of(d.begin() + r.overlayOff, d.begin() + ovEnd, [](uint8_t b) { return b == 0; });
        r.overlayWhat = zeros ? "zero padding" : r.overlayEnt >= 7.2 ? "compressed or encrypted data" : "data";
    }
    // whole-file entropy and the profile
    r.fileEnt = Entropy(d.data(), d.size());
    if (cols > 0) {
        size_t step = std::max<size_t>(1, (d.size() + cols - 1) / cols);
        for (size_t o = 0; o < d.size(); o += step) r.profile.push_back(Entropy(d.data() + o, std::min(step, d.size() - o)));
    }
    if (window >= 256) {                                                     // high-entropy runs (>= 7.2 bits/byte)
        Region cur{ 0, 0, 0, "" }; bool in = false; double acc = 0; int nwin = 0;
        for (size_t o = 0; o + window <= d.size(); o += window) {
            double e = Entropy(d.data() + o, window);
            if (e >= 7.2) { if (!in) { in = true; cur = { (uint32_t)o, 0, 0, SecWhere(r, (uint32_t)o) }; acc = 0; nwin = 0; } acc += e; ++nwin; cur.to = (uint32_t)(o + window); }
            else if (in) { in = false; cur.ent = acc / nwin; r.hot.push_back(cur); }
        }
        if (in) { cur.ent = acc / nwin; r.hot.push_back(cur); }
    }
    // Rich header and its hash (pefile: XOR-decoded bytes from 0x80 up to "Rich")
    r.rich = pefile::ParseRich(pe);
    {
        size_t lim = std::min<size_t>(opt, d.size()); const char* R = "Rich";
        auto it = lim > 0x80 ? std::search(d.begin() + 0x80, d.begin() + lim, R, R + 4) : d.end();
        if (it != d.begin() + lim && it != d.end()) {
            size_t ri = (size_t)(it - d.begin());
            if (ri + 8 <= d.size()) {
                const uint8_t* key = &d[ri + 4]; size_t n = (ri - 0x80) & ~(size_t)3;
                std::vector<uint8_t> clear(ri - 0x80); for (size_t i = 0; i < clear.size(); ++i) clear[i] = d[0x80 + i] ^ key[i % 4];
                (void)n; r.richhash = Md5Hex(clear.data(), clear.size());
            }
        }
    }
    // debug directory: CodeView PDB path + GUID/age (the symbol-server key), REPRO (deterministic timestamp)
    for (uint32_t i = 0, o; pe.dir[6][0] && i < pe.dir[6][1] / 28 && i < 32; ++i) {
        if (!pe.off(pe.dir[6][0] + i * 28, o) || !pe.ok(o, 28)) break;
        uint32_t type = pe.u32(o + 12), size = pe.u32(o + 16), fo = pe.u32(o + 24);
        if (type == 16) r.repro = true;
        if (type == 2 && pe.ok(fo, 24) && size >= 24 && !memcmp(&d[fo], "RSDS", 4)) {
            const uint8_t* g = &d[fo + 4]; char id[64];
            snprintf(id, sizeof id, "%08X%04X%04X%02X%02X%02X%02X%02X%02X%02X%02X%X", pe.u32(fo + 4), pe.u16(fo + 8), pe.u16(fo + 10),
                     g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15], pe.u32(fo + 20));
            r.pdbId = id; r.pdbPath = CStr(pe, fo + 24, 520);
        }
    }
    // exports, TLS callbacks
    if (pe.dir[0][0]) { uint32_t o; if (pe.off(pe.dir[0][0], o) && pe.ok(o, 40)) { r.exportName = RvaStr(pe, pe.u32(o + 12), 256); r.exportCount = pe.u32(o + 24); } }
    if (pe.dir[9][0]) {
        uint32_t o; if (pe.off(pe.dir[9][0], o)) {
            uint64_t cbVa = pe.pe32plus ? ((uint64_t)pe.u32(o + 28) << 32 | pe.u32(o + 24)) : pe.u32(o + 12);
            if (cbVa > pe.imageBase) {
                uint32_t cb = (uint32_t)(cbVa - pe.imageBase), w = pe.pe32plus ? 8 : 4;
                for (int i = 0; i < 64; ++i) { uint32_t co; if (!pe.off(cb + i * w, co) || !pe.ok(co, w)) break; if (!pe.u32(co) && (!pe.pe32plus || !pe.u32(co + 4))) break; ++r.tlsCallbacks; }
            }
        }
    }
    ReadImports(pe, r); Notable(r); Identify(pe, r); Embedded(pe, r);
    // anomalies
    auto A = [&](const std::string& s) { r.anomalies.push_back(s); };
    if (r.checksum && r.checksum != r.checksumCalc) { char b[96]; snprintf(b, sizeof b, "header checksum 0x%08X does not match the file (0x%08X): modified after linking", r.checksum, r.checksumCalc); A(b); }
    bool entryInSec = false, entryX = false, entryLast = false;
    for (size_t i = 0; i < pe.secs.size(); ++i) { auto& s = pe.secs[i]; if (r.entry >= s.va && r.entry < s.va + std::max(s.vsize, s.rawsize)) { entryInSec = true; entryX = s.ch & 0x20000000; entryLast = i + 1 == pe.secs.size() && pe.secs.size() > 1; } }
    if (r.entry && !entryInSec) A("entry point is outside every section");
    else if (r.entry && !entryX) A("entry point is in a non-executable section");
    else if (r.entry && entryLast && !r.dotnet) A("entry point is in the last section (typical of packers and appended loaders)");
    if (!r.repro) {
        time_t nowt = time(nullptr);
        if (!r.timestamp) A("link timestamp is zero");
        else if ((time_t)r.timestamp > nowt + 86400) A("link timestamp is in the future (" + Utc(r.timestamp) + ")");
        else if (r.timestamp < 631152000) A("link timestamp is before 1990 (" + Utc(r.timestamp) + "): forged or Delphi default");
    }
    if (r.tlsCallbacks) A(std::to_string(r.tlsCallbacks) + " TLS callback(s): code that runs before the entry point");
    if (r.imports.empty() && !r.dotnet) A("no imports");
    if (r.sig.present && r.sig.parsed && !r.sig.digestMatch) A("Authenticode digest does NOT match: the file was changed after it was signed");
    if (r.sig.present && r.sig.certOff + (uint64_t)r.sig.certSize < d.size()) A("data after the certificate table (outside the signed area)");
    if (r.sizeOfImage && !pe.secs.empty()) { auto& l = pe.secs.back(); uint64_t need = (uint64_t)l.va + std::max(l.vsize, l.rawsize); if (need > r.sizeOfImage + 0x1000ull) A("SizeOfImage is smaller than the sections"); }
    for (size_t i = 0; i < pe.secs.size(); ++i) for (size_t j = i + 1; j < pe.secs.size(); ++j) {
        auto& a = pe.secs[i]; auto& b = pe.secs[j];
        if (a.rawsize && b.rawsize && a.raw < b.raw + b.rawsize && b.raw < a.raw + a.rawsize) { A("sections " + std::string(a.name, strnlen(a.name, 8)) + " and " + std::string(b.name, strnlen(b.name, 8)) + " overlap in the file"); }
    }
    for (auto& s : r.secs) { bool odd = false; for (char c : s.name) if ((unsigned char)c < 0x20 || (unsigned char)c > 0x7E) odd = true; if (odd || s.name.empty()) A("section name is empty or not printable"); }
    if (!(r.dllch & 0x40)) A("no ASLR (DYNAMIC_BASE off)");
    if (!(r.dllch & 0x100)) A("no DEP (NX_COMPAT off)");
    return true;
}

// ---------------------------------------------------------------------------------------------------- output
inline std::string Spark(const std::vector<double>& v) {
    static const char* kBlocks[] = { " ", "▁", "▂", "▃", "▄", "▅", "▆", "▇", "█" };
    std::string s; for (double e : v) s += kBlocks[std::min(8, std::max(0, (int)std::lround(e)))]; return s;
}
inline std::string Mitigations(const Report& r, bool want) {
    static const std::pair<uint16_t, const char*> kM[] = { {0x40, "ASLR"}, {0x20, "high-entropy ASLR"}, {0x100, "DEP"}, {0x4000, "CFG"}, {0x400, "no SEH"}, {0x80, "force integrity"}, {0x1000, "AppContainer"} };
    std::string s; for (auto& [bit, name] : kM) if (((r.dllch & bit) != 0) == want) { if (!want && (bit == 0x400 || bit == 0x80 || bit == 0x1000)) continue; if (!want && bit == 0x20 && !(r.machine == 0x8664 || r.machine == 0xAA64)) continue; if (bit == 0x20 && !(r.dllch & 0x40)) continue; s += (s.empty() ? "" : ", ") + std::string(name); }
    return s;
}

inline void PrintText(const Report& r) {
    printf("// triage %s  (%s, %.1f KB)\n", r.module.c_str(), r.kind.c_str(), r.size / 1024.0);
    printf("file        %s\n", r.path.c_str());
    printf("md5         %s\nsha1        %s\nsha256      %s\n", r.md5.c_str(), r.sha1.c_str(), r.sha256.c_str());
    printf("imphash     %s\n", r.imphash.empty() ? "-  (no imports)" : r.imphash.c_str());
    printf("rich hash   %s\n", r.richhash.empty() ? "-  (no Rich header)" : r.richhash.c_str());
    printf("built       %s  (linker %u.%02u)\n", r.repro ? "reproducible build: the timestamp is a content hash, not a date" : Utc(r.timestamp).c_str(), r.linkMaj, r.linkMin);
    if (!r.pdbPath.empty()) printf("pdb         %s  (symbol-server id %s)\n", r.pdbPath.c_str(), r.pdbId.c_str());
    if (!r.exportName.empty() || r.exportCount) printf("exports     %u named, module name \"%s\"\n", r.exportCount, r.exportName.c_str());
    std::string on = Mitigations(r, true), off = Mitigations(r, false);
    printf("mitigations %s%s%s\n", on.empty() ? "none" : on.c_str(), off.empty() ? "" : "   missing: ", off.c_str());
    if (r.checksum) printf("checksum    0x%08X %s\n", r.checksum, r.checksum == r.checksumCalc ? "(correct)" : "(WRONG)");
    // signature
    const auto& s = r.sig;
    if (!s.present) printf("signature   not signed\n");
    else if (!s.parsed) printf("signature   present (%u bytes) but not readable%s%s\n", s.certSize, s.note.empty() ? "" : ": ", s.note.c_str());
    else {
        printf("signature   %s\n", s.signer.empty() ? "signer certificate not found in the signature" : s.signer.c_str());
        if (!s.signerIssuer.empty()) printf("            issued by %s%s%s\n", s.signerIssuer.c_str(), s.signerValid.empty() ? "" : ", valid ", s.signerValid.c_str());
        if (!s.programName.empty()) printf("            program \"%s\"\n", s.programName.c_str());
        printf("            signed %s; %s digest %s%s\n", s.signingTime.empty() ? "(no timestamp)" : s.signingTime.c_str(), s.digestAlg.c_str(),
               s.digestMatch ? "matches the file" : "DOES NOT MATCH the file", s.nested ? (", +" + std::to_string(s.nested) + " nested signature(s)").c_str() : "");
        printf("            (integrity only: the certificate chain and trust are not checked)\n");
    }
    if (!r.ident.empty()) { printf("identified  %s\n", r.ident[0].c_str()); for (size_t i = 1; i < r.ident.size(); ++i) printf("            %s\n", r.ident[i].c_str()); }
    printf("entropy     %.2f bits/byte overall\n", r.fileEnt);
    if (!r.profile.empty()) printf("            |%s|  (0-8 bits/byte across the file)\n", Spark(r.profile).c_str());
    printf("\nsections    %-9s %-10s %-10s %-10s %-10s %-5s %-7s notes\n", "name", "rva", "vsize", "file off", "file size", "rwx", "entropy");
    for (auto& x : r.secs) {
        char rwx[4] = { x.ch & 0x40000000 ? 'R' : '-', x.ch & 0x80000000 ? 'W' : '-', x.ch & 0x20000000 ? 'X' : '-', 0 };
        std::string n; for (auto& t : x.notes) n += (n.empty() ? "" : "; ") + t;
        printf("            %-9s 0x%-8X 0x%-8X 0x%-8X 0x%-8X %-5s %-7.2f %s\n", x.name.c_str(), x.va, x.vsize, x.raw, x.rawsize, rwx, x.ent, n.c_str());
    }
    if (r.overlaySize) printf("\noverlay     0x%X, %u bytes, entropy %.2f: %s\n", r.overlayOff, r.overlaySize, r.overlayEnt, r.overlayWhat.c_str());
    if (s.present) printf("%scert table  0x%X, %u bytes (Authenticode)\n", r.overlaySize ? "" : "\n", s.certOff, s.certSize);
    if (!r.hot.empty()) {
        printf("\nhigh-entropy regions (>= 7.2 bits/byte)\n");
        for (size_t i = 0; i < r.hot.size() && i < 20; ++i) printf("            0x%-8X - 0x%-8X %8u bytes  %.2f  %s\n", r.hot[i].from, r.hot[i].to, r.hot[i].to - r.hot[i].from, r.hot[i].ent, r.hot[i].where.c_str());
        if (r.hot.size() > 20) printf("            ... %zu more (triage <m> entropy)\n", r.hot.size() - 20);
    }
    if (!r.embedded.empty()) {
        printf("\nembedded    (offset, what, where)\n");
        for (auto& e : r.embedded) printf("            0x%-8X %-22s %s\n", e.off, e.what.c_str(), e.where.c_str());
    }
    size_t delay = 0; for (auto& im : r.imports) delay += im.delay;
    printf("\nimports     %zu from %d DLL(s)%s\n", r.imports.size(), r.importDlls, delay ? (" (" + std::to_string(delay) + " delay-loaded)").c_str() : "");
    for (auto& [cat, names] : r.notable) {
        std::string l; for (auto& n : names) l += (l.empty() ? "" : ", ") + n;
        printf("            %-28s %s\n", (cat + ":").c_str(), l.c_str());
    }
    printf("\nanomalies   %s\n", r.anomalies.empty() ? "none found" : "");
    for (auto& a : r.anomalies) printf("            - %s\n", a.c_str());
}

inline rmjson::Value ToJson(const Report& r) {
    using namespace rmjson; Object o;
    o["module"] = r.module; o["path"] = r.path; o["size"] = (double)r.size; o["kind"] = r.kind;
    o["md5"] = r.md5; o["sha1"] = r.sha1; o["sha256"] = r.sha256; o["imphash"] = r.imphash; o["rich_hash"] = r.richhash;
    o["machine"] = MachineName(r.machine); o["subsystem"] = SubsystemName(r.subsystem); o["dll"] = (r.characteristics & 0x2000) != 0; o["dotnet"] = r.dotnet;
    o["timestamp"] = (double)r.timestamp; o["timestamp_utc"] = r.repro ? "" : Utc(r.timestamp); o["reproducible"] = r.repro;
    char lv[16]; snprintf(lv, sizeof lv, "%u.%02u", r.linkMaj, r.linkMin); o["linker"] = lv;
    o["entry_rva"] = (double)r.entry; o["checksum"] = (double)r.checksum; o["checksum_ok"] = !r.checksum || r.checksum == r.checksumCalc;
    o["pdb_path"] = r.pdbPath; o["pdb_id"] = r.pdbId; o["export_name"] = r.exportName; o["export_count"] = (double)r.exportCount; o["tls_callbacks"] = r.tlsCallbacks;
    o["mitigations"] = Mitigations(r, true); o["mitigations_missing"] = Mitigations(r, false);
    Object sg; sg["present"] = r.sig.present; sg["parsed"] = r.sig.parsed; sg["signer"] = r.sig.signer; sg["issuer"] = r.sig.signerIssuer; sg["valid"] = r.sig.signerValid;
    sg["signing_time"] = r.sig.signingTime; sg["program"] = r.sig.programName; sg["digest_alg"] = r.sig.digestAlg; sg["signed_digest"] = r.sig.signedDigest;
    sg["file_digest"] = r.sig.fileDigest; sg["digest_match"] = r.sig.digestMatch; sg["nested"] = r.sig.nested; sg["note"] = r.sig.note;
    Array certs; for (auto& c : r.sig.certs) { Object x; x["subject"] = c.subject; x["issuer"] = c.issuer; x["not_before"] = c.notBefore; x["not_after"] = c.notAfter; x["serial"] = c.serialHex; x["sha1"] = c.sha1; certs.push_back(x); }
    sg["certificates"] = certs; o["signature"] = sg;
    Array id; for (auto& s : r.ident) id.push_back(s); o["identified"] = id;
    o["entropy"] = r.fileEnt; Array prof; for (double e : r.profile) prof.push_back(std::round(e * 100) / 100); o["entropy_profile"] = prof;
    Array secs; for (auto& s : r.secs) { Object x; x["name"] = s.name; x["rva"] = (double)s.va; x["vsize"] = (double)s.vsize; x["file_offset"] = (double)s.raw; x["file_size"] = (double)s.rawsize;
        x["characteristics"] = (double)s.ch; x["entropy"] = std::round(s.ent * 1000) / 1000; x["md5"] = s.md5; Array n; for (auto& t : s.notes) n.push_back(t); x["notes"] = n; secs.push_back(x); }
    o["sections"] = secs;
    Object ov; ov["offset"] = (double)r.overlayOff; ov["size"] = (double)r.overlaySize; ov["entropy"] = r.overlayEnt; ov["what"] = r.overlayWhat; o["overlay"] = ov;
    Array hot; for (auto& h : r.hot) { Object x; x["from"] = (double)h.from; x["to"] = (double)h.to; x["entropy"] = h.ent; x["where"] = h.where; hot.push_back(x); } o["high_entropy_regions"] = hot;
    Array emb; for (auto& e : r.embedded) { Object x; x["offset"] = (double)e.off; x["what"] = e.what; x["where"] = e.where; emb.push_back(x); } o["embedded"] = emb;
    Object imp; imp["count"] = (double)r.imports.size(); imp["dlls"] = r.importDlls;
    Object nb; for (auto& [c, ns] : r.notable) { Array a; for (auto& n : ns) a.push_back(n); nb[c] = a; } imp["notable"] = nb; o["imports"] = imp;
    Array an; for (auto& a : r.anomalies) an.push_back(a); o["anomalies"] = an;
    return Value(o);
}

// triage <module|file> [entropy] [--json] [--cols N] [--window N]
inline int Run(int argc, char** argv) {
    std::string mod, sub; bool json = false; int cols = 64; uint32_t window = 4096;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--json") json = true;
        else if (a == "--cols" && i + 1 < argc) cols = std::max(0, std::min(400, atoi(argv[++i])));
        else if (a == "--window" && i + 1 < argc) window = (uint32_t)std::max(256, atoi(argv[++i]));
        else if (a.size() > 1 && a[0] == '-') { fprintf(stderr, "[ERROR] triage: unknown option %s\n", a.c_str()); return rmhelp::UsageHint("triage"); }
        else if (mod.empty()) mod = a;
        else if (sub.empty()) sub = a;
        else { fprintf(stderr, "[ERROR] triage: unexpected argument %s\n", a.c_str()); return rmhelp::UsageHint("triage"); } }
    if (mod.empty()) { fprintf(stderr, "usage: reverseme triage <module|file> [entropy] [--json] [--cols N] [--window N]\n"); return rmhelp::UsageHint("triage"); }
    if (!sub.empty() && sub != "entropy") return rmhelp::UnknownSub("triage", sub, { "entropy" }, "reverseme triage <module|file> [entropy]");
    Report r; std::string path;
    if (std::filesystem::is_regular_file(mod)) { path = mod; r.module = std::filesystem::path(mod).filename().string(); }
    else { uint64_t base = 0; std::string sha; if (!AnnotTarget(mod, "", r.module, path, base, sha)) return 2; }
    std::string err;
    if (!Analyse(path, r, sub == "entropy" ? 0 : cols, window, err)) { fprintf(stderr, "[ERROR] triage: %s: %s\n", path.c_str(), err.c_str()); return 3; }
    if (sub == "entropy") {
        pefile::Pe pe; pefile::Load(path, pe, err);
        if (json) {
            rmjson::Array w; for (size_t o = 0; o + 1 <= pe.d.size(); o += window) { size_t n = std::min<size_t>(window, pe.d.size() - o); rmjson::Object x; x["offset"] = (double)o; x["entropy"] = std::round(Entropy(pe.d.data() + o, n) * 1000) / 1000; x["where"] = SecWhere(r, (uint32_t)o); w.push_back(x); }
            rmjson::Object o; o["module"] = r.module; o["window"] = (double)window; o["windows"] = w; printf("%s\n", rmjson::Dump(rmjson::Value(o)).c_str()); return 0;
        }
        printf("// entropy %s  (window %u bytes; bar = bits/byte, 8 = random)\n", r.module.c_str(), window);
        std::string last;
        for (size_t o = 0; o < pe.d.size(); o += window) {
            size_t n = std::min<size_t>(window, pe.d.size() - o); double e = Entropy(pe.d.data() + o, n);
            std::string where = SecWhere(r, (uint32_t)o), bar((size_t)std::lround(e * 5), '#');
            printf("0x%08zX  %5.2f  %-40s %s\n", o, e, bar.c_str(), where != last ? where.c_str() : "");
            last = where;
        }
        return 0;
    }
    if (json) printf("%s\n", rmjson::Dump(ToJson(r)).c_str());
    else PrintText(r);
    return 0;
}

} // namespace triage
