// Cli.cpp (FULL FILE)
// ReverseMe.exe CLI
//
// Ghidra query flow:
//   1. Try persistent bridge at 127.0.0.1:18932 (fast)
//   2. If bridge unreachable, fall back to one-shot analyzeHeadless bat (slow)
//   3. If bridge is up but one-shot runs anyway and hits a lock error, print a clear message

#include "platform_compat.h"   // F1: Windows->Linux type/API shim (include FIRST)
#include "rm_config.h"          // F4: RM_NO_LIVE / RM_NO_MINIDUMP / RM_NO_UNREAL feature flags
#if RM_LIVE
#include "LiveLinux.h"          // live:: API — Linux ptrace (LiveLinux.cpp) or Windows DLL (win/LiveWin.cpp)
#include "live/WhoWrites.h"     // whowrites: HW write watch
#if !defined(_WIN32)
#include "live/CallLog.h"       // calllog: IAT flight recorder of a live title
#endif
#endif
#ifdef _WIN32
#include "compat/win/rm_win_extra.h"   // process/mutex helpers (prefetch worker)
#else
#include <sys/file.h>   // flock: prefetch queue lock
#include <sys/wait.h>   // waitpid: prefetch worker spawn
#include <signal.h>
#include <fcntl.h>
#include <unistd.h>
#endif

#if !RM_NO_LIVE
// Live / Ghidra-bridge features are dropped on Linux (RM_NO_LIVE). These headers
// (winsock, the injector, the session pidfile, the named-pipe client) only exist
// for the live path, so they are compiled in only when that path is enabled.
#define WIN32_LEAN_AND_MEAN
#define _WINSOCKAPI_
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#pragma comment(lib, "Ws2_32.lib")
#include "Injector.h"
#include "Session.h"
#include "PipeClient.h"
#endif

#include "Cli.h"
#include "help/Help.h"   // help / howto / apropos / docs, usage errors (src/help)
#include "rm_version.h"   // build/gen: `version` inside script/repl
#include "rm_json.h"        // nested-JSON reader/writer (classify)
#include "xex/XexCache.h"   // .xex modules: extract-on-demand cache
#include "xex/XexVerb.h"    // `xex info|extract|imports|exports`, `names import-map` (docs/release/XEX.md)
#include "xex/MapImport.h"  // link-map source for `names import-map` (must precede NamesVerb.h)
#include "mcp/Mcp.h"        // `mcp`: the Model Context Protocol server (src/mcp, docs/MCP.md)
#include "JevClient.h"      // TypeSafe System One HTTPS transport (classify)
#include "JevClassify.h"    // the question set + answer->tag rules (classify)
#include "Classifier.h"     // the classifier model behind ask/locate/classify: Jev, Google, the `ai` model, or an OpenAI-compatible endpoint

#include <iostream>
#include <string>
#include <fstream>
#include <sstream>
#include <thread>
#include <atomic>
#include <mutex>
#include <chrono>
#include <filesystem>
#include <dirent.h>    // opendir/readdir/closedir — portable DLL-search dir walk (FindModulePath)

// The verb reference lives in src/help/ (`reverseme help`, `help <verb>`, docs/COMMANDS.md).

#if !RM_NO_LIVE
static int SendCmdExpectReply(const std::string& pipe, const std::string& cmdLine) {
    std::string resp;
    if (!PipeClient::Send(pipe, cmdLine, resp)) {
        std::cerr << "Pipe error (could not connect/send).\n";
        return 1;
    }
    std::cout << resp;
    return 0;
}

static bool RequireAttached(DWORD& pid, std::string& pipe) {
    if (!Session::ReadPid(pid)) {
        std::cerr << "Not attached (missing/invalid session file: "
            << Session::SessionFilePath() << ")\n";
        return false;
    }
    pipe = Session::PipeName(pid);
    return true;
}
#endif // !RM_NO_LIVE

// ============================================================
// PE image base reader
// ============================================================

// Read a PE's preferred ImageBase straight off disk. The Windows original walked
// the IMAGE_* structs via CreateFileW/ReadFile; the Linux port mmaps the file
// (RM::MappedFile) and reads the header fields by fixed offset — no winnt structs,
// no wide-char OS path. Little-endian is assumed (x86-64 Linux). Path is UTF-8.
static bool ReadPeImageBase(const std::string& fullPath, uint64_t& imageBase) {
    imageBase = 0;
    RM::MappedFile mf;
    if (!mf.open(fullPath.c_str())) return false;
    const uint8_t* p = mf.data;
    const size_t   n = mf.size;
    if (n < 0x40) return false;
    if (p[0] != 'M' || p[1] != 'Z') return false;                 // IMAGE_DOS_SIGNATURE 'MZ'

    uint32_t e_lfanew = 0; std::memcpy(&e_lfanew, p + 0x3C, 4);
    if ((size_t)e_lfanew + 0x18 > n) return false;                // NT sig(4)+file hdr(20)
    uint32_t sig = 0; std::memcpy(&sig, p + e_lfanew, 4);
    if (sig != 0x00004550) return false;                          // 'PE\0\0' IMAGE_NT_SIGNATURE

    // Optional header begins after the 4-byte NT signature + 20-byte file header.
    const size_t optOff = (size_t)e_lfanew + 4 + 20;
    if (optOff + 2 > n) return false;
    uint16_t magic = 0; std::memcpy(&magic, p + optOff, 2);

    if (magic == 0x20B) {                                         // PE32+  (HDR64): ImageBase u64 @ +24
        if (optOff + 24 + 8 > n) return false;
        uint64_t base = 0; std::memcpy(&base, p + optOff + 24, 8);
        imageBase = base;
    } else if (magic == 0x10B) {                                  // PE32   (HDR32): ImageBase u32 @ +28
        if (optOff + 28 + 4 > n) return false;
        uint32_t base = 0; std::memcpy(&base, p + optOff + 28, 4);
        imageBase = base;
    } else {
        return false;
    }
    return imageBase != 0;
}

// ============================================================
// Address / module parsing
// ============================================================

static std::string TrimCopy(std::string s) {
    auto isws = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    while (!s.empty() && isws(s.front())) s.erase(s.begin());
    while (!s.empty() && isws(s.back()))  s.pop_back();
    return s;
}

static std::string NormaliseHex(const std::string& s) {
    std::string t = TrimCopy(s);
    if (t.size() >= 2 && (t.substr(0, 2) == "0x" || t.substr(0, 2) == "0X")) return t;
    return "0x" + t;
}

// Address-slot grammar. `func` accepts `module.dll+0xRVA`, and the help text teaches
// that form, but the verbs that take a SEPARATE address argument (ripxref, ...) fed
// the whole token to ParseHex64 and rejected it. Every pivot between verbs then
// needed a hand rewrite of the address, which is exactly where transcription
// mistakes get made. Accept the documented form everywhere: strip a leading
// `<module>+` and keep the offset. Bare `0xVA` / `0xRVA` pass through untouched.
static std::string StripModulePrefix(const std::string& s) {
    std::string t = TrimCopy(s);
    size_t plus = t.rfind('+');
    if (plus == std::string::npos) return t;
    std::string right = TrimCopy(t.substr(plus + 1));
    return right.empty() ? t : right;
}

static std::string ResolveModuleName(const std::string& raw) {
    std::string s = TrimCopy(raw);
    if (s.find('+') != std::string::npos) return s;   // module+offset token: caller must split on '+' first
    size_t dot = s.rfind('.');
    if (dot != std::string::npos) {
        std::string ext = s.substr(dot + 1);
        for (char& c : ext) c = (char)tolower((unsigned char)c);
        if (ext == "dll" || ext == "exe" || ext == "sys" || ext == "xex") return s;   // .xex: Xbox 360 module (src/xex)
    }
    return s + ".dll";
}

// On Linux the whole PE-path layer is UTF-8 std::string end-to-end (libstdc++
// std::ifstream(std::wstring) is unsupported, and Linux paths are UTF-8), so the
// MultiByteToWideChar/WideCharToMultiByte conversions collapse to identity. These
// passthroughs keep the ~35 WidenUtf8/WideToUtf8 call sites unchanged while the
// underlying string type is now narrow. (See platform_compat.h landmine #2.)
static std::string WidenUtf8(const std::string& s) { return s; }
static std::string WideToUtf8(const std::string& w) { return w; }

// Slurp a UTF-8 file into `out`. KEEP helper (used by LoadProjectLabels and the
// guarded Ghidra one-shot path). Takes a narrow path — libstdc++ std::ifstream
// does not accept std::wstring.
static bool ReadAllTextUtf8(const std::string& path, std::string& out) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    std::ostringstream ss; ss << f.rdbuf();
    out = ss.str(); return true;
}

// Returns true if s looks like a hex address (0x prefix, or 4+ pure hex digits).
// Used to distinguish function names from addresses in func/xref/entry/xrefdata/callees.
static bool IsAddress(const std::string& s) {
    if (s.size() >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) return true;
    if (s.size() < 4) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
            return false;
    }
    return true;
}

// STRICT: the WHOLE token must be hex (optional 0x prefix, optional trailing `h`,
// WinDbg ` separators). It used to accept any hex PREFIX, so `datum_get` parsed
// as 0xDA and `dword_145B8E298` as 0xD -- every name starting with a-f silently
// became a tiny number (BENCHMARK R2).
static bool ParseHex64(const std::string& s, uint64_t& out) {
    std::string t = TrimCopy(s);
    if (t.size() >= 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X')) t = t.substr(2);
    if (t.size() >= 2 && (t.back() == 'h' || t.back() == 'H')) t.pop_back();
    std::string u; for (char c : t) if (c != '`' && c != '\'') u += c;
    if (u.empty() || u.size() > 16) return false;
    for (char c : u) if (!isxdigit((unsigned char)c)) return false;
    char* end = nullptr;
    out = _strtoui64(u.c_str(), &end, 16);
    return end && *end == 0;
}

// Resolve a user-supplied address (full 64-bit VA, or a bare RVA) to a module RVA.
// `tv` and `base` are kept 64-bit throughout so a >32-bit VA is never truncated on the way in.
// When VA>=base the RVA is (VA-base); a bare RVA (VA<base) is used as-is. Computed in 64-bit,
// so the classic bug — `(uint32_t)(tv - base)` silently lopping the high bits of a 40-bit VA
// (e.g. 0x1802C0D978 - 0x180000000 = 0x1682C0D978 -> 0x82C0D978) — cannot happen.
// If (VA-base) overflows 32 bits, no real image is that large: the VA was captured from a run
// where the module was relocated to a higher (4GB-aligned) load base, so the true RVA is the
// low 32 bits of the VA. `rebased` reports that fallback so callers can note it.
static uint32_t ResolveModuleRva(uint64_t tv, uint64_t base, bool& rebased) {
    rebased = false;
    uint64_t rva = (base && tv >= base) ? (tv - base) : tv;
    if (rva > 0xFFFFFFFFull) { rebased = true; return (uint32_t)(tv & 0xFFFFFFFFull); }
    return (uint32_t)rva;
}

#if !RM_NO_LIVE
// ============================================================
// Ghidra socket-bridge + one-shot analyzeHeadless spawn + live session helpers.
// The ENTIRE cluster below (module-on-disk Steam-root resolution, the TCP bridge
// client, the CreateProcessW headless spawn, the wide-char OS path helpers, the
// project-label mirror, and getlogs/watch) is the LIVE/bridge fallback path. The
// native func/decompile/xref/reach path does NOT use any of it, so it is compiled
// out under RM_NO_LIVE (winsock/CreateProcessW/named pipes have no Linux target).
// ============================================================
static std::string ResolveGhidraVA(const std::string& moduleName, const std::string& offsetHex) {
    uint64_t offset = 0;
    if (!ParseHex64(offsetHex, offset)) return NormaliseHex(offsetHex);

    static const wchar_t* kSearchRoots[] = {
        L"C:\\Program Files (x86)\\Steam\\steamapps\\common",
        L"C:\\Program Files\\Steam\\steamapps\\common",
        L"D:\\SteamLibrary\\steamapps\\common",
        L"E:\\SteamLibrary\\steamapps\\common",
        nullptr
    };

    std::wstring wModule = WidenUtf8(moduleName);

    // Check %LOCALAPPDATA%\Microsoft\WindowsApps (MCC store version)
    wchar_t localAppData[MAX_PATH]{};
    if (GetEnvironmentVariableW(L"LOCALAPPDATA", localAppData, MAX_PATH)) {
        std::wstring p = std::wstring(localAppData) + L"\\Microsoft\\WindowsApps\\" + wModule;
        uint64_t base = 0;
        if (ReadPeImageBase(p, base)) {
            uint64_t va = base + offset;
            char buf[32]; snprintf(buf, sizeof(buf), "0x%llX", (unsigned long long)va);
            std::cerr << "[INFO] " << moduleName << ": base=0x" << std::hex << base
                << " + offset=0x" << offset << " => VA=0x" << va << std::dec << "\n";
            return buf;
        }
    }

    for (int i = 0; kSearchRoots[i]; i++) {
        // Direct: root\module
        std::wstring direct = std::wstring(kSearchRoots[i]) + L"\\" + wModule;
        uint64_t base = 0;
        if (ReadPeImageBase(direct, base)) {
            uint64_t va = base + offset;
            char buf[32]; snprintf(buf, sizeof(buf), "0x%llX", (unsigned long long)va);
            std::cerr << "[INFO] " << moduleName << ": base=0x" << std::hex << base
                << " + offset=0x" << offset << " => VA=0x" << va << std::dec << "\n";
            return buf;
        }
        // One subdir deep: root\*\module
        WIN32_FIND_DATAW fd{};
        std::wstring pat = std::wstring(kSearchRoots[i]) + L"\\*";
        HANDLE hFind = FindFirstFileW(pat.c_str(), &fd);
        if (hFind == INVALID_HANDLE_VALUE) continue;
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            std::wstring candidate = std::wstring(kSearchRoots[i])
                + L"\\" + fd.cFileName + L"\\" + wModule;
            if (ReadPeImageBase(candidate, base)) {
                uint64_t va = base + offset;
                char buf[32]; snprintf(buf, sizeof(buf), "0x%llX", (unsigned long long)va);
                std::cerr << "[INFO] " << moduleName << ": base=0x" << std::hex << base
                    << " + offset=0x" << offset << " => VA=0x" << va << std::dec << "\n";
                FindClose(hFind);
                return buf;
            }
        } while (FindNextFileW(hFind, &fd));
        FindClose(hFind);
    }

    std::cerr << "[WARN] Could not find " << moduleName << " on disk to resolve image base.\n"
        << "       Pass the full Ghidra VA directly: func " << moduleName << " 0x<fullVA>\n";
    return NormaliseHex(offsetHex);
}

static bool ParseGhidraAddress(int argc, char** argv, int argStart,
    std::string& outModule, std::string& outVA)
{
    int remaining = argc - argStart;
    if (remaining == 1) {
        std::string s = TrimCopy(argv[argStart]);
        size_t plus = s.find('+');
        if (plus == std::string::npos) {
            std::cerr << "[ERROR] Single-arg address must be <module+offset>.\n"
                << "        For a raw VA: func <module> <VA>\n";
            return false;
        }
        std::string left = TrimCopy(s.substr(0, plus));
        std::string right = TrimCopy(s.substr(plus + 1));
        if (left.empty() || right.empty()) {
            std::cerr << "[ERROR] Malformed module+offset: \"" << s << "\"\n";
            return false;
        }
        outModule = ResolveModuleName(left);
        outVA = ResolveGhidraVA(outModule, right);
        return true;
    }
    if (remaining >= 2) {
        // Accept a module+offset first token even when trailing tokens follow (e.g. `--dll <path>`),
        // exactly like func/ripxref — otherwise the whole "module+0xRVA" gets mistaken for a filename.
        std::string first = TrimCopy(argv[argStart]);
        size_t plus = first.find('+');
        if (plus != std::string::npos) {
            std::string left = TrimCopy(first.substr(0, plus)), right = TrimCopy(first.substr(plus + 1));
            if (!left.empty() && !right.empty()) {
                outModule = ResolveModuleName(left);
                outVA = ResolveGhidraVA(outModule, right);
                return true;
            }
        }
        outModule = ResolveModuleName(first);
        outVA = NormaliseHex(TrimCopy(argv[argStart + 1]));
        return true;
    }
    std::cerr << "[ERROR] Expected <module+offset> or <module> <VA>.\n";
    return false;
}

// ============================================================
// Persistent bridge client (TCP 127.0.0.1:18932)
// ============================================================

static int GetBridgePort() {
    char buf[32]{};
    if (GetEnvironmentVariableA("REVERSEME_BRIDGE_PORT", buf, sizeof(buf)) > 0) {
        int p = atoi(buf);
        if (p > 0 && p < 65536) return p;
    }
    return 18932;
}

// Non-static (external linkage): NativeDecompile.obj in ReverseMe_Analysis.lib references this symbol.
// (It is only invoked when a decompile runs with noBridge=false; the native `func` path passes noBridge=true.)
bool BridgeQuery(const std::string& cmd, std::string& response) {
    response.clear();

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return false;

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) { WSACleanup(); return false; }

    DWORD connectTimeout = 2000; // fast failure if bridge is down
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (char*)&connectTimeout, sizeof(connectTimeout));
    DWORD recvTimeout = 60000;  // decompilation can take tens of seconds
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char*)&recvTimeout, sizeof(recvTimeout));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((u_short)GetBridgePort());
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

    if (connect(s, (sockaddr*)&addr, sizeof(addr)) != 0) {
        closesocket(s); WSACleanup(); return false;
    }

    std::string toSend = cmd + "\n";
    send(s, toSend.c_str(), (int)toSend.size(), 0);

    std::string buf;
    buf.reserve(65536);
    char tmp[4096];
    int got;
    while ((got = recv(s, tmp, sizeof(tmp), 0)) > 0) {
        buf.append(tmp, got);
        if (buf.find("ENDRESPONSE") != std::string::npos) break;
    }

    closesocket(s);
    WSACleanup();

    if (buf.empty()) return false;

    const std::string kBegin = "BEGINRESPONSE ";
    auto bpos = buf.find(kBegin);
    if (bpos == std::string::npos) { response = buf; return true; }
    auto lf = buf.find('\n', bpos);
    if (lf == std::string::npos) { response = buf; return true; }
    std::string body = buf.substr(lf + 1);
    auto epos = body.rfind("ENDRESPONSE");
    if (epos != std::string::npos) body = body.substr(0, epos);
    while (!body.empty() && (body.back() == '\n' || body.back() == '\r')) body.pop_back();

    response = body;
    return true;
}

// ============================================================
// Path / process helpers
// ============================================================

static std::wstring GetExeDirW() {
    wchar_t path[MAX_PATH]{};
    GetModuleFileNameW(nullptr, path, MAX_PATH);
    std::wstring p(path);
    size_t slash = p.find_last_of(L"\\/");
    return (slash != std::wstring::npos) ? p.substr(0, slash) : L".";
}

static bool FileExistsW(const std::wstring& p) {
    DWORD attr = GetFileAttributesW(p.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

static std::wstring JoinPathW(const std::wstring& a, const std::wstring& b) {
    if (a.empty()) return b;
    wchar_t last = a.back();
    return (last == L'\\' || last == L'/') ? a + b : a + L"\\" + b;
}

static std::wstring ParentDirW(const std::wstring& p) {
    std::wstring s = p;
    while (!s.empty() && (s.back() == L'\\' || s.back() == L'/')) s.pop_back();
    size_t slash = s.find_last_of(L"\\/");
    return (slash != std::wstring::npos) ? s.substr(0, slash) : L"";
}

static std::wstring FindUpwardsW(const std::wstring& startDir, const std::wstring& fileName, int maxUp) {
    std::wstring dir = startDir;
    for (int i = 0; i <= maxUp; i++) {
        std::wstring c = JoinPathW(dir, fileName);
        if (FileExistsW(c)) return c;
        std::wstring parent = ParentDirW(dir);
        if (parent.empty() || parent == dir) break;
        dir = parent;
    }
    return L"";
}

static std::wstring MakeTempOutPathW(const wchar_t* prefix, const wchar_t* ext) {
    wchar_t tempDir[MAX_PATH]{};
    GetTempPathW(MAX_PATH, tempDir);
    std::wstring dir(tempDir);
    if (!dir.empty() && dir.back() != L'\\') dir += L"\\";
    DWORD pid = GetCurrentProcessId(), tick = GetTickCount();
    wchar_t buf[MAX_PATH]{};
    swprintf_s(buf, L"%s%lu_%lu%s", prefix, (unsigned long)pid, (unsigned long)tick, ext);
    return dir + buf;
}

// Mirror a label into the GUI's project file (mcc.proj) so the GUI's project-watcher
// surfaces it live. Best-effort: only updates an EXISTING [binary] block (keyed by
// name=<module>); reads that block's own dll= to get the exact image base for an
// accurate RVA (so it lines up with how the GUI keys labels). Never throws/blocks the
// label command on failure.
static void WriteProjectLabel(const std::string& moduleName, const std::string& vaHex, const std::string& name) {
    uint64_t va = 0;
    if (!ParseHex64(vaHex, va)) return;
    wchar_t lad[MAX_PATH]{};
    if (!GetEnvironmentVariableW(L"LOCALAPPDATA", lad, MAX_PATH)) return;
    std::wstring projName = L"mcc";
    wchar_t pe[256]{}; if (GetEnvironmentVariableW(L"REVERSEME_PROJECT", pe, 256)) projName = pe;
    std::wstring projPath = std::wstring(lad) + L"\\ReverseMe\\projects\\" + projName + L".proj";
    std::string all;
    if (!ReadAllTextUtf8(projPath, all)) return;
    std::vector<std::string> lines; { size_t s = 0; for (;;) { size_t nl = all.find('\n', s);
        lines.push_back(all.substr(s, nl == std::string::npos ? std::string::npos : nl - s)); if (nl == std::string::npos) break; s = nl + 1; } }
    auto strip = [](std::string l) { while (!l.empty() && (l.back() == '\r' || l.back() == '\n')) l.pop_back(); return l; };
    int blk = -1; std::string dllPath;
    for (size_t i = 0; i < lines.size() && blk < 0; ++i) {
        if (strip(lines[i]) != "[binary]") continue;
        std::string nm, dll;
        for (size_t j = i + 1; j < lines.size(); ++j) { std::string l = strip(lines[j]); if (!l.empty() && l[0] == '[') break;
            if (l.rfind("name=", 0) == 0) nm = l.substr(5);
            else if (l.rfind("dll=", 0) == 0) dll = l.substr(4); }
        if (nm == moduleName) { blk = (int)i; dllPath = dll; }
    }
    if (blk < 0) return;                                  // module not in the project — nothing for the GUI to show
    uint64_t base = 0;
    ReadPeImageBase(WidenUtf8(dllPath), base);
    // `target` may be a full VA (when the base resolved) or already an RVA/offset (when it
    // didn't, e.g. the binary is >1 dir deep). Both reduce to the same file RVA.
    uint64_t rva = (base && va >= base) ? (va - base) : va;
    char rvaBuf[24]; snprintf(rvaBuf, sizeof(rvaBuf), "0x%llX", (unsigned long long)rva);
    std::string rvaTok = rvaBuf, rvaLow = rvaTok; for (auto& c : rvaLow) c = (char)tolower((unsigned char)c);
    int blkEnd = (int)lines.size(); for (size_t i = blk + 1; i < lines.size(); ++i) { std::string l = strip(lines[i]); if (!l.empty() && l[0] == '[') { blkEnd = (int)i; break; } }
    int labLine = -1; for (int i = blk + 1; i < blkEnd; ++i) if (strip(lines[i]).rfind("labels=", 0) == 0) { labLine = i; break; }
    if (labLine < 0) { lines.insert(lines.begin() + blk + 1, "labels="); labLine = blk + 1; }
    std::string blob = strip(lines[labLine]).substr(7);
    std::string out; size_t p = 0;                        // rebuild without any existing entry for this rva
    while (p < blob.size()) { size_t bar = blob.find('|', p); std::string part = blob.substr(p, bar == std::string::npos ? std::string::npos : bar - p);
        if (!part.empty()) { size_t colon = part.find(':'); std::string a = part.substr(0, colon); for (auto& c : a) c = (char)tolower((unsigned char)c);
            if (a != rvaLow) { if (!out.empty()) out += "|"; out += part; } }
        if (bar == std::string::npos) break; p = bar + 1; }
    if (!out.empty()) out += "|"; out += rvaTok + ":" + name;
    lines[labLine] = "labels=" + out;
    std::wstring bak = projPath + L".cli-backup"; if (GetFileAttributesW(bak.c_str()) == INVALID_FILE_ATTRIBUTES) CopyFileW(projPath.c_str(), bak.c_str(), TRUE);
    std::ofstream of(projPath, std::ios::binary); if (!of) return;
    for (size_t i = 0; i < lines.size(); ++i) { of << lines[i]; if (i + 1 < lines.size()) of << "\n"; }
}

static void PipeDrainThread(HANDLE hRead, std::ostream& out) {
    char buf[4096]; DWORD got = 0;
    while (ReadFile(hRead, buf, sizeof(buf), &got, nullptr) && got > 0) {
        out.write(buf, got); out.flush();
    }
}

static int RunProcessLive(const std::wstring& cmdLine) {
    SECURITY_ATTRIBUTES sa{ sizeof(sa), nullptr, TRUE };
    HANDLE hOutR, hOutW, hErrR, hErrW;
    if (!CreatePipe(&hOutR, &hOutW, &sa, 0)) return (int)GetLastError();
    if (!CreatePipe(&hErrR, &hErrW, &sa, 0)) { CloseHandle(hOutR); CloseHandle(hOutW); return (int)GetLastError(); }
    SetHandleInformation(hOutR, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(hErrR, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{ sizeof(si) };
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = hOutW; si.hStdError = hErrW;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    PROCESS_INFORMATION pi{};
    std::wstring mc = cmdLine;
    BOOL ok = CreateProcessW(nullptr, mc.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(hOutW); CloseHandle(hErrW);
    if (!ok) { CloseHandle(hOutR); CloseHandle(hErrR); return (int)GetLastError(); }

    std::thread tOut(PipeDrainThread, hOutR, std::ref(std::cout));
    std::thread tErr(PipeDrainThread, hErrR, std::ref(std::cerr));
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD ec = 0; GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    tOut.join(); tErr.join();
    CloseHandle(hOutR); CloseHandle(hErrR);
    return (int)ec;
}

// ============================================================
// One-shot Ghidra fallback
// ============================================================

static int RunGhidraOneShot(const std::string& moduleNameA,
    const std::string& vaA,
    const std::string& mode)
{
    std::wstring batPath = FindUpwardsW(GetExeDirW(), L"run_export_fast.bat", 6);
    if (batPath.empty()) {
        std::cerr << "[ERROR] run_export_fast.bat not found.\n"; return 2;
    }
    std::wstring outFile = MakeTempOutPathW(L"ghidra_query_", L".txt");
    std::wstring cmd = L"cmd.exe /c \"\"" + batPath + L"\" \""
        + WidenUtf8(moduleNameA) + L"\" \""
        + WidenUtf8(vaA) + L"\" \""
        + outFile + L"\" \""
        + WidenUtf8(mode) + L"\"\"";

    int rc = RunProcessLive(cmd);
    if (rc != 0) {
        std::cerr << "[ERROR] run_export_fast.bat rc=" << rc << "\n"; return rc;
    }
    std::string text;
    if (!ReadAllTextUtf8(outFile, text) || text.empty()) {
        std::cerr << "[ERROR] Ghidra output missing/empty.\n"; return 10;
    }
    std::cout << "\n" << text;
    DeleteFileW(outFile.c_str());
    return 0;
}

// ============================================================
// Unified Ghidra query
// ============================================================

static int RunGhidraQuery(const std::string& moduleName,
    const std::string& va,
    const std::string& mode)
{
    std::string response;
    if (BridgeQuery(mode + " " + moduleName + " " + va, response)) {
        std::cout << "\n" << response << "\n";
        return 0;
    }

    std::cerr << "[INFO] Bridge not reachable on port " << GetBridgePort() << ".\n";

    std::wstring exeDir = GetExeDirW();
    std::wstring lockFile = FindUpwardsW(exeDir, L"projects", 6);
    if (!lockFile.empty()) {
        lockFile = JoinPathW(lockFile, L"MCC.lock");
        if (FileExistsW(lockFile)) {
            std::cerr << "[ERROR] Project is locked by the bridge (MCC.lock exists).\n"
                << "        The bridge is running but not responding on port "
                << GetBridgePort() << ".\n"
                << "        Check the bridge window for errors.\n"
                << "        Run: Test-NetConnection 127.0.0.1 -Port "
                << GetBridgePort() << "\n";
            return 1;
        }
    }

    std::cerr << "[INFO] Bridge not running. Starting one-shot Ghidra (slow ~5s).\n"
        << "[TIP]  Run run_bridge.bat once to keep Ghidra warm for instant queries.\n";
    return RunGhidraOneShot(moduleName, va, mode);
}

// Bridge-only query: no one-shot fallback (for commands the one-shot doesn't support).
static int RunBridgeOnlyQuery(const std::string& bridgeCmd) {
    std::string response;
    if (BridgeQuery(bridgeCmd, response)) {
        std::cout << "\n" << response << "\n";
        // A reachable bridge that answers "[ERROR] ..." is a FAILED query, not a result.
        // Returning 0 here made `findstr <module> <pat>` on a module the Ghidra project
        // never imported look like a successful search that found nothing.
        if (response.rfind("[ERROR]", 0) == 0 || response.find("\n[ERROR]") != std::string::npos) {
            // Extract verb + module from "VERB <module> ..." for a message that says what to do.
            std::string verb, mod;
            { size_t a = bridgeCmd.find(' ');
              if (a != std::string::npos) { verb = bridgeCmd.substr(0, a);
                  size_t b = bridgeCmd.find(' ', a + 1);
                  mod = bridgeCmd.substr(a + 1, (b == std::string::npos ? bridgeCmd.size() : b) - a - 1); } }
            if (response.find("Program not found") != std::string::npos) {
                std::cerr << "[ERROR] `" << (verb.empty() ? bridgeCmd : verb) << "` is a GHIDRA-PROJECT query, and '"
                          << mod << "' is not imported into the open Ghidra project.\n"
                          << "        This is NOT the answer \"there are none\" - the module was never searched at all.\n"
                          << "        Either import " << mod << " into the Ghidra project, or use a NATIVE verb that reads\n"
                          << "        the file on disk: `strsearch`/`bytesearch` for string data, `decompilegrep` for\n"
                          << "        pseudo-C text, `ripxref` for references.\n";
            } else {
                std::cerr << "[ERROR] bridge query `" << bridgeCmd << "` failed; the output above is an error, not a result.\n";
            }
            return 6;
        }
        return 0;
    }
    std::cerr << "[ERROR] Bridge not reachable on port " << GetBridgePort() << ".\n"
              << "        This command requires the persistent bridge (run_bridge.bat).\n";
    return 1;
}

// ============================================================
// Hook log helpers
// ============================================================

// Drain the hook log buffer once and print to stdout.
// Returns false if pipe send failed.
static bool DoGetLogs(const std::string& pipe) {
    std::string resp;
    if (!PipeClient::Send(pipe, "GETLOGS\n", resp)) {
        std::cerr << "Pipe error (GETLOGS).\n";
        return false;
    }
    // Only print if there's real content (not the empty notice)
    if (!resp.empty() && resp != "OK (no new entries)\n")
        std::cout << resp << std::flush;
    return true;
}

// Poll GETLOGS every intervalMs until Ctrl+C.
static int DoWatch(const std::string& pipe, int intervalMs) {
    std::cerr << "[watch] Polling hook logs every " << intervalMs
        << "ms — Ctrl+C to stop.\n";

    // Install a console Ctrl+C handler so we can exit cleanly
    static bool s_stop = false;
    SetConsoleCtrlHandler([](DWORD type) -> BOOL {
        if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT) {
            s_stop = true; return TRUE;
        }
        return FALSE;
        }, TRUE);

    while (!s_stop) {
        if (!DoGetLogs(pipe)) break;
        // Sleep in small chunks so Ctrl+C is responsive
        int slept = 0;
        while (!s_stop && slept < intervalMs) {
            Sleep(50);
            slept += 50;
        }
    }

    std::cerr << "[watch] Stopped.\n";
    return 0;
}

static int RunGhidraHeadless(const std::string& module, const std::string& cmd, const std::string& va, const std::string& label) {
    std::wstring exeDir = GetExeDirW();
    std::filesystem::path batPath(exeDir);
    batPath = batPath.parent_path().parent_path() / L"ghidra" / L"run_export_fast.bat";

    if (!FileExistsW(batPath.wstring())) {
        std::wcerr << L"[ERROR] Could not find run_export_fast.bat at " << batPath << L"\n";
        return 1;
    }

    // Create temp file for output
    wchar_t tempPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tempPath);
    wchar_t tempFile[MAX_PATH];
    GetTempFileNameW(tempPath, L"RVT", 0, tempFile);

    std::wstringstream wss;
    wss << L"\"" << batPath.wstring() << L"\"";
    if (cmd == "LABEL") {
        wss << L" LABEL \"" << WidenUtf8(module) << L"\" \"" << WidenUtf8(va) << L"\" \"" << WidenUtf8(label) << L"\"";
    } else {
        wss << L" \"" << WidenUtf8(module) << L"\" \"" << WidenUtf8(va) << L"\" \"" << tempFile << L"\"";
    }

    if (RunProcessLive(wss.str()) != 0) {
        return 1;
    }

    if (cmd != "LABEL") {
        std::ifstream f(tempFile);
        if (f) {
            std::cout << f.rdbuf();
        }
    }
    DeleteFileW(tempFile);
    return 0;
}
#endif // !RM_NO_LIVE  (Ghidra bridge / live-session cluster)

// ============================================================
// main
// ============================================================


// ============================================================
//  explain / digest — the LLM context-bundle verbs (pure static, no Ghidra).
//  Reimplemented natively over ReverseMe_Analysis.lib so a small/local model
//  gets everything about a function in one budgeted, glossary-annotated dump.
// ============================================================
#ifdef REVERSEME_HAVE_NATIVE
#include "ReAnalysis.h"
#include <capstone/capstone.h>
#include "MemAccess.h"   // fieldpp::memAccessFlags - ONE definition of "does this operand write?"
#include "Annotations.h"  // tag/untag/tags/find/show + `--where tag:` : the persistent findings store
#include "Names.h"        // THE name provider (store + project + exports) and the one <fn|rva|name> resolver
#include "DisJson.h"      // func --raw --json
#include "templ/Header.h"    // template/alias comment lines above `func` output
#if !RM_NO_MINIDUMP
#include <dbghelp.h>   // crash/minidump verb only (dropped under RM_NO_MINIDUMP)
#endif
#include <map>
#include <set>
#include <regex>
#include <algorithm>
#include <cstdint>
#include <cstring>
#include "DecompPostProcess.h"   // shared capstone reconstruction passes (rip/frame/float/jumptable/params)

// Engine jargon a generic model won't know — appended so it isn't lost on Halo/Blam terms.
static const std::vector<std::pair<std::string, std::string>>& Glossary() {
    static const std::vector<std::pair<std::string, std::string>> g = {
        {"bsp",   "BSP — Binary Space Partition; a level's static renderable + collision geometry tree."},
        {"sbsp",  "sbsp — scenario_structure_bsp tag (the level geometry/clusters/collision)."},
        {"scnr",  "scnr — scenario tag (objects, scripts, spawns, trigger volumes for a level)."},
        {"mode",  "mode — render_model tag (a renderable mesh + materials/markers/nodes)."},
        {"coll",  "coll — collision_model tag (per-region collision BSP)."},
        {"phmo",  "phmo — physics_model tag (Havok rigid bodies / shapes)."},
        {"tag",   "tag — a typed game asset with a 4-char group id (sbsp/scnr/mode…), referenced by datum handle."},
        {"datum", "datum handle — a 32-bit id (index | salt) into a data array; the engine's object reference."},
        {"megalo","Megalo — Halo: Reach's gametype scripting VM (conditions + actions over game state)."},
        {"vmf",   "VMF — Von Mises–Fisher lobe; the spherical lightmap encoding used for BSP lighting."},
        {"mopp",  "MOPP — Havok's compressed collision BVH."},
        {"fourcc","FourCC — a 4-byte tag/group id, usually read big-endian (e.g. 'sbsp')."},
        {"lbsp",  "lbsp — per-cluster BSP lighting data block (airprobes / lightmap)."},
        {"sddt",  "sddt — structure design (soft ceilings / kill + safe volumes) data."},
    };
    return g;
}
static std::string LowerCopy(const std::string& s) { std::string t; for (char c : s) t += (char)tolower((unsigned char)c); return t; }
static std::string GlossaryLookup(const std::string& term) {
    std::string t = LowerCopy(term);
    for (auto& kv : Glossary()) if (kv.first == t) return kv.second;
    return "";
}

// Locate a module on disk (same roots as ResolveGhidraVA) → full path + image base.
// P2.1: a `.reverseme` profile in the working directory (or REVERSEME_PROFILE)
// names the binaries under investigation, so every command stops needing a
// quoted `--dll <long path>`:
//
//     dll=E:\SteamLibrary\...\HaloSimulation_tag_release.dll
//     dll=E:\SteamLibrary\...\HaloCampaignEvolved.exe
//
// A profile entry is matched by FILE NAME and only ever ADDS a search location.
// It cannot redirect a module to a different file than the one named on the
// command line, so it can never silently analyse the wrong binary.
static std::vector<std::string> ProfileDllPaths() {
    static bool loaded = false;
    static std::vector<std::string> paths;
    if (loaded) return paths;
    loaded = true;
    // `.reverseme` is a DIRECTORY here (it holds the annotation store), so the
    // profile lives inside it. A plain `.reverseme` FILE is still honoured for
    // anyone who set one up that way.
    std::string file;
    { const char* env = getenv("REVERSEME_PROFILE");
      if (env && *env) file = env; }
    if (file.empty()) {
        // CWD first, then the anchored store (so a run from any directory
        // still sees the repo's profile — same rule as the annotation store).
        std::string anchored = rmstore::SubDir("profile");
        const char* cands[] = { ".reverseme/profile", ".reverseme.conf", ".reverseme", anchored.c_str() };
        for (const char* c : cands) {
            struct stat st{};
            if (stat(c, &st) == 0 && !S_ISDIR(st.st_mode)) { file = c; break; }
        }
    }
    if (file.empty()) return paths;
    std::ifstream f(file);
    if (!f) return paths;
    std::string line;
    while (std::getline(f, line)) {
        std::string t = TrimCopy(line);
        if (t.empty() || t[0] == '#' || t[0] == ';') continue;
        size_t eq = t.find('=');
        if (eq == std::string::npos) continue;
        std::string key = LowerCopy(TrimCopy(t.substr(0, eq))), val = TrimCopy(t.substr(eq + 1));
        if (!val.empty() && val.front() == '"' && val.back() == '"') val = val.substr(1, val.size() - 2);
        if (key == "dll" || key == "exe" || key == "binary") paths.push_back(WidenUtf8(val));
    }
    return paths;
}

// ---------------------------------------------------------------------------
// dll-path cache — remember where an explicit `--dll <path>` pointed, so the
// NEXT run of any verb can auto-resolve the same module by basename.
//
// WHY: the MCC binaries live under `…\MCC\Binaries\Win64\`, four directories
// below a Steam library root; FindModulePath only descends two, so it never
// finds them and every command needed `--dll <long path>` re-typed. The Ghidra
// verbs auto-resolved while the native ones did not — the exact inconsistency
// this removes. Like the profile, the cache ONLY ADDS a search location and is
// matched by basename, so it can never redirect a module to a different file.
// ---------------------------------------------------------------------------
static std::string DllCacheFile() { return rmstore::SubDir("dllpaths.txt"); }

static std::vector<std::pair<std::string, std::string>> LoadDllCache() {
    std::vector<std::pair<std::string, std::string>> out;
    std::ifstream f(DllCacheFile());
    std::string l;
    while (std::getline(f, l)) {
        while (!l.empty() && (l.back() == '\r' || l.back() == '\n')) l.pop_back();
        size_t tab = l.find('\t');
        if (tab == std::string::npos) continue;
        std::string bn = l.substr(0, tab), full = l.substr(tab + 1);
        if (!bn.empty() && !full.empty()) out.push_back({ bn, full });
    }
    return out;
}

// One-shot module paths: while a DllRecordGuard is alive, a `--dll <path>` is analysed but
// NOT recorded in dllpaths.txt. Internal re-invocations (`index` built on demand by
// builddiff/callers/calltree, `xrefdata` handing off to `dataxref`, diffreach's --dll-a/-b)
// pass the path they were given without the user having typed --dll, so they must never
// change what a module name means for later runs. Only an explicit user `--dll` records.
static int g_dllRecordSuppress = 0;
struct DllRecordGuard { DllRecordGuard() { ++g_dllRecordSuppress; } ~DllRecordGuard() { --g_dllRecordSuppress; } };
static void NoteResolvedDll(const std::string& fullPath) {
    if (fullPath.empty() || g_dllRecordSuppress > 0) return;
    std::string full = WideToUtf8(fullPath);
    size_t slash = full.find_last_of("\\/");
    std::string bn = (slash == std::string::npos) ? full : full.substr(slash + 1);
    if (bn.empty()) return;
    std::string bnl = LowerCopy(bn);
    std::vector<std::string> lines; bool present = false;
    { std::ifstream f(DllCacheFile()); std::string l;
      while (std::getline(f, l)) {
          while (!l.empty() && (l.back() == '\r' || l.back() == '\n')) l.pop_back();
          size_t tab = l.find('\t');
          if (tab != std::string::npos && LowerCopy(l.substr(0, tab)) == bnl) {
              present = true; l = bn + "\t" + full;   // refresh the path in place
          }
          if (!l.empty()) lines.push_back(l);
      } }
    if (!present) lines.push_back(bn + "\t" + full);
    std::string file = DllCacheFile();
    size_t s = file.find_last_of("\\/");
    if (s != std::string::npos) annot::EnsureDir(file.substr(0, s));
    std::ofstream o(file, std::ios::trunc | std::ios::binary);
    if (!o) return;
    for (auto& ln : lines) o << ln << "\n";
}

static bool FindModulePathPe(const std::string& moduleName, std::string& outPath, uint64_t& outBase);
// Xbox 360 modules: `<name>.xex` (or a bare/.dll name with no PE of that name) resolves to the cached extracted PE (src/xex).
// `--dll <path>` of a whole-binary verb (decompile-all, emit, bytecmp, behavecmp, recomp1, ptrfeat, rebuild): the module is this file
static std::string g_wholeDll;
static bool FindModulePath(const std::string& moduleName, std::string& outPath, uint64_t& outBase) {
    if (!g_wholeDll.empty()) { if (!ReadPeImageBase(g_wholeDll, outBase)) return false; outPath = g_wholeDll; NoteResolvedDll(outPath); return true; }
    std::string lower = LowerCopy(moduleName);
    bool isXex = lower.size() > 4 && lower.compare(lower.size() - 4, 4, ".xex") == 0;
    auto viaXex = [&](const std::string& tok) { std::string pe, xp; uint64_t b = 0;
        if (xexcache::ResolveModule(tok, pe, xp) && ReadPeImageBase(pe, b)) { outPath = pe; outBase = b; return true; }
        return false; };
    if (isXex) {
        if (viaXex(moduleName)) return true;
        // The xex resolver's own remembered map is per-process only. Fall back to a full .xex path learned
        // elsewhere, by basename, running it back through the materializer: the profile (`dll=` — what the GUI
        // and `--profile` register) first, then dllpaths.txt (a previous explicit `--dll`).
        std::string wantBn = LowerCopy(moduleName);
        for (auto& p : ProfileDllPaths()) {
            size_t slash = p.find_last_of("/\\");
            std::string bn = slash == std::string::npos ? p : p.substr(slash + 1);
            if (LowerCopy(bn) == wantBn && viaXex(p)) return true;
        }
        for (auto& pr : LoadDllCache())
            if (LowerCopy(pr.first) == wantBn && viaXex(pr.second)) return true;
        return false;
    }
    if (FindModulePathPe(moduleName, outPath, outBase)) return true;
    return viaXex(moduleName);
}
static bool FindModulePathPe(const std::string& moduleName, std::string& outPath, uint64_t& outBase) {
    auto tryOne = [&](const std::string& p) -> bool {
        uint64_t base = 0; if (ReadPeImageBase(p, base)) { outPath = p; outBase = base; return true; }
        return false;
    };
    // Profile first: it is the binary the user explicitly said they are working on,
    // and it beats a same-named file found by scanning the DLL-search roots.
    { std::string wantLower = LowerCopy(moduleName);
      for (auto& p : ProfileDllPaths()) {
          size_t slash = p.find_last_of("/\\");
          std::string baseName = (slash == std::string::npos) ? p : p.substr(slash + 1);
          if (LowerCopy(baseName) == wantLower && tryOne(p)) return true;
      } }
    // dll-path cache: a basename learned from a previous explicit `--dll`.
    { std::string wantBn = LowerCopy(moduleName);
      for (auto& pr : LoadDllCache())
          if (LowerCopy(pr.first) == wantBn && tryOne(pr.second)) return true; }
    // Steam-library auto-discovery: the Windows original hardcoded C:\...\steamapps
    // roots + %LOCALAPPDATA%, which are meaningless on Linux. The portable form takes
    // a ':'-separated root list from REVERSEME_DLL_ROOTS and walks each root up to two
    // directories deep (mirroring the original's descent), via opendir/readdir. When
    // the env var is unset there are no roots to scan and resolution relies on the
    // profile / dll cache / explicit --dll (documented behaviour change from Windows).
    const char* rootsEnv = getenv("REVERSEME_DLL_ROOTS");
    if (!rootsEnv || !*rootsEnv) return false;
    auto isDirEntry = [](const std::string& full) { struct stat st{}; return stat(full.c_str(), &st) == 0 && S_ISDIR(st.st_mode); };
    std::string spec = rootsEnv, root; size_t start = 0;
    while (start <= spec.size()) {
#ifdef _WIN32
        size_t colon = spec.find(';', start);   // Windows: ';'-separated (':' is in every drive path)
#else
        size_t colon = spec.find(':', start);
#endif
        root = spec.substr(start, colon == std::string::npos ? std::string::npos : colon - start);
        start = (colon == std::string::npos) ? spec.size() + 1 : colon + 1;
        if (root.empty()) continue;
        while (root.size() > 1 && root.back() == '/') root.pop_back();
        if (tryOne(root + "/" + moduleName)) return true;                 // root/module
        DIR* d = opendir(root.c_str());
        if (!d) continue;
        struct dirent* e;
        while ((e = readdir(d))) {
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            std::string d1 = root + "/" + e->d_name;
            if (!isDirEntry(d1)) continue;
            if (tryOne(d1 + "/" + moduleName)) { closedir(d); return true; }   // 1 deep
            DIR* d2 = opendir(d1.c_str());
            if (!d2) continue;
            struct dirent* e2;
            while ((e2 = readdir(d2))) {
                if (!strcmp(e2->d_name, ".") || !strcmp(e2->d_name, "..")) continue;
                std::string d2p = d1 + "/" + e2->d_name;
                if (!isDirEntry(d2p)) continue;
                if (tryOne(d2p + "/" + moduleName)) { closedir(d2); closedir(d); return true; }   // 2 deep
            }
            closedir(d2);
        }
        closedir(d);
    }
    return false;
}

// Non-static (external linkage): NativeDecompile.obj references FindModuleDiskPath(name) -> on-disk path.
// The native `func` path passes the full DLL path as the dllOverride, so this is the fallback locator only.
std::string FindModuleDiskPath(const std::string& moduleName) {
    std::string path; uint64_t base = 0;
    if (FindModulePath(moduleName, path, base)) return path;
    return std::string();
}

// Load the raw PE + section table, then scan a function's bytes for RIP-relative LEAs that
// point at known strings (the same trick the GUI uses) → strings the function references.
struct ExSec { uint32_t va, rs, rp, ch, vs; char name[9]; };
static bool LoadPeImage(const std::string& path, std::vector<uint8_t>& img, std::vector<ExSec>& secs) {
    std::ifstream f(std::filesystem::path(path), std::ios::binary); if (!f) return false;
    img.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
    if (img.size() < 0x40) return false;
    uint32_t e; memcpy(&e, &img[0x3C], 4); if ((size_t)e + 24 > img.size()) return false;
    uint16_t ns, os; memcpy(&ns, &img[e + 6], 2); memcpy(&os, &img[e + 20], 2);
    size_t tab = (size_t)e + 24 + os;
    for (int i = 0; i < ns; ++i) { size_t s = tab + (size_t)i * 40; if (s + 40 > img.size()) break;
        ExSec sc{}; memcpy(&sc.name, &img[s + 0], 8); sc.name[8] = 0;
        memcpy(&sc.vs, &img[s + 8], 4); memcpy(&sc.va, &img[s + 12], 4); memcpy(&sc.rs, &img[s + 16], 4);
        memcpy(&sc.rp, &img[s + 20], 4); memcpy(&sc.ch, &img[s + 36], 4); secs.push_back(sc); }
    return true;
}
// STRINGS REACHED THROUGH A DATA RECORD (BENCHMARK R7). Asserts, format tables and
// registration rows are `{char* a; char* b; int line}` structs in .rdata, and the code
// `lea`s the RECORD, never the string, so a string-only reference model sees nothing.
// For every 8-aligned qword in initialized non-code data that points at a known string,
// the record base R = slot - k (k = 0, 8, 16) is mapped to that string when every qword
// in [R, slot] is a pointer into the image (a pointer-shaped struct). A record holding
// several strings maps to them joined with " | " in field order.
// `out` receives ONLY record entries (never overwrites a direct string at the same rva).
static void RecordStrings(const std::vector<uint8_t>& img, const std::vector<ExSec>& secs, uint64_t base,
                          const std::map<uint32_t, std::string>& strAt, std::map<uint32_t, std::string>& out) {
    uint32_t imgEnd = 0; for (auto& s : secs) imgEnd = (std::max)(imgEnd, s.va + (std::max)(s.vs, s.rs));
    auto isPtr = [&](uint64_t v) { return v >= base && v < base + imgEnd; };
    std::map<uint32_t, std::vector<std::pair<int, std::string>>> rec;   // R -> (k, string)
    for (auto& s : secs) {
        if ((s.ch & 0x20000000u) || !(s.ch & 0x40u) || !s.rs || (size_t)s.rp >= img.size()) continue;
        size_t n = (std::min)((size_t)s.rs, img.size() - s.rp) & ~(size_t)7;
        const uint8_t* d = img.data() + s.rp;
        for (size_t i = 0; i + 8 <= n; i += 8) {
            uint64_t v; std::memcpy(&v, d + i, 8);
            if (!isPtr(v)) continue;
            auto it = strAt.find((uint32_t)(v - base)); if (it == strAt.end()) continue;
            for (int k = 0; k <= 16; k += 8) {
                if ((size_t)k > i) break;
                bool ok = true;
                for (int j = 8; j <= k && ok; j += 8) { uint64_t w; std::memcpy(&w, d + i - j, 8); ok = isPtr(w); }
                if (!ok) break;
                rec[s.va + (uint32_t)(i - k)].push_back({ k, it->second });
            }
        }
    }
    for (auto& kv : rec) {
        if (strAt.count(kv.first)) continue;
        auto v = kv.second; std::sort(v.begin(), v.end(), [](auto& a, auto& b) { return a.first < b.first; });
        std::string j; for (auto& x : v) { if (!j.empty()) j += " | "; j += x.second; }
        out[kv.first] = j;
    }
}
// strAt for trait scans: direct strings PLUS record strings (see RecordStrings).
static void AddRecordStrings(const std::vector<uint8_t>& img, const std::vector<ExSec>& secs, uint64_t base,
                             std::map<uint32_t, std::string>& strAt) {
    std::map<uint32_t, std::string> r; RecordStrings(img, secs, base, strAt, r);
    for (auto& kv : r) strAt.emplace(kv.first, "[rec] " + kv.second);
}

static std::vector<std::string> StringsRefdBy(const std::vector<uint8_t>& img, const std::vector<ExSec>& secs,
                                              uint32_t fnStart, uint32_t fnEnd,
                                              const std::map<uint32_t, std::string>& strAt) {
    std::vector<std::string> out; std::set<std::string> seen;
    for (auto& s : secs) {
        if (!(s.ch & 0x20000000)) continue;                     // executable sections only
        uint32_t lo = (std::max)(fnStart, s.va), hi = (std::min)(fnEnd, s.va + s.rs);
        if (lo >= hi || (size_t)s.rp >= img.size()) continue;
        const unsigned char* d = img.data() + s.rp;
        for (uint32_t va = lo; va + 6 <= hi; ) {
            size_t i = va - s.va, p = i; unsigned char b = d[i];
            if (b >= 0x40 && b <= 0x4f) { p = i + 1; b = d[p]; }
            if (b == 0x8d && (d[p + 1] & 0xC7) == 0x05) {       // LEA r,[rip+disp32]
                int disp; memcpy(&disp, d + p + 2, 4);
                uint32_t tgt = (uint32_t)((int64_t)(va + (uint32_t)(p + 6 - i)) + disp);
                auto it = strAt.find(tgt);
                if (it != strAt.end() && seen.insert(it->second).second) out.push_back(it->second);
                va += (uint32_t)(p + 6 - i); continue;
            }
            ++va;
        }
    }
    return out;
}

static std::string JsonEsc(const std::string& s) {
    std::string o; for (char c : s) { if (c == '"' || c == '\\') { o += '\\'; o += c; }
        else if (c == '\n') o += "\\n"; else if (c == '\t') o += "\\t"; else if ((unsigned char)c < 0x20) {} else o += c; } return o;
}

// `digest`'s neighbourhood mapper. DigestPeT is templated on the section struct
// so it can be driven straight off the ExSec table we already load here.
#include "DigestAnalysis.h"
#include "DigestPe.h"
typedef DigestPeT<ExSec> DigestPe;

// Load every known name (rva -> name) for a module. Thin wrapper over the ONE name provider
// (Names.h): project labels > annotation store > PE exports, auto names (sub_/FUN_/...) skipped.
// Kept under its historical name because ~20 verbs call it; see docs/NAMES.md.
static void LoadProjectLabels(const std::string& moduleName, const std::string& dllPath, uint64_t base,
                              std::map<uint32_t, std::string>& out) {
    const rmnames::Provider& P = rmnames::For(moduleName, WideToUtf8(dllPath), base);
    for (auto& kv : P.best) out[kv.first] = rmnames::Shown(kv.second);   // guesses carry the `?` mark
}

// Resolve a user <fn|rva|name> argument through the provider. Prints the error (with close
// matches) and returns false when it can't. EVERY verb that takes a function/address token
// should come through here so `func X` and `digest X` can never disagree about what X is.
static bool ResolveFnArg(const std::string& moduleName, const std::string& dllPath, uint64_t base,
                         const std::string& tok, uint32_t& rva, const char* what = nullptr) {
    std::string err;
    if (rmnames::Resolve(rmnames::For(moduleName, WideToUtf8(dllPath), base), tok, rva, err)) return true;
    std::cerr << "[ERROR] " << (what ? std::string(what) + ": " : std::string()) << err << "\n";
    return false;
}

// <addr|name> argument -> VA. A 0x-prefixed token is a number (no store load needed);
// anything else goes through the name resolver, which tries NAMES before bare hex, so
// a name that happens to be all-hex (`face`, `added`) is never read as a number.
static bool ResolveAddrArg(const std::string& moduleName, const std::string& dllPath, uint64_t base,
                           const std::string& tokRaw, uint64_t& va) {
    std::string t = TrimCopy(tokRaw);    // `x+off` forms (module+rva, name+off) -> resolver
    if (t.find('+') == std::string::npos && t.size() > 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X')) {
        uint64_t v = 0;
        if (ParseHex64(t, v)) { bool rb = false; va = base + ResolveModuleRva(v, base, rb); return true; }
    }
    uint32_t nr = 0; if (!ResolveFnArg(moduleName, dllPath, base, tokRaw, nr)) return false;
    va = base + nr; return true;
}

// Static TLS / thread-local hooks. Defined in TlsAnalysis.h (included further down,
// after PeGeom); forward-declared here so `func` and `explain` can use them.
//   TlsAnnotateListing — append TEB/TLS idiom comments to a raw `func` listing.
//   TlsPinSection      — "how to pin this statically" writer list for `explain`.
static void TlsAnnotateListing(const std::string& moduleTok, const std::string& dllOverride,
                               uint32_t fnStart, std::string& listing);
static std::string TlsPinSection(const std::string& moduleTok, const std::string& dllOverride,
                                 uint32_t fnStart, uint32_t fnEnd);

static int RunDigest(int argc, char** argv, std::string* jsonSink = nullptr);

// Direct callers of `fn` from the persistent call-graph index (CallGraph.h, defined below).
// false = no usable index (the caller falls back to a sweep).
static bool IndexCallersOf(const std::string& modName, const std::string& pePath, uint32_t fn, std::vector<uint32_t>& out);

// GlobalExplain.h (included near the end of this file): explain on a DATA address.
namespace gexplain {
inline int Run(const std::string& modName, const std::string& path, uint64_t base, uint32_t rva, bool json, size_t maxFns);
inline bool ViaLoaded(const std::vector<uint8_t>& img, const std::vector<ExSec>& secs, uint64_t base,
                      uint32_t fn, uint32_t end, uint32_t site, uint32_t g, const std::string& baseReg, uint32_t& loadAt);
}

static std::string ClassTagFor(const std::string& moduleName, const std::string& pe, uint64_t base, uint32_t rva);   // cls/VerbRun.h: "c_foo (ctor)" or "" (stored memberships only)
static std::string ClassNameFor(const std::string& moduleName, const std::string& pe, uint64_t base, uint32_t rva);  // cls/VerbRun.h: bare owning-class name or ""
static std::string ClassLayoutHeader(const std::string& moduleName, const std::string& pe, uint64_t base, const std::string& cls, size_t maxFields);  // cls/VerbRun.h
// dc pseudo-C with the same class/field naming `func` uses (defined with the field-name synthesiser, below).
static bool DecompileFieldNamed(const std::string& moduleName, const std::string& pe, uint64_t base, uint32_t rva, bool classAware, std::string& out, std::string& err);
static bool ImageIsPowerPc(const std::string& pe);   // defined with RunFuncDc
static int RunExplain(int argc, char** argv) {
    // --- parse flags + positionals ---
    bool json = false, noProject = false, full = false; long budget = 0, maxWriters = 0; std::string dllOverride, glossaryTerm;
    std::vector<std::string> pos;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--json") json = true;
        else if (a == "--full") full = true;   // also append the field-named pseudo-C (one call instead of explain + func)
        else if (a == "--no-project") noProject = true;
        else if (a == "--budget" && i + 1 < argc) budget = atol(argv[++i]);
        else if (a == "--max" && i + 1 < argc) maxWriters = atol(argv[++i]);
        else if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i];
        else if (a == "--glossary" && i + 1 < argc) glossaryTerm = argv[++i];
        else pos.push_back(a);
    }
    if (!glossaryTerm.empty()) {
        std::string def = GlossaryLookup(glossaryTerm);
        std::cout << (def.empty() ? ("(no glossary entry for '" + glossaryTerm + "')") : def) << "\n";
        return def.empty() ? 1 : 0;
    }
    if (pos.empty()) { std::cerr << "usage: reverseme explain <module>+<rva> | <module> <addr> [--json] [--budget N] [--dll <path>]\n           reverseme explain --glossary <term>\n"; return rmhelp::UsageHint("explain"); }

    // --- resolve module → disk path + rva ---
    std::string moduleName, rvaTok;
    { std::string first = pos[0]; size_t plus = first.find('+');
      if (plus != std::string::npos) { moduleName = ResolveModuleName(TrimCopy(first.substr(0, plus))); rvaTok = TrimCopy(first.substr(plus + 1)); }
      else { moduleName = ResolveModuleName(first); if (pos.size() >= 2) rvaTok = TrimCopy(pos[1]); } }
    if (rvaTok.empty()) { std::cerr << "[ERROR] explain: no address or name given\n"; return 1; }
    std::string path; uint64_t base = 0;
    if (!dllOverride.empty()) { path = WidenUtf8(dllOverride); if (!ReadPeImageBase(path, base)) { std::cerr << "[ERROR] can't read --dll path\n"; return 2; } NoteResolvedDll(path); }
    else if (!FindModulePath(moduleName, path, base)) { std::cerr << "[ERROR] couldn't find " << moduleName << " on disk. Pass --dll <path>.\n"; return 2; }
    // Accept EITHER a full VA (imageBase + rva) or a bare RVA, in BOTH spellings
    // (`module+0xRVA` and `module 0xADDR`). The two-token form used to subtract the
    // image base unconditionally, so a bare RVA underflowed and was truncated to 32
    // bits: `explain <mod> 0x19DF80` silently became +0x8019DF80 and reported "no
    // function contains …" for an address the caller never typed. Script/repl hit it
    // every time because the runner injects the module in front of the address,
    // turning the one-token form into the two-token form.
    // Address OR name (store/project/export) -- one resolver for every verb (Names.h).
    uint32_t rva = 0;
    if (!ResolveFnArg(moduleName, path, base, rvaTok, rva)) return 1;
    {   // a DATA address (a global): its writers with the statement at each site, then readers
        std::vector<uint8_t> gi; std::vector<ExSec> gs; const ExSec* sec = nullptr;
        if (LoadPeImage(path, gi, gs)) for (auto& s : gs) if (rva >= s.va && rva < s.va + (std::max)(s.vs, s.rs)) { sec = &s; break; }
        if (sec && !(sec->ch & 0x20000000u)) return gexplain::Run(moduleName, WideToUtf8(path), base, rva, json, maxWriters > 0 ? (size_t)maxWriters : 24);
    }

    std::string pe = WideToUtf8(path);   // narrow path for the lib
    std::string err;
    if (ImageIsPowerPc(pe)) {   // Xbox 360: what the function table and the link map say (call graph / pseudo-C are x64 only)
        unsigned fs = 0, fe = 0; std::string e2;
        bool have = NativeAnalyze::FindContainingFunction(pe, rva, fs, fe, e2) && fe > fs;
        const rmnames::Provider& PN = rmnames::For(moduleName, pe, base);
        uint32_t at = have ? fs : rva; auto si = PN.srcInfo.find(at);
        std::string nm = PN.display(at); uint32_t size = have ? fe - fs : (si != PN.srcInfo.end() ? si->second.size : 0);
        if (json) {
            std::cout << "{\"module\":\"" << JsonEsc(moduleName) << "\",\"arch\":\"powerpc\",\"rva\":" << at << ",\"va\":" << (base + at) << ",\"name\":\"" << JsonEsc(nm)
                      << "\",\"size\":" << size << ",\"from\":\"" << JsonEsc(si != PN.srcInfo.end() ? si->second.obj : "") << "\",\"decorated\":\""
                      << JsonEsc(si != PN.srcInfo.end() ? si->second.decorated : "") << "\"}\n";
            return have || si != PN.srcInfo.end() ? 0 : 3;
        }
        std::cout << "// explain " << moduleName << "+0x" << std::hex << at << std::dec << "  (PowerPC / Xbox 360 image)\n";
        std::cout << rmtempl::TemplateHeader(PN, at);
        std::cout << "name:       " << nm << "\n";
        if (si != PN.srcInfo.end() && !si->second.decorated.empty()) std::cout << "decorated:  " << si->second.decorated << "   (encodes the parameter and return types)\n";
        if (size) std::cout << "size:       " << size << " bytes" << (have ? "  (.pdata)" : "  (link map)") << "\n";
        if (!have && si == PN.srcInfo.end()) { std::cerr << "[ERROR] no function contains " << moduleName << "+0x" << std::hex << rva << "\n"; return 3; }
        std::cout << "// callers, callees and pseudo-C need the PowerPC analysis, which this build does not include.\n";
        return 0;
    }
    NativeAnalyze::Report rep;
    unsigned long long __t0 = GetTickCount64();
    auto TICK = [&](const char* w) { if (const char* __e = getenv("REVERSEME_TIMING")) { if (*__e) fprintf(stderr, "[t] %-18s %llums\n", w, (unsigned long long)(GetTickCount64() - __t0)); } __t0 = GetTickCount64(); };
    if (!NativeAnalyze::Analyze(pe, rep, err)) { std::cerr << "[ERROR] analyze failed: " << err << "\n"; return 3; }
    TICK("analyze");
    unsigned fnStart = 0, fnEnd = 0;
    bool haveFn = NativeAnalyze::FindContainingFunction(pe, rva, fnStart, fnEnd, err) && fnEnd > fnStart;
    // Chained/mid-function .pdata: FindContainingFunction only knows primary-begin RUNTIME_FUNCTIONs, so
    // it ERRORS on a CHAININFO continuation address (e.g. +0x66dce8f inside the fn at +0x66dce50) and
    // under-reports size on split functions. pdataBounds resolves ANY rva to its owner's coalesced
    // [start,end] — authoritative for the true extent, so prefer it whenever the .pdata covers rva.
    // Load the image + .pdata section map ONCE here; the caller loop below reuses `pdImg`/`pdSecs` to
    // resolve each xref site to its owner via the O(log n) .pdata binary search (FindContainingFunction
    // is ~50ms/call, which hangs explain on hot symbols with thousands of callers).
    std::vector<uint8_t> pdImg; std::vector<decpp::Sec> pdSecs; bool pdOk = false;
    {
        std::vector<ExSec> pr;
        if (LoadPeImage(path, pdImg, pr)) {
            for (auto& s : pr) pdSecs.push_back({ s.va, 0u, s.rp, s.rs, s.ch });
            pdOk = true;
            uint32_t owS = 0, owE = 0;
            if (decpp::pdataBounds(pdImg, pdSecs, rva, owS, owE) && owE > owS) { fnStart = owS; fnEnd = owE; haveFn = true; }
        }
    }
    if (!haveFn) {
        std::cerr << "[ERROR] no function contains " << moduleName << "+0x" << std::hex << rva << "\n"; return 3; }
    if (rva != fnStart)
        std::cerr << "// note: " << moduleName << "+0x" << std::hex << rva
                  << " is inside function +0x" << fnStart << std::dec << "; explaining the whole owner.\n";

    // name maps
    std::map<uint32_t, std::string> fnNames;   // beginRva -> best name
    for (auto& fe : rep.functions) fnNames[fe.beginRva] = (!fe.name.empty()) ? fe.name : std::string();
    if (!noProject) {                          // overlay the user's project labels (they win)
        std::map<uint32_t, std::string> proj; LoadProjectLabels(moduleName, path, base, proj);
        for (auto& kv : proj) fnNames[kv.first] = kv.second;
    }
    auto nameOf = [&](uint32_t r) -> std::string {
        auto it = fnNames.find(r); if (it != fnNames.end() && !it->second.empty()) return it->second;
        char b[24]; snprintf(b, sizeof b, "sub_%llX", (unsigned long long)(base + r)); return b; };
    std::string fnName = nameOf(fnStart);

    // strings referenced
    std::map<uint32_t, std::string> strAt; for (auto& se : rep.strings) if (se.value.size() >= 4) strAt[se.rva] = se.value;
    std::vector<uint8_t> img; std::vector<ExSec> secs; std::vector<std::string> refStrs;
    if (LoadPeImage(path, img, secs)) { AddRecordStrings(img, secs, base, strAt); refStrs = StringsRefdBy(img, secs, fnStart, fnEnd, strAt); }
    TICK("strings");

    // callees (keep only real function starts; the rest are indirect/imported/unresolved)
    std::vector<std::pair<std::string, uint32_t>> callees; int indirectCalls = 0;
    { std::vector<NativeAnalyze::CalleeSite> cs;
      if (NativeAnalyze::FindDirectCalleesOf(pe, fnStart, fnEnd, cs, err)) {
          std::set<uint32_t> seen;
          for (auto& c : cs) {
              if (!fnNames.count(c.calleeRva)) { ++indirectCalls; continue; }
              if (seen.insert(c.calleeRva).second) callees.push_back({ nameOf(c.calleeRva), c.calleeRva }); } } }
    TICK("callees");
    // callers (xrefs to fnStart → containing function). Hot helpers (FMemory_Malloc, FName ctor, …) have
    // thousands of xref sites; resolving the containing function of every one is O(sites·funcs) and hangs
    // explain past the timeout. Cap the sites we resolve and report the raw total so the count is honest.
    std::vector<std::pair<std::string, uint32_t>> callers; size_t callerSites = 0; bool callersCapped = false;
    // Prefer the call-graph index (the same edges `callers` prints, incl. functions without
    // .pdata). The linear sweep below desynchronises in places and missed main_game_reset_map
    // as the one caller of 0x1AE0A0 (R14).
    std::vector<uint32_t> idxCallers;
    if (IndexCallersOf(moduleName, pe, fnStart, idxCallers)) {
        callerSites = idxCallers.size();
        for (uint32_t c : idxCallers) { if (callers.size() >= 64) { callersCapped = true; break; } callers.push_back({ nameOf(c), c }); }
    }
    else { std::vector<unsigned> refs;
      if (NativeAnalyze::FindXrefsTo(pe, fnStart, refs, err)) {
          callerSites = refs.size();
          const size_t kMaxCallerSites = 20000;               // bound work; each resolve is a fast .pdata search
          std::set<uint32_t> seen; size_t done = 0;
          for (unsigned r : refs) {
              if (done++ >= kMaxCallerSites) { callersCapped = true; break; }
              // Resolve the xref site to its owning function via the O(log n) .pdata search (fast); fall back
              // to FindContainingFunction only when the site has no .pdata cover (rare, leaf/thunk callers).
              uint32_t cs = 0, ce = 0;
              if (pdOk && decpp::pdataBounds(pdImg, pdSecs, r, cs, ce) && ce > cs) {
                  if (seen.insert(cs).second) callers.push_back({ nameOf(cs), cs });
              } else { unsigned fcs = 0, fce = 0; std::string e2;
                  if (NativeAnalyze::FindContainingFunction(pe, r, fcs, fce, e2) && seen.insert(fcs).second) callers.push_back({ nameOf(fcs), fcs }); } } }
    }
    TICK("callers");
    // struct fields via the first parameter (RCX / this)
    std::vector<NativeAnalyze::FieldAccess> fields;
    NativeAnalyze::RecoverStructAt(pe, fnStart, fnEnd, 0, fields, err);
    TICK("structfields");
    std::sort(fields.begin(), fields.end(), [](auto& a, auto& b) { return a.displacement < b.displacement; });

    // glossary hits (scan name + referenced strings for known terms)
    std::vector<std::string> gloss;
    { std::set<std::string> hit; std::string hay = LowerCopy(fnName); for (auto& s : refStrs) hay += " " + LowerCopy(s);
      for (auto& kv : Glossary()) if (hay.find(kv.first) != std::string::npos && hit.insert(kv.first).second) gloss.push_back(kv.second); }

    char rvaHex[16]; snprintf(rvaHex, sizeof rvaHex, "%X", rva);
    std::string modOff = moduleName + "+0x" + rvaHex;

    // ---------- emit ----------
    if (json) {
        std::ostringstream o; o << "{\n";
        o << "  \"target\": \"" << JsonEsc(modOff) << "\",\n  \"name\": \"" << JsonEsc(fnName) << "\",\n";
        o << "  \"size\": " << (fnEnd - fnStart) << ",\n";
        { std::string ct = ClassTagFor(moduleName, pe, base, rva); if (!ct.empty()) o << "  \"class\": \"" << JsonEsc(ct) << "\",\n"; }
        o << "  \"strings\": ["; for (size_t i = 0; i < refStrs.size(); ++i) o << (i ? "," : "") << "\"" << JsonEsc(refStrs[i]) << "\""; o << "],\n";
        o << "  \"calls\": ["; for (size_t i = 0; i < callees.size(); ++i) o << (i ? "," : "") << "\"" << JsonEsc(callees[i].first) << "\""; o << "],\n";
        o << "  \"calledBy\": ["; for (size_t i = 0; i < callers.size(); ++i) o << (i ? "," : "") << "\"" << JsonEsc(callers[i].first) << "\""; o << "],\n";
        o << "  \"fields\": ["; for (size_t i = 0; i < fields.size(); ++i) o << (i ? "," : "") << "{\"off\":" << fields[i].displacement << ",\"size\":" << fields[i].maxSize << ",\"r\":" << fields[i].readCount << ",\"w\":" << fields[i].writeCount << "}"; o << "]\n}";
        std::cout << o.str() << "\n"; return 0;
    }

    std::ostringstream o;
    auto line = [&](const std::string& s) { o << s << "\n"; };
    line("=== EXPLAIN  " + modOff + "  (" + fnName + ") ===");
    { std::string ct = ClassTagFor(moduleName, pe, base, rva); if (!ct.empty()) line("CLASS  " + ct); }
    line("");
    // heuristic summary
    { std::string sum = "Function " + fnName + " at " + modOff + " (" + std::to_string(fnEnd - fnStart) + " bytes).";
      if (!refStrs.empty()) { sum += " References " + std::to_string(refStrs.size()) + " string(s)"; sum += " incl. \"" + refStrs[0] + "\""; if (refStrs.size() > 1) sum += ", \"" + refStrs[1] + "\""; sum += "."; }
      if (!callees.empty() || indirectCalls) sum += " Calls " + std::to_string(callees.size()) + " function(s)" + (indirectCalls ? " (+" + std::to_string(indirectCalls) + " indirect/import)" : "") + ".";
      if (!fields.empty()) sum += " Accesses a struct/object via its 1st parameter (" + std::to_string(fields.size()) + " fields, widest +0x" + [&]{char b[8];snprintf(b,8,"%X",fields.back().displacement);return std::string(b);}() + ").";
      line("SUMMARY"); line("  " + sum); line(""); }
    if (!refStrs.empty()) { line("REFERENCED STRINGS (" + std::to_string(refStrs.size()) + ")");
        for (auto& s : refStrs) line("  \"" + s + "\""); line(""); }
    if (!callees.empty()) { line("CALLS (" + std::to_string(callees.size()) + " direct" + (indirectCalls ? ", " + std::to_string(indirectCalls) + " indirect/import" : "") + ")");
        for (auto& c : callees) { char b[16]; snprintf(b,16,"%X",(uint32_t)c.second); line("  " + c.first + "   (" + moduleName + "+0x" + b + ")"); } line(""); }
    if (!callers.empty()) {
        std::string hdr = "CALLED BY (" + std::to_string(callers.size());
        if (callersCapped && !idxCallers.empty()) hdr += " of " + std::to_string(callerSites) + " (call-graph index), list truncated";
        else if (callersCapped) hdr += " distinct, sampled from " + std::to_string(callerSites) + " xref sites — hot symbol, list truncated";
        line(hdr + ")");
        for (auto& c : callers) { char b[16]; snprintf(b,16,"%X",(uint32_t)c.second); line("  " + c.first + "   (" + moduleName + "+0x" + b + ")"); } line(""); }
    if (!fields.empty()) { line("STRUCT FIELDS via 1st param / RCX (" + std::to_string(fields.size()) + ")");
        for (auto& f : fields) { char b[64]; snprintf(b,64,"  +0x%-4X  %u-byte  %ur/%uw%s", f.displacement, f.maxSize, f.readCount, f.writeCount, f.leaCount?"  (lea: nested struct/array?)":""); line(b); } line(""); }
    if (!gloss.empty()) { line("GLOSSARY"); for (auto& g : gloss) line("  " + g); line(""); }
    // Where a global / thread-local this function READS is only assigned at runtime, list its
    // WRITERS so the next step is "decompile the writer", not "go attach a debugger".
    { std::string pin = TlsPinSection(moduleName, dllOverride.empty() ? WideToUtf8(path) : dllOverride, fnStart, fnEnd);
      if (!pin.empty()) o << pin; }
    // --full: the field-named pseudo-C inline, so explain + func is one call. Kept after the summary
    // so a reader who only wants the overview still gets it first; --budget still caps the whole page.
    if (full) {
        line(""); line("PSEUDO-C  (reverseme func " + modOff + ")");
        std::string dcOut, dcErr;
        if (DecompileFieldNamed(moduleName, pe, base, fnStart, !noProject, dcOut, dcErr)) {
            if (!dcOut.empty() && dcOut.back() == '\n') dcOut.pop_back();
            line(dcOut);
        } else line("  (decompile failed: " + dcErr + ")");
        line("");
    }

    line("NEXT STEPS");
    if (!full) line("  decompile body:   reverseme func " + modOff);
    line("  list callers:     reverseme xref " + modOff);
    if (!fields.empty()) line("  find a field's writer:  reverseme xrefdata " + moduleName + " <fieldAddr>");
    line("  glossary term:    reverseme explain --glossary <term>");

    std::string out = o.str();
    if (budget > 0 && (long)out.size() > budget) {
        // Truncate on a whole-line boundary so a callee/caller `sub_XXXX` token is never cut mid-hex.
        size_t cut = out.rfind('\n', (size_t)budget);
        if (cut == std::string::npos) cut = (size_t)budget;   // no newline within budget: hard cut
        out = out.substr(0, cut);
        out += "\n… [truncated to --budget " + std::to_string(budget) + " chars, on line boundary]\n";
    }
    std::cout << out;
    return 0;
}

// digest — the call-chain companion to explain. Takes a SET of functions (explicit
// addresses, and/or a root expanded by callees to a depth), and emits a COMPACT
// per-function MAP for each so a whole call chain fits in one LLM prompt.
//
// The map is only useful if the load-bearing facts survive compaction, so on top
// of the classic header (strings / callees) digest emits:
//   * a FIELD MAP per tracked object — the actual offsets, r/w, access size, hit
//     count, stored constants and compared immediates. "9 fields" tells you
//     nothing; `+0x4330 b r (test ...,1)` is the thing you were going to spend
//     twenty minutes hand-decoding.
//   * every INDIRECT CALL as a vtable slot (`call vt+0x58`) against the object it
//     dispatched on, resolved to a concrete target when the vtable can be pinned
//     statically, and explicitly marked `(unresolved)` when it cannot. Collapsing
//     these into "+55 indirect" threw away the interesting half of the function.
// See DigestAnalysis.h for the analysis itself.
//
// ---------------------------------------------------------------------------
//  digest projection (`--select`) and pivoting (`--group-by`).
//
//  digest is deliberately the BROAD verb: point lookups over the whole binary
//  belong to fieldread/fieldwrite/ripxref/bytesearch. Its job is breadth and
//  clustering, and a fixed report per function defeats both — digesting a
//  40-function region buries the 15 lines you wanted in ~900 you did not.
//
//    --select   projects out ONE kind of fact (fields/vcalls/globals/strings/
//               imm/branches/calls), keeping a one-line function header for
//               context. Omitting it keeps the classic report exactly as-is.
//    --group-by INVERTS the output: per-offset / per-vtable-slot / per-callee /
//               per-global rollups ACROSS the whole function set. This is the
//               view that answers "who produces and who consumes this field",
//               and it is how you notice a field is a BITMASK rather than a
//               scalar (three writers, all `bts`/`btr`) — a distinction that
//               has cost this project real hours to see by hand.
//
//  Both compose with --json, and both are honest about caps: a truncated list
//  always prints the TRUE total that was truncated.
// ---------------------------------------------------------------------------
struct DigestSelect {
    bool any = false;                     // false == classic full report
    bool fields = false, vcalls = false, globals = false, strings = false;
    bool imm = false, branches = false, calls = false;
    bool want(bool f) const { return !any || f; }
};
// Parse one --select token list ("fields,vcalls"). Returns false (and names the
// offender) on an unknown kind: silently ignoring a misspelled --select would
// print an empty projection that reads exactly like "this function has none".
static bool ParseSelect(const std::string& spec, DigestSelect& s, std::string& bad) {
    size_t p = 0;
    while (p <= spec.size()) {
        size_t c = spec.find(',', p);
        std::string t = TrimCopy(spec.substr(p, c == std::string::npos ? std::string::npos : c - p));
        for (auto& ch : t) ch = (char)tolower((unsigned char)ch);
        if (!t.empty()) {
            if      (t == "fields" || t == "field")     s.fields = true;
            else if (t == "vcalls" || t == "vcall" ||
                     t == "indirect")                   s.vcalls = true;
            else if (t == "globals" || t == "global")   s.globals = true;
            else if (t == "strings" || t == "string" ||
                     t == "str")                        s.strings = true;
            else if (t == "imm" || t == "imms" ||
                     t == "immediates")                 s.imm = true;
            else if (t == "branches" || t == "branch")  s.branches = true;
            else if (t == "calls" || t == "call")       s.calls = true;
            else { bad = t; return false; }
            s.any = true;
        }
        if (c == std::string::npos) break; p = c + 1;
    }
    return true;
}
// ---- shared RVA-scope filter for fieldwrite / ripxref / bytesearch ----
// A universal struct offset like +0x10 matches everywhere (174 sites), which is unusable. These
// flags narrow the search to somewhere you actually care about:
//   --in <fn|rva>     the containing function of that address (resolved from .pdata/analysis)
//   --range <lo>-<hi> an explicit RVA (or VA) range
// Both accept RVAs or VAs. Multiple --in/--range accumulate (union).
struct RvaScope {
    std::vector<std::pair<uint32_t, uint32_t>> ranges;   // [lo, hi)
    std::vector<std::string> descr;
    bool active() const { return !ranges.empty(); }
    bool contains(uint32_t rva) const {
        if (ranges.empty()) return true;                 // no scope given = everything
        for (auto& r : ranges) if (rva >= r.first && rva < r.second) return true;
        return false;
    }
    // Cheap pre-filter so callers can skip whole functions before disassembling them.
    bool overlaps(uint32_t lo, uint32_t hi) const {
        if (ranges.empty()) return true;
        for (auto& r : ranges) if (lo < r.second && r.first < hi) return true;
        return false;
    }
    std::string summary() const {
        if (descr.empty()) return "";
        std::string s = "  [scope:"; for (auto& d : descr) { s += " "; s += d; } s += "]"; return s;
    }
};

#include "OwnerResolve.h"   // fieldpp::resolveOwner - ONE answer to "which function owns this address"


enum class DigestGroup { None, Field, VSlot, Callee, Global };

// ---------------------------------------------------------------------------
//  digest --where : SELECT FUNCTIONS BY TRAIT  (P1.2)
// ---------------------------------------------------------------------------
// The half that did not exist: you could digest a function you already knew
// about, but you could not ASK WHICH functions have a property. "Every function
// that loops 0x25 times over [x+0x57238]" took a byte search plus reading eight
// functions by hand; it is now one command.
//
// Traits are structural facts read off a linear decode of each function -- never
// heuristics. A function either contains an instruction with that displacement /
// immediate / call target, or it does not.
struct WherePred {
    std::string key, val;
    bool neg = false;
    int  cmpDir = 0;          // -1 = '<', +1 = '>', 0 = equality/substring
    int64_t num = 0;
    bool haveNum = false;
    std::string resolvedFrom;   // calls:/global: given as a NAME -> echoed as `name -> +0xRVA`
    std::shared_ptr<std::regex> re;   // name:/re/ and string:/re/ (case-insensitive ECMAScript)
};
// name:/re/ or string:/re/ -> regex; name:~sub stays a literal substring.
static bool WhereTextMatch(const WherePred& p, const std::string& text) {
    if (p.re) return std::regex_search(text, *p.re);
    std::string pat = LowerCopy(p.val.empty() ? p.val : (p.val[0] == '~' ? p.val.substr(1) : p.val));
    return LowerCopy(text).find(pat) != std::string::npos;
}

static bool ParseWherePred(const std::string& raw, WherePred& p, std::string& err) {
    std::string t = TrimCopy(raw);
    if (!t.empty() && t[0] == '!') { p.neg = true; t = t.substr(1); }
    size_t c = t.find(':');
    if (c == std::string::npos) { err = "expected <trait>:<value>, got '" + raw + "'"; return false; }
    p.key = LowerCopy(TrimCopy(t.substr(0, c)));
    p.val = TrimCopy(t.substr(c + 1));
    if ((p.key == "name" || p.key == "string") && p.val.size() >= 2 && p.val.front() == '/' && p.val.back() == '/') {
        try { p.re = std::make_shared<std::regex>(p.val.substr(1, p.val.size() - 2), std::regex::ECMAScript | std::regex::icase); }
        catch (const std::regex_error& e) { err = "bad regex " + p.val + ": " + e.what(); return false; }
        return true;
    }
    if (!p.val.empty() && (p.val[0] == '>' || p.val[0] == '<')) { p.cmpDir = p.val[0] == '>' ? 1 : -1; p.val = TrimCopy(p.val.substr(1)); }
    if (!p.val.empty() && p.val[0] == '+') p.val = p.val.substr(1);     // vcall:+0x58
    if (!p.val.empty() && p.val[0] != '~') {
        // COUNT-like traits are decimal unless written 0x..., ADDRESS-like traits are hex.
        // Parsing everything as hex made `size:>4000` mean 16384, so a 12241-byte function
        // silently failed a predicate the caller believed it passed -- an under-selection
        // with no visible symptom.
        bool countLike = (p.key == "size" || p.key == "indirect");
        bool explicitHex = p.val.size() > 1 && p.val[0] == '0' && (p.val[1] == 'x' || p.val[1] == 'X');
        bool allDigits = true; for (char c : p.val) if (!isdigit((unsigned char)c)) { allDigits = false; break; }
        uint64_t v = 0;
        if (countLike && !explicitHex && allDigits) { p.num = strtoll(p.val.c_str(), nullptr, 10); p.haveNum = true; }
        else if (ParseHex64(NormaliseHex(p.val), v)) { p.num = (int64_t)v; p.haveNum = true; }
        else { char* e = nullptr; long long d = strtoll(p.val.c_str(), &e, 10); if (e && *e == 0) { p.num = d; p.haveNum = true; } }
    }
    static const char* known[] = { "touches","reads","writes","imm","calls","vcall","global","string","size","indirect","tag","name",nullptr };
    for (int i = 0; known[i]; ++i) if (p.key == known[i]) return true;
    err = "unknown trait '" + p.key + "'. Known: touches, reads, writes, imm, calls, vcall, global, string, size, indirect, tag, name";
    return false;
}

// Structural facts about one function, gathered in a single linear decode.
struct FnTraits {
    std::set<int64_t>  dispAll, dispR, dispW;
    std::set<int64_t>  imms;
    std::set<uint32_t> callTargets;
    std::set<int64_t>  vslots;
    std::set<uint32_t> globals;
    std::vector<std::string> strings;
    uint32_t size = 0;
    uint32_t indirect = 0;
    // ---- shape facts, for `autotag` (structural only, never semantic) ------
    uint32_t insns = 0;
    bool     onlyRet = false;        // body is effectively `ret`
    bool     constRet = false;       // returns a compile-time constant
    int64_t  constRetVal = 0;
    bool     thunk = false;          // single unconditional jmp elsewhere
    bool     hasBackEdge = false;    // a backward jump: this function loops
    std::set<int64_t> bitSet, bitTest;   // displacements touched by bts/btr vs bt/test
    std::set<int64_t> loopTripImms;      // immediates compared while looping
};

namespace fieldpp { inline int unwindFrameRegister(const std::vector<uint8_t>& img,
                                                   const std::vector<decpp::Sec>& dsecs, uint32_t rva); }  // FieldIo.h
// Is a [base+disp] operand a FRAME slot rather than a struct field? rsp always is; rbp only
// when the function's UNWIND_INFO names rbp as its frame register. Treating rbp as a stack
// base unconditionally made `--where writes:0x1CC` miss every function that keeps an object
// pointer in rbp (`movss [rbp+0x1cc], xmm9` in 0x139B0C0), while `fieldwrite` -- which asks
// UNWIND_INFO -- found them (BENCHMARK R3). Both now use the same rule.
// frameReg: the unwind frame register (5 = rbp), -1 = no .pdata (a leaf: rbp is a plain register).
static int TraitFrameReg(const std::vector<uint8_t>& img, const std::vector<ExSec>& secs, uint32_t rva) {
    std::vector<decpp::Sec> ds; for (auto& s : secs) ds.push_back({ s.va, 0u, s.rp, s.rs, s.ch });
    return fieldpp::unwindFrameRegister(img, ds, rva);
}
static inline bool TraitIsFrameBase(int bgp, int frameReg) { return bgp == 4 || (bgp == 5 && frameReg == 5); }

static void ScanFnTraits(csh h, const std::vector<uint8_t>& img, const std::vector<ExSec>& secs,
                         uint64_t base, uint32_t b, uint32_t e,
                         const std::map<uint32_t, std::string>& strAt, FnTraits& t) {
    const ExSec* sec = nullptr;
    for (auto& s : secs) { uint32_t vs = s.vs > s.rs ? s.vs : s.rs; if (b >= s.va && b < s.va + vs) { sec = &s; break; } }
    if (!sec || !(sec->ch & 0x20000000u)) return;
    uint32_t off = b - sec->va; if (off >= sec->rs) return;
    size_t fo = (size_t)sec->rp + off;
    size_t clen = (std::min)((size_t)(e - b), (size_t)(sec->rs - off));
    if (fo + clen > img.size()) clen = img.size() > fo ? img.size() - fo : 0;
    if (!clen) return;
    t.size = (uint32_t)(e - b);
    cs_insn* ins = nullptr;
    size_t n = cs_disasm(h, img.data() + fo, clen, base + b, 0, &ins);
    int frameReg = -2;   // lazily read from UNWIND_INFO on the first rbp-based operand
    for (size_t i = 0; i < n; ++i) {
        cs_insn& in = ins[i]; if (!in.detail) continue; cs_x86& d = in.detail->x86;
        for (int k = 0; k < d.op_count; ++k) {
            cs_x86_op& op = d.operands[k];
            if (op.type == X86_OP_IMM) t.imms.insert((int64_t)op.imm);
            if (op.type != X86_OP_MEM) continue;
            if (op.mem.base == X86_REG_RIP) {
                // rip-relative: resolve the referenced RVA, and note it as a string
                // reference when the analyzer knows a string lives there.
                uint32_t tgt = (uint32_t)((in.address + in.size + (int64_t)op.mem.disp) - base);
                t.globals.insert(tgt);
                auto sit = strAt.find(tgt); if (sit != strAt.end()) t.strings.push_back(sit->second);
                continue;
            }
            if (op.mem.base == X86_REG_INVALID) { if (op.mem.disp) t.globals.insert((uint32_t)op.mem.disp); continue; }
            // A displacement off rsp/rbp is a FRAME LOCAL, not a struct field. Counting
            // `[rsp+0x2D0]` as a hit for `touches:0x2D0` made half the matches noise.
            { int bgp = fieldpp::gpIndex(op.mem.base);
              if (bgp == 5 && frameReg == -2) frameReg = TraitFrameReg(img, secs, b);
              if (bgp >= 0 && TraitIsFrameBase(bgp, frameReg)) continue; }
            int64_t disp = (int64_t)op.mem.disp;
            t.dispAll.insert(disp);
            bool r = false, w = false; fieldpp::memAccessFlags(in, op, k, r, w);
            if (w) t.dispW.insert(disp);
            if (r) t.dispR.insert(disp);
        }
        ++t.insns;
        // bit operations, split by whether they CHANGE the field or only read it.
        if (d.op_count >= 1 && d.operands[0].type == X86_OP_MEM && d.operands[0].mem.base != X86_REG_RIP
            && d.operands[0].mem.base != X86_REG_INVALID) {
            int64_t bd = (int64_t)d.operands[0].mem.disp;
            if (in.id == X86_INS_BTS || in.id == X86_INS_BTR || in.id == X86_INS_BTC) t.bitSet.insert(bd);
            else if (in.id == X86_INS_BT || in.id == X86_INS_TEST) t.bitTest.insert(bd);
        }
        // a backward jump means this function loops
        if ((in.id == X86_INS_JMP || fieldpp::isJcc(in.id)) && d.op_count >= 1 && d.operands[0].type == X86_OP_IMM
            && (uint64_t)d.operands[0].imm <= in.address && (uint64_t)d.operands[0].imm >= base + b)
            t.hasBackEdge = true;
        if (in.id == X86_INS_CALL || in.id == X86_INS_JMP) {
            if (d.op_count >= 1 && d.operands[0].type == X86_OP_IMM && in.id == X86_INS_CALL)
                t.callTargets.insert((uint32_t)((uint64_t)d.operands[0].imm - base));
            // A `jmp` that leaves the function's own range is a TAIL CALL and is a
            // call edge like any other. Recording only `call` made `--where calls:X`
            // blind to every jmp-terminated wrapper -- groundhog.dll's HaloScript
            // `object_create` handler reaches the whole object system through one
            // such wrapper (0x282A14 -> 0x5DCAC8), and a caller walk from it found
            // nothing. `autotag`'s orphan rule had the same hole.
            else if (d.op_count >= 1 && d.operands[0].type == X86_OP_IMM && in.id == X86_INS_JMP
                     && ((uint64_t)d.operands[0].imm < base + b || (uint64_t)d.operands[0].imm >= base + e))
                t.callTargets.insert((uint32_t)((uint64_t)d.operands[0].imm - base));
            else if (d.op_count >= 1 && d.operands[0].type == X86_OP_MEM
                     && d.operands[0].mem.base != X86_REG_RIP && d.operands[0].mem.base != X86_REG_INVALID) {
                t.vslots.insert((int64_t)d.operands[0].mem.disp);        // call [reg+NN] == vtable slot NN
                if (in.id == X86_INS_CALL) ++t.indirect;
            }
            else if (in.id == X86_INS_CALL && d.op_count >= 1 && d.operands[0].type == X86_OP_REG) ++t.indirect;
        }
    }
    // Whole-body shapes. Deliberately narrow: a rule that mislabels a real
    // function as a stub would be a derived fact that is simply false, and the
    // store cannot tell the difference later.
    // Count only REAL instructions: a function range routinely ends in int3/nop
    // alignment padding, and requiring a tiny raw instruction count made the stub
    // and thunk rules match nothing at all.
    size_t realIns = 0;
    for (size_t i = 0; i < n; ++i) if (ins[i].id != X86_INS_NOP && ins[i].id != X86_INS_INT3) ++realIns;
    if (realIns >= 1 && realIns <= 4) {
        bool sawRet = false, sawOther = false; int64_t retVal = 0; bool haveRetVal = false;
        for (size_t i = 0; i < n; ++i) {
            cs_insn& q = ins[i];
            if (q.id == X86_INS_RET) { sawRet = true; continue; }
            if (q.id == X86_INS_NOP || q.id == X86_INS_INT3) continue;
            cs_x86& qd = q.detail->x86;
            // `xor eax,eax` / `mov eax,imm` / `mov al,1` = a constant return
            if (q.id == X86_INS_XOR && qd.op_count == 2 && qd.operands[0].type == X86_OP_REG
                && qd.operands[1].type == X86_OP_REG && qd.operands[0].reg == qd.operands[1].reg
                && fieldpp::gpIndex(qd.operands[0].reg) == 0) { retVal = 0; haveRetVal = true; continue; }
            if (q.id == X86_INS_MOV && qd.op_count == 2 && qd.operands[0].type == X86_OP_REG
                && qd.operands[1].type == X86_OP_IMM && fieldpp::gpIndex(qd.operands[0].reg) == 0) {
                retVal = (int64_t)qd.operands[1].imm; haveRetVal = true; continue; }
            sawOther = true;
        }
        if (sawRet && !sawOther) {
            if (haveRetVal) { t.constRet = true; t.constRetVal = retVal; }
            else t.onlyRet = true;
        }
    }
    if (realIns == 1 && n >= 1 && ins[0].id == X86_INS_JMP && ins[0].detail
        && ins[0].detail->x86.op_count >= 1 && ins[0].detail->x86.operands[0].type == X86_OP_IMM)
        t.thunk = true;
    if (t.hasBackEdge) t.loopTripImms = t.imms;
    if (n) cs_free(ins, n);
}

static bool EvalWherePred(const WherePred& p, const FnTraits& t, uint32_t fnRva,
                          const std::string& fnName, const std::set<std::string>& fnTags) {
    bool hit = false;
    auto numIn = [&](const std::set<int64_t>& s) { return p.haveNum && s.count(p.num) != 0; };
    if      (p.key == "touches")  hit = numIn(t.dispAll);
    else if (p.key == "reads")    hit = numIn(t.dispR);
    else if (p.key == "writes")   hit = numIn(t.dispW);
    else if (p.key == "imm")      hit = numIn(t.imms);
    else if (p.key == "vcall")    hit = numIn(t.vslots);
    else if (p.key == "calls")    hit = p.haveNum && t.callTargets.count((uint32_t)p.num) != 0;
    else if (p.key == "global")   hit = p.haveNum && t.globals.count((uint32_t)p.num) != 0;
    else if (p.key == "string") { for (auto& s : t.strings) if (WhereTextMatch(p, s)) { hit = true; break; } }
    else if (p.key == "name")   hit = WhereTextMatch(p, rmnames::Bare(fnName));   // guesses match by their stored name
    else if (p.key == "tag")      hit = fnTags.count(p.val) != 0;
    else if (p.key == "size")     hit = p.haveNum && (p.cmpDir > 0 ? (int64_t)t.size > p.num : p.cmpDir < 0 ? (int64_t)t.size < p.num : (int64_t)t.size == p.num);
    else if (p.key == "indirect") hit = p.haveNum && (p.cmpDir > 0 ? (int64_t)t.indirect > p.num : p.cmpDir < 0 ? (int64_t)t.indirect < p.num : (int64_t)t.indirect == p.num);
    (void)fnRva;
    return p.neg ? !hit : hit;
}

// C.1/C.2/C.3: the persistent trait index. Included HERE because everything in it
// is written against FnTraits / ScanFnTraits / EvalWherePred above, so the cache
// can only ever hold what the live scanner produces. Also defines `rm index`.
#include "ClassModel.h"     // RTTI class model (also the `classes`/`class` verbs, below)
#include "IndirectFlow.h"   // indirect call edges: vtable slots, vcalls, fn-ptr tables (index region)
#include "TraitIndex.h"
#include "CallGraph.h"     // native callers/callees/calltree/callpath over the index
#include "FnGist.h"        // one-line "what does this function do" from the index (table, ambiguous names)
static int RunIndex(int argc, char** argv);
// The call graph (direct + indirect) of a module from its index, building the index once when needed.
static bool IndexGraphOf(const std::string& modName, const std::string& pePath, cg::Graph& G) {
    std::string sha = annot::Sha256File(pePath); if (sha.empty()) return false;
    std::error_code ec; uint64_t binSize = (uint64_t)std::filesystem::file_size(std::filesystem::path(pePath), ec); if (ec) return false;
    bincache::View view;
    if (!view.Open(sha, binSize)) {
        fprintf(stderr, "// index: %s -- building it now (one-time)\n", view.why.c_str());
        std::vector<std::string> ia = { "rm", "index", modName, "--dll", pePath };
        std::vector<char*> iv; for (auto& x : ia) iv.push_back(const_cast<char*>(x.c_str()));
        { DllRecordGuard once; fflush(stdout); int saved = dup(1); dup2(2, 1); RunIndex((int)iv.size(), iv.data()); fflush(stdout); dup2(saved, 1); close(saved); }
        if (!view.Open(sha, binSize)) return false;
    }
    G.Load(view); return true;
}
static bool IndexCallersOf(const std::string& modName, const std::string& pePath, uint32_t fn, std::vector<uint32_t>& out) {
    std::string sha = annot::Sha256File(pePath); if (sha.empty()) return false;
    std::error_code ec; uint64_t binSize = (uint64_t)std::filesystem::file_size(std::filesystem::path(pePath), ec); if (ec) return false;
    bincache::View view;
    if (!view.Open(sha, binSize)) {                      // build it once, quietly (same as `callers`)
        fprintf(stderr, "// index: %s -- building it now (one-time)\n", view.why.c_str());
        std::vector<std::string> ia = { "rm", "index", modName, "--dll", pePath };
        std::vector<char*> iv; for (auto& x : ia) iv.push_back(const_cast<char*>(x.c_str()));
        { DllRecordGuard once; fflush(stdout); int saved = dup(1); dup2(2, 1); RunIndex((int)iv.size(), iv.data()); fflush(stdout); dup2(saved, 1); close(saved); }
        if (!view.Open(sha, binSize)) return false;
    }
    cg::Graph G; G.Load(view);
    out.assign(G.In(fn).begin(), G.In(fn).end());
    return true;
}
#include "TagDefs.h"       // tagdefs: Blam tag definitions from a tool build
#include "BuildDiff.h"     // builddiff: match functions between two builds

// `jsonSink` exists for `classify`, which needs exactly what `digest --json`
// produces and must not re-derive it: a second copy of the PE load, the
// analyzer set-up, the name resolution and the per-function decode would drift
// out of step with this one the first time either changed. When it is non-null
// the --json document is handed back instead of printed; everything else about
// the run, including the informational `// NOTE` lines, is unchanged.
static int RunDigest(int argc, char** argv, std::string* jsonSink) {
    bool json = false, noProject = false, fullLists = false, expandCallees = false, wantVtables = false;
    long budget = 0; int depth = 1, maxFns = 64; std::string dllOverride;
    DigestSelect sel; DigestGroup group = DigestGroup::None;
    std::vector<std::string> pos, whereToks; bool whereListOnly = false, whereSites = false;
    bool whereVerify = false, whereNoCache = false;   // C.1 cache controls
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--verify") whereVerify = true;
        else if (a == "--no-cache" || a == "--no-index") whereNoCache = true;
        else if (a == "--json") json = true; else if (a == "--no-project") noProject = true;
        else if (a == "--full-lists") fullLists = true; else if (a == "--callees") expandCallees = true;
        else if (a == "--vtables") wantVtables = true;
        else if (a == "--depth" && i + 1 < argc) depth = atoi(argv[++i]);
        else if (a == "--max" && i + 1 < argc) maxFns = atoi(argv[++i]);
        else if (a == "--budget" && i + 1 < argc) budget = atol(argv[++i]);
        else if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i];
        else if ((a == "--select" || a == "--only") && i + 1 < argc) {
            std::string bad;
            if (!ParseSelect(argv[++i], sel, bad)) {
                std::cerr << "[ERROR] digest --select: unknown kind '" << bad
                          << "'. Known: fields, vcalls, globals, strings, imm, branches, calls\n"; return 1; } }
        else if (a == "--where" && i + 1 < argc) whereToks.push_back(argv[++i]);
        else if (a == "--list") whereListOnly = true;
        else if (a == "--sites") whereSites = true;
        else if (a == "--group-by" && i + 1 < argc) {
            std::string g = argv[++i]; for (auto& c : g) c = (char)tolower((unsigned char)c);
            if      (g == "field"  || g == "fields")  group = DigestGroup::Field;
            else if (g == "vslot"  || g == "vslots" ||
                     g == "vcall"  || g == "slot")    group = DigestGroup::VSlot;
            else if (g == "callee" || g == "callees" ||
                     g == "call")                     group = DigestGroup::Callee;
            else if (g == "global" || g == "globals") group = DigestGroup::Global;
            else { std::cerr << "[ERROR] digest --group-by: unknown key '" << g
                             << "'. Known: field, vslot, callee, global\n"; return 1; } }
        else pos.push_back(a); }
    if (pos.empty()) { std::cerr << "usage: reverseme digest <module> <addr> [<addr>...] [--callees] [--depth N] [--max N]\n"
                                    "                            [--select fields,vcalls,globals,strings,imm,branches,calls]\n"
                                    "                            [--group-by field|vslot|callee|global]\n"
                                    "                            [--budget N] [--vtables] [--full-lists] [--json]\n"; return rmhelp::UsageHint("digest"); }
    // Fact streams cost extra work, so they are only collected when a
    // projection or a pivot actually asks for them.
    const bool wantFacts = sel.any || group != DigestGroup::None;

    std::string moduleName; std::vector<std::string> addrToks;
    { std::string first = pos[0]; size_t plus = first.find('+');
      if (plus != std::string::npos) { moduleName = ResolveModuleName(TrimCopy(first.substr(0, plus))); addrToks.push_back(first.substr(plus + 1)); }
      else moduleName = ResolveModuleName(first);
      for (size_t k = 1; k < pos.size(); ++k) addrToks.push_back(pos[k]); }
    if (addrToks.empty() && whereToks.empty()) { std::cerr << "digest: give at least one address (module+rva or a trailing addr), or select functions with --where <trait>\n"; return 1; }
    if (jsonSink) json = true;   // the sink IS the json path; never let a caller get prose
    // --json means stdout is ONE document. The run narrates as it goes (`// NOTE:
    // scanned …`, the --where match list, the UE hint) and every one of those
    // lines landed in front of the JSON, so `digest --json | jq` failed on every
    // binary. The narration is kept -- it says which index answered and what the
    // scan covered -- but moved to stderr for the duration; the document itself
    // is written after the redirect is undone.
    struct StdoutToStderr {
        int saved = -1;
        explicit StdoutToStderr(bool on) { if (!on) return; fflush(stdout); std::cout.flush(); saved = dup(1); dup2(2, 1); }
        void restore() { if (saved < 0) return; fflush(stdout); std::cout.flush(); dup2(saved, 1); close(saved); saved = -1; }
        ~StdoutToStderr() { restore(); }
    } narrateToStderr(json && !jsonSink);

    std::vector<WherePred> preds;
    for (auto& w : whereToks) { WherePred p; std::string perr;
        if (!ParseWherePred(w, p, perr)) { std::cerr << "[ERROR] digest --where: " << perr << "\n"; return 1; }
        preds.push_back(p); }

    std::string path; uint64_t base = 0;
    if (!dllOverride.empty()) { path = WidenUtf8(dllOverride); if (!ReadPeImageBase(path, base)) { std::cerr << "[ERROR] can't read --dll path\n"; return 2; } NoteResolvedDll(path); }
    else if (!FindModulePath(moduleName, path, base)) { std::cerr << "[ERROR] couldn't find " << moduleName << " on disk. Pass --dll <path>.\n"; return 2; }
    // `calls:Player_SetUnit` / `global:g_foo`: an address-valued trait given a NAME used to
    // fail the hex parse and silently match nothing. Resolve it through the name provider.
    // A value is a NUMBER only with a 0x prefix; otherwise it goes through the resolver,
    // which tries names BEFORE bare hex (so a name like `face` or `added` that happens to
    // be all-hex resolves as the name, with a warning).
    for (auto& p : preds) if (!p.val.empty() && p.val[0] != '~' && (p.key == "calls" || p.key == "global")) {
        bool prefixed = p.val.size() > 2 && p.val[0] == '0' && (p.val[1] == 'x' || p.val[1] == 'X');
        if (prefixed && p.haveNum) { uint64_t v = (uint64_t)p.num; if (v >= base) p.num = (int64_t)(v - base); continue; }
        const auto& prov = rmnames::For(moduleName, WideToUtf8(path), base);
        bool isName = prov.byLower.count(rmnames::Lower(p.val)) != 0;
        uint32_t r = 0; if (!ResolveFnArg(moduleName, path, base, p.val, r, "digest --where")) return 1;
        if (isName && rmnames::AllHex(p.val))
            std::cerr << "[ReverseMe] note: --where " << p.key << ":" << p.val << " is both a name and a hex number; using the NAME (+0x"
                      << std::hex << std::uppercase << r << std::dec << "). Write 0x" << p.val << " for the number.\n";
        p.resolvedFrom = p.val;
        p.num = r; p.haveNum = true; }
    std::string pe = WideToUtf8(path); std::string err;
    NativeAnalyze::Report rep; if (!NativeAnalyze::Analyze(pe, rep, err)) { std::cerr << "[ERROR] analyze failed: " << err << "\n"; return 3; }

    std::map<uint32_t, std::string> fnNames; std::map<uint32_t, uint32_t> fnEndOf; std::set<uint32_t> fnStartSet;
    for (auto& fe : rep.functions) { fnNames[fe.beginRva] = fe.name; fnEndOf[fe.beginRva] = fe.endRva; fnStartSet.insert(fe.beginRva); }
    if (!noProject) { std::map<uint32_t, std::string> proj; LoadProjectLabels(moduleName, path, base, proj); for (auto& kv : proj) fnNames[kv.first] = kv.second; }
    auto nameOf = [&](uint32_t r) -> std::string { auto it = fnNames.find(r); if (it != fnNames.end() && !it->second.empty()) return it->second;
        char b[24]; snprintf(b, sizeof b, "sub_%llX", (unsigned long long)(base + r)); return b; };
    auto endOf = [&](uint32_t s) -> uint32_t { auto it = fnEndOf.find(s); if (it != fnEndOf.end()) return it->second;
        unsigned a = 0, b = 0; std::string e; if (NativeAnalyze::FindContainingFunction(pe, s, a, b, e)) return b; return s; };

    // The raw image is needed for address resolution (below), for strings, and by
    // the mapper, so load it once up front.
    std::vector<uint8_t> img; std::vector<ExSec> secs;
    if (!LoadPeImage(path, img, secs)) { std::cerr << "[ERROR] couldn't load PE image bytes for " << moduleName << "\n"; return 2; }
    // UNREAL IMAGES CARRY THEIR OWN TYPE INFORMATION -- SAY SO, ONCE, BEFORE ANY OUTPUT PATH.
    // On a UE build, class/struct LAYOUTS are recoverable exactly from the reflection registrars:
    // `ueclass` prints real property names, types and byte offsets with no disassembly at all.
    // Nothing surfaced that, so a per-player struct hunt on MCC-Win64-Shipping.exe -- a UE4 image
    // with 2028 reflected classes and 9584 resolved property offsets -- was run as a field-access
    // inference problem across two agents and many hours, when `ueclass UMCCSessionPlayerViewModel`
    // answered it outright. The capability existed; only the signpost was missing.
    // Emitted HERE rather than next to a header printer because digest has two of those (plain and
    // --select) and a hint added to one silently never fires on the other.
    {
        static const char kMark[] = "/Script/";
        const size_t kLen = sizeof(kMark) - 1;
        bool ue = false;
        if (img.size() > kLen)
            for (size_t i = 0, n = img.size() - kLen; i < n && !ue; ++i)
                if (img[i] == '/' && !memcmp(&img[i], kMark, kLen)) ue = true;
        if (ue)
            printf("// NOTE: this image is an UNREAL ENGINE build (found \"/Script/\" package strings).\n"
                   "//   Class/struct layouts are recoverable EXACTLY from UE reflection - no disassembly:\n"
                   "//     ueclasses %s --filter <substr> [--props]   |   ueclass %s <ClassName>\n"
                   "//   `ueclass` gives real property names, types and byte offsets. For \"what does this\n"
                   "//   per-object struct look like\", that is faster and more reliable than inferring a\n"
                   "//   layout from the field accesses below.\n", moduleName.c_str(), moduleName.c_str());
    }
    std::vector<decpp::Sec> dSecs; for (auto& s : secs) dSecs.push_back({ s.va, 0u, s.rp, s.rs, s.ch });

    // --where: pick the functions to digest BY TRAIT. Runs one linear decode of
    // every analyzed function and keeps the ones matching every predicate (AND;
    // `!trait` negates). The matches then flow into the normal digest path, so
    // --select / --group-by work on them unchanged.
    if (!preds.empty()) {
        std::map<uint32_t, std::string> whereStrAt;
        for (auto& se : rep.strings) if (se.value.size() >= 4) whereStrAt[se.rva] = se.value;
        AddRecordStrings(img, secs, base, whereStrAt);   // string:~ matches through assert/format records (R7)

        // tag: predicates read the annotation store for THIS build only.
        std::map<uint32_t, std::set<std::string>> tagsByRva;
        bool needTags = false; for (auto& p : preds) if (p.key == "tag") needTags = true;
        if (needTags) {
            std::string sha = annot::Sha256File(path);
            if (sha.empty()) { std::cerr << "[ERROR] --where tag: cannot hash the binary, so annotations cannot be pinned to this build\n"; return 2; }
            auto recs = annot::Load(sha);
            for (auto& kv : recs) for (auto& t : kv.second.tags) tagsByRva[kv.first].insert(t);
            if (recs.empty()) printf("// NOTE: the annotation store holds nothing for this build (%s…), so `--where tag:` cannot match.\n", sha.substr(0, 16).c_str());
        }

        csh wh = 0;
        if (cs_open(CS_ARCH_X86, CS_MODE_64, &wh) != CS_ERR_OK) { std::cerr << "[ERROR] capstone init failed\n"; return 4; }
        cs_option(wh, CS_OPT_DETAIL, CS_OPT_ON);
        // Scan the analyzer's functions UNION the .pdata RUNTIME_FUNCTIONs. The
        // analyzer's list is NOT exhaustive, and scanning it alone silently misses
        // real code: `call sub_18051C4D0` at +0x51B209 lives in a function the
        // analyzer never indexed, so a `--where calls:0x51C4D0` over rep.functions
        // alone answered "0 matches" while ripxref could see the call. A trait
        // query that cannot see a whole region is a query that lies by omission.
        std::vector<std::pair<uint32_t, uint32_t>> scanSet;
        std::set<uint32_t> haveStart;
        for (auto& fe : rep.functions) {
            if (fe.endRva <= fe.beginRva || fe.endRva - fe.beginRva > 0x40000) continue;
            if (!haveStart.insert(fe.beginRva).second) continue;
            // Use the COALESCED .pdata extent when it is larger. The analyzer often reports
            // only the first fragment of a split function, and sizing from it made
            // `--where size:>N` silently drop functions that are demonstrably bigger
            // (a 12241-byte function was matched by `size:>500` and missed by `size:>4000`),
            // and made the printed byte column disagree between two queries.
            uint32_t b2 = fe.beginRva, e2 = fe.endRva, cs2 = 0, ce2 = 0;
            // Accept the coalesced extent whenever it CONTAINS this range and is larger.
            // Requiring the coalesced start to equal the analyzer start missed exactly the
            // split functions this exists to fix.
            if (decpp::pdataBounds(img, dSecs, b2, cs2, ce2) && ce2 > e2 && cs2 <= b2 && b2 < ce2 && ce2 - b2 <= 0x40000) e2 = ce2;
            scanSet.push_back({ b2, e2 });
        }
        std::sort(scanSet.begin(), scanSet.end());
        const std::vector<std::pair<uint32_t, uint32_t>> analyzerRanges = scanSet;   // for owner attribution
        size_t fromAnalyzer = scanSet.size(), fromPdata = 0;
        { size_t pdOff = 0, nent = 0;
          if (decpp::pdataArray(img, dSecs, pdOff, nent))
              for (size_t i = 0; i < nent; ++i) {
                  uint32_t pb = 0, pe2 = 0;
                  std::memcpy(&pb, &img[pdOff + i * 12], 4); std::memcpy(&pe2, &img[pdOff + i * 12 + 4], 4);
                  if (pe2 <= pb || pe2 - pb > 0x40000) continue;
                  if (haveStart.count(pb)) continue;
                  // Skip ranges already covered by an analyzer function (continuations).
                  auto it = std::upper_bound(scanSet.begin(), scanSet.end(), std::make_pair(pb, (uint32_t)0xFFFFFFFFu));
                  if (it != scanSet.begin()) { auto pv = *(it - 1); if (pb >= pv.first && pb < pv.second) continue; }
                  haveStart.insert(pb); scanSet.push_back({ pb, pe2 }); ++fromPdata;
              } }
        std::sort(scanSet.begin(), scanSet.end());

        // C.2: consult the persistent index PER RANGE. A hit skips the disassembly;
        // a miss (no index, stale index, range the index doesn't know) falls straight
        // through to the live scan for that one range, so the cache can never remove
        // a function from the answer -- only make finding it cheaper. --verify runs
        // BOTH and compares.
        idx::WhereCache CACHE; CACHE.enabled = !whereNoCache; CACHE.verify = whereVerify;
        CACHE.open(path);
        std::vector<std::pair<uint32_t, uint32_t>> matches;
        size_t scanned = 0; uint64_t scannedBytes = 0;
        for (auto& fr : scanSet) {
            ++scanned; scannedBytes += (fr.second - fr.first);
            std::set<std::string> tg; auto tit = tagsByRva.find(fr.first); if (tit != tagsByRva.end()) tg = tit->second;
            const bincache::FnEntry* fe = CACHE.get(fr.first, fr.second);
            bool all = true; uint32_t msize = 0;
            if (fe && !whereVerify) {
                for (auto& p : preds) if (!idx::EvalIndexed(p, CACHE.view, *fe, nameOf(fr.first), tg)) { all = false; break; }
                msize = fe->size;
            } else {
                FnTraits ft;
                ScanFnTraits(wh, img, secs, base, fr.first, fr.second, whereStrAt, ft);
                CACHE.noteLive(fr.first, fr.second, ft,
                               std::binary_search(analyzerRanges.begin(), analyzerRanges.end(), fr));
                if (fe) CACHE.checkVerify(fr.first, *fe, ft, preds, nameOf(fr.first), tg);
                for (auto& p : preds) if (!EvalWherePred(p, ft, fr.first, nameOf(fr.first), tg)) { all = false; break; }
                msize = ft.size;
            }
            if (all) matches.push_back({ fr.first, msize });
        }
        cs_close(&wh);
        // A .pdata CONTINUATION record is scanned as its own range (that is what
        // gives full coverage), but it is not a function: reporting a match at
        // +0x51B1CC when ripxref calls the same code sub_18051B140 would have two
        // verbs disagreeing about a function's identity. Resolve every match to its
        // owner and merge duplicates.
        {
            std::vector<std::pair<uint32_t, uint32_t>> owned;
            std::set<uint32_t> seenOwner;
            RvaScope noScope;
            for (auto& m : matches) {
                fieldpp::Owner ow = fieldpp::resolveOwner(img, dSecs, analyzerRanges, noScope, m.first, /*allowNearest=*/false);
                uint32_t start = ow.begin ? ow.begin : m.first;
                uint32_t size = (ow.begin && ow.end > ow.begin) ? (ow.end - ow.begin) : m.second;
                if (seenOwner.insert(start).second) owned.push_back({ start, size });
            }
            // Drop entries that fall INSIDE another match: the analyzer extent and the
            // .pdata extent of one function can both survive the start-dedupe and list
            // the same function twice with two different sizes, which reads as two
            // separate matches.
            std::sort(owned.begin(), owned.end());
            std::vector<std::pair<uint32_t, uint32_t>> merged;
            for (auto& m : owned) {
                if (!merged.empty()) {
                    auto& prev = merged.back();
                    if (m.first >= prev.first && m.first < prev.first + prev.second) {
                        if (m.first + m.second > prev.first + prev.second) prev.second = m.first + m.second - prev.first;
                        continue;
                    }
                }
                merged.push_back(m);
            }
            matches.swap(merged);
        }
        // Code outside every analyzed function and every .pdata entry was not
        // looked at, so "0 matches" stays distinguishable from "0 matches in the
        // 95% we scanned".
        uint64_t execBytes = 0; for (auto& s : secs) if (s.ch & 0x20000000u) execBytes += s.rs;
        if (execBytes > scannedBytes)
            printf("// NOTE: scanned %llu of %llu executable byte(s) (%.1f%%); code outside any analyzed function or .pdata entry was not examined.\n",
                   (unsigned long long)scannedBytes, (unsigned long long)execBytes, 100.0 * (double)scannedBytes / (double)execBytes);
        // C.1: persist what this scan learned (only when there was no usable index),
        // then say on stdout whether the answer above came from the cache or not.
        CACHE.finish(scannedBytes, execBytes, (uint32_t)fromAnalyzer, (uint32_t)fromPdata, base);
        CACHE.report();

        printf("// digest --where");
        for (auto& w : whereToks) printf(" %s", w.c_str());
        // Show how each value was INTERPRETED. `size:>4000` is decimal and `touches:4000`
        // is hex; leaving that implicit is how a predicate silently means something else.
        for (auto& pr : preds) {
            if (pr.haveNum && !pr.resolvedFrom.empty())
                printf("   [%s%s %s -> +0x%llX]", pr.neg ? "!" : "", pr.key.c_str(), pr.resolvedFrom.c_str(), (unsigned long long)pr.num);
            else if (pr.haveNum) printf("   [%s%s %s %lld = 0x%llX]", pr.neg ? "!" : "", pr.key.c_str(),
                                   pr.cmpDir > 0 ? ">" : pr.cmpDir < 0 ? "<" : "==",
                                   (long long)pr.num, (unsigned long long)pr.num);
        }
        printf(":  %zu of %zu function(s) match  (%zu analyzer + %zu .pdata-only)\n",
               matches.size(), scanned, fromAnalyzer, fromPdata);
        if (matches.empty()) {
            printf("// no function has every requested trait. Drop a predicate, or check the value:\n"
                   "//   touches/reads/writes take a struct DISPLACEMENT (0x57238), global takes an RVA,\n"
                   "//   calls takes a function RVA, vcall takes a vtable slot (+0x58), imm takes a literal.\n");
            // `~pat` is a LITERAL SUBSTRING, not a regex -- but the `~` sigil reads as "pattern
            // here" and the help lists it with no qualifier, so callers write `string:~forge|sandbox`
            // or `string:~[a-z]` and get a clean zero. That zero is then read as "the subsystem is
            // absent" when it only ever meant "no string contains those literal characters".
            // Say so exactly when the pattern looks like a regex and matched nothing.
            for (auto& pr : preds) {
                if (pr.val.empty() || pr.val[0] != '~') continue;
                const std::string pat = pr.val.substr(1);
                if (pat.find_first_of("|[]().*+?^$\\") == std::string::npos) continue;
                printf("//   !! `%s:~%s` matched LITERALLY, not as a regex: it looked for a string\n"
                       "//      CONTAINING the characters `%s`. Metacharacters (| [ ] ( ) . * + ? ^ $ \\)\n"
                       "//      have no special meaning here, so this zero is probably a syntax mistake,\n"
                       "//      NOT evidence of absence. For a regex write %s:/%s/ .\n",
                       pr.key.c_str(), pat.c_str(), pat.c_str(), pr.key.c_str(), pat.c_str());
            }
            return 0;
        }
        // The full digest of a large match set would be unreadable, so cap it --
        // and say exactly how many were dropped, never silently.
        std::sort(matches.begin(), matches.end());
        for (auto& m : matches) {
            printf("//   %s+0x%-7X  %-52s  %u bytes\n", moduleName.c_str(), m.first, nameOf(m.first).c_str(), m.second);
            // --sites: show WHICH instructions satisfied the predicates. Matching at FUNCTION
            // granularity means a 19 KB function can satisfy `touches:X` and `imm:N` on two
            // unrelated instructions far apart, and the match list alone cannot show that.
            if (!whereSites) continue;
            const ExSec* ssec = nullptr;
            for (auto& s2 : secs) { uint32_t vs = s2.vs > s2.rs ? s2.vs : s2.rs;
                if (m.first >= s2.va && m.first < s2.va + vs) { ssec = &s2; break; } }
            if (!ssec || !(ssec->ch & 0x20000000u)) continue;
            uint32_t soff = m.first - ssec->va; if (soff >= ssec->rs) continue;
            size_t sfo = (size_t)ssec->rp + soff;
            size_t sclen = (std::min)((size_t)m.second, (size_t)(ssec->rs - soff));
            if (sfo + sclen > img.size()) sclen = img.size() > sfo ? img.size() - sfo : 0;
            if (!sclen) continue;
            csh sh = 0; if (cs_open(CS_ARCH_X86, CS_MODE_64, &sh) != CS_ERR_OK) continue;
            cs_option(sh, CS_OPT_DETAIL, CS_OPT_ON);
            cs_insn* sins = nullptr;
            size_t sn = cs_disasm(sh, img.data() + sfo, sclen, base + m.first, 0, &sins);
            int shownSites = 0;
            const int siteFrameReg = TraitFrameReg(img, secs, m.first);
            for (size_t k = 0; k < sn && shownSites < 12; ++k) {
                cs_insn& q = sins[k]; if (!q.detail) continue; cs_x86& qd = q.detail->x86;
                bool interesting = false;
                for (auto& pr : preds) {
                    if (pr.neg || !pr.haveNum) continue;
                    for (int oi = 0; oi < qd.op_count && !interesting; ++oi) {
                        const cs_x86_op& op = qd.operands[oi];
                        if (op.type == X86_OP_IMM) {
                            if (pr.key == "imm" && (int64_t)op.imm == pr.num) interesting = true;
                            if (pr.key == "calls" && q.id == X86_INS_CALL
                                && (uint32_t)((uint64_t)op.imm - base) == (uint32_t)pr.num) interesting = true;
                        }
                        if (op.type == X86_OP_MEM && op.mem.base != X86_REG_RIP && op.mem.base != X86_REG_INVALID) {
                            int bgp = fieldpp::gpIndex(op.mem.base);
                            if (bgp >= 0 && TraitIsFrameBase(bgp, siteFrameReg)) continue;
                            if ((pr.key == "touches" || pr.key == "reads" || pr.key == "writes")
                                && (int64_t)op.mem.disp == pr.num) interesting = true;
                            if (pr.key == "vcall" && (q.id == X86_INS_CALL || q.id == X86_INS_JMP)
                                && oi == 0 && (int64_t)op.mem.disp == pr.num) interesting = true;
                        }
                    }
                    if (interesting) break;
                }
                if (!interesting) continue;
                printf("//        +0x%-7X  %s %s\n", (uint32_t)(q.address - base), q.mnemonic, q.op_str);
                ++shownSites;
            }
            if (sn) cs_free(sins, sn);
            cs_close(&sh);
        }
        if (whereListOnly) return 0;
        size_t take = (std::min)(matches.size(), (size_t)(maxFns > 0 ? maxFns : 64));
        if (take < matches.size())
            printf("// digesting the first %zu of %zu match(es); raise with --max N, or use --list for names only.\n", take, matches.size());
        printf("\n");
        for (size_t i = 0; i < take; ++i) { char b[24]; snprintf(b, sizeof b, "0x%X", matches[i].first); addrToks.push_back(b); }
    }

    // build the function set: explicit roots, then optional callee expansion.
    // FindContainingFunction only knows PRIMARY .pdata begins, so it fails on
    // chained/continuation entries and on some small leaves; pdataBounds resolves
    // any rva to its owner's coalesced range. An address we cannot place is an
    // ERROR we print — silently digesting "0 functions" is how a caller ends up
    // believing a function has no interesting content.
    std::vector<uint32_t> order; std::set<uint32_t> have;
    auto addFn = [&](uint32_t s) { if (have.insert(s).second) order.push_back(s); };
    std::map<uint32_t, uint32_t> pdEnd;                       // start -> authoritative end
    std::set<uint32_t> noUnwind;                              // resolved WITHOUT .pdata cover
    auto isExecRva = [&](uint32_t r) {
        for (auto& s : secs) { uint32_t vs = s.vs > s.rs ? s.vs : s.rs;
            if (r >= s.va && r < s.va + vs) return (s.ch & 0x20000000u) != 0; }
        return false; };
    for (auto& tok : addrToks) {
        uint32_t rva = 0;                                   // address OR name (Names.h resolver)
        if (!ResolveFnArg(moduleName, path, base, tok, rva)) return 1;
        uint32_t ps = 0, pe2 = 0;
        if (decpp::pdataBounds(img, dSecs, rva, ps, pe2) && pe2 > ps) { addFn(ps); pdEnd[ps] = pe2; continue; }
        unsigned fs = 0, fe = 0; std::string e;
        if (NativeAnalyze::FindContainingFunction(pe, rva, fs, fe, e)) { addFn(fs); if (fe > fs) pdEnd[fs] = fe; continue; }
        // A LEAF function that touches no stack and calls nothing needs no unwind
        // data, so MSVC emits no .pdata entry for it — `sub_18051CC50` (a 4-insn
        // vtable thunk) is exactly that shape. Refusing to digest those would hide
        // real, reachable code, so we map the address as its own function and SAY
        // the extent came from the decode rather than from .pdata.
        if (isExecRva(rva)) { addFn(rva); noUnwind.insert(rva); continue; }
        std::cerr << "[ERROR] " << moduleName << "+0x" << std::hex << rva << std::dec
                  << " is not in an executable section and no function contains it — skipping this address\n"; }
    if (order.empty()) { std::cerr << "[ERROR] digest: none of the given addresses resolved to a function\n"; return 3; }
    if (expandCallees) {
        std::vector<std::pair<uint32_t, int>> q; for (uint32_t s : order) q.push_back({ s, 0 }); size_t qi = 0;
        while (qi < q.size() && (int)order.size() < maxFns) {
            uint32_t s = q[qi].first; int d = q[qi].second; ++qi; if (d >= depth) continue;
            std::vector<NativeAnalyze::CalleeSite> cs; if (!NativeAnalyze::FindDirectCalleesOf(pe, s, endOf(s), cs, err)) continue;
            std::set<uint32_t> seen;
            for (auto& c : cs) { if (!fnStartSet.count(c.calleeRva) || !seen.insert(c.calleeRva).second) continue;
                if ((int)order.size() >= maxFns) break; bool isNew = !have.count(c.calleeRva); addFn(c.calleeRva); if (isNew) q.push_back({ c.calleeRva, d + 1 }); } } }
    if ((int)order.size() > maxFns) order.resize(maxFns);

    std::map<uint32_t, std::string> strAt;
    for (auto& se : rep.strings) if (se.value.size() >= 4) strAt[se.rva] = se.value;
    AddRecordStrings(img, secs, base, strAt);
    size_t strCap = fullLists ? 9999 : 5, callCap = fullLists ? 9999 : 10;
    // Display caps. The budget is per-DIGEST, not per-function, so ONE function
    // gets a generous map (the common `digest <addr>` case, where the offsets
    // are the entire deliverable) while a callee-expanded set of 20 stays a
    // scannable overview. Every cap prints its own truncation count, so a
    // shortened list is always visibly shortened.
    const size_t nFns     = order.empty() ? 1 : order.size();
    const bool   single   = (nFns == 1);
    // The FIELD map is budgeted by TOTAL LINES across all objects, not per
    // object. Objects are already sorted most-accessed first, so a whole-section
    // budget spends those lines on the object that actually matters instead of
    // giving a 1-field bystander the same allowance as the 40-field session
    // struct the function is really about.
    const size_t fieldLineBudget = fullLists ? (size_t)-1 : (single ? 34 : 12);
    const size_t objCap   = fullLists ? 9999 : (single ? 12 : 4);
    const size_t vcallCap = fullLists ? 9999 : (single ? 22 : 8);
    const size_t dcallCap = fullLists ? 9999 : (single ? 16 : 6);

    DigestPe D(img, secs, base);
    if (!D.ok) { std::cerr << "[ERROR] capstone init failed\n"; return 4; }
    for (auto& fe : rep.functions) { D.fnStarts.insert(fe.beginRva);
        if (fe.endRva > fe.beginRva) D.fnRanges.push_back({ fe.beginRva, fe.endRva }); }
    D.strAt = &strAt;
    D.nameFn = [&](uint32_t r) { return nameOf(r); };
    { std::vector<NativeAnalyze::VtableHit> vts; std::string e2;
      if (NativeAnalyze::FindVtables(pe, 2, vts, e2)) for (auto& v : vts) D.rttiVtables[v.rva] = v.typeName; }

    // gather compact info per function
    struct DRow { uint32_t rva, size; std::string name; std::vector<std::string> strs, calls; int indirect; bool noUnwind; digestx::Result an; };
    std::vector<DRow> rows;
    for (uint32_t s : order) {
        uint32_t e = endOf(s);
        { auto pit = pdEnd.find(s); if (pit != pdEnd.end() && pit->second > e) e = pit->second; }
        if (e <= s) { uint32_t ps = 0, pe2 = 0; if (decpp::pdataBounds(img, dSecs, s, ps, pe2) && pe2 > s) e = pe2; }
        DRow r; r.noUnwind = (noUnwind.count(s) != 0);
        // No .pdata cover: there is no authoritative extent, so let the recursive
        // decode find the end (it stops at ret/unconditional-jmp) inside a bounded
        // window, and report the size we actually decoded rather than a made-up one.
        if (r.noUnwind) e = 0;
        r.rva = s; r.size = (e > s) ? (e - s) : 0; r.name = nameOf(s); r.indirect = 0;
        digestx::Options opt; opt.fullLists = fullLists; opt.wantVtables = wantVtables;
        opt.wantFacts = wantFacts;
        digestx::Analyzer az(D.Env(), opt);
        r.an.pdataEnd = e;
        az.Run(s, (e > s ? e : s + 0x1000), r.an);
        if (!r.size) r.size = (r.an.fnEnd > s) ? (r.an.fnEnd - s) : 0;
        // Strings are scanned over the range we actually believe is this
        // function. Without a .pdata extent that range is what the recursive
        // decode reached; a guessed window would attribute the NEXT function's
        // strings to this one.
        uint32_t scanEnd = (e > s) ? e : r.an.fnEnd;
        r.strs = StringsRefdBy(img, secs, s, scanEnd, strAt);
        // Callees come from the DECODED instruction stream, not from a byte
        // scan for E8 opcodes: over data-heavy functions the byte scan invents
        // hundreds of calls that are really jump-table or string bytes, and the
        // header would then advertise indirect calls that the INDIRECT CALLS
        // section below cannot show because they do not exist.
        for (uint32_t t : r.an.directCallees) r.calls.push_back(nameOf(t));
        r.indirect = (int)r.an.indirectCallSites;
        rows.push_back(std::move(r)); }

    // ---------- emit ----------
    auto fieldLine = [&](const digestx::FieldAcc& f) {
        std::ostringstream l; char b[64];
        snprintf(b, sizeof b, "      %-9s %c  ", ("+" + digestx::Hex(f.off)).c_str(),
                 f.maxSize ? digestx::SizeLetter(f.maxSize) : '-');
        l << b;
        std::string rw; if (f.reads) rw += "r"; if (f.writes) rw += "w"; if (rw.empty()) rw = "&";
        l << rw;
        uint32_t n = f.reads + f.writes + f.leas; if (n > 1) l << " x" << n;
        if (f.leas && (f.reads || f.writes)) l << " (+" << f.leas << " lea)";
        auto lst = [&](const char* pre, const std::set<int64_t>& s) {
            if (s.empty()) return; l << "  " << pre; size_t i = 0;
            for (int64_t v : s) { if (i++) l << "|"; l << digestx::Hex(v); } };
        lst("<- ", f.storedConst);
        if (!f.storedSym.empty()) { l << "  <- "; size_t i = 0; for (auto& s2 : f.storedSym) { if (i++) l << "|"; l << s2; if (i >= 3) { l << "|…"; break; } } }
        lst("cmp ", f.cmpImm);
        lst("test ", f.testImm);
        if (!f.passedTo.empty()) { l << "  -> "; size_t i = 0; for (auto& s2 : f.passedTo) { if (i++) l << ","; l << s2; if (i >= 2) { l << ",…"; break; } } }
        return l.str(); };

    // ============================================================
    //  --group-by : invert the output.
    // ------------------------------------------------------------
    //  Per-function output makes cross-function patterns invisible. These
    //  rollups answer "who PRODUCES and who CONSUMES this thing" directly,
    //  which is also how a field reveals itself as a BITMASK: three writers
    //  that are all `bts`/`btr` is a mask, three writers that are all `mov` is
    //  a scalar, and a plain r/w count cannot tell you which.
    //
    //  HONESTY: offsets/slots are pooled across every tracked object in every
    //  digested function. That is the point (the caller asked for the cluster
    //  view), but two unrelated structs can share an offset, so each rollup
    //  names the objects it pooled and the header says so out loud.
    // ============================================================
    // A short note on WHAT the instruction did to the field. Empty for a plain
    // move; naming the bit ops is the load-bearing part.
    auto opNote = [](const std::string& mn) -> const char* {
        if (mn == "bts") return "bit set";       if (mn == "btr") return "bit clear";
        if (mn == "btc") return "bit flip";      if (mn == "bt")  return "bit test";
        if (mn == "or")  return "rmw or";        if (mn == "and") return "rmw and";
        if (mn == "xor") return "rmw xor";
        if (mn == "inc" || mn == "dec" || mn == "add" || mn == "sub") return "rmw arith";
        if (mn == "lock") return "atomic";
        return ""; };
    struct GSite { uint32_t fn = 0, site = 0; std::string fnName, op; };
    struct FieldRoll {
        std::vector<GSite> writes, reads, leas;
        // Bit/arith ops applied to the loaded value in a register before the
        // store-back. Kept separate from `writes` so the line can say WHERE
        // the operation actually happened without implying a memory RMW.
        std::vector<GSite> viaReg;
        uint32_t viaRegMore = 0;
        uint32_t writeMore = 0, readMore = 0;      // sites the per-field cap dropped
        std::set<uint32_t> wFns, rFns, lFns, mFns;
        uint32_t maxSize = 0;
        std::set<int64_t> stored, cmpI, testI;
        std::set<std::string> objs;                // labels of the pooled objects
        bool feedsBranch = false;
        bool anyBitOp = false;
    };
    std::map<int64_t, FieldRoll> fieldRoll;
    struct SlotRoll {
        std::vector<GSite> sites;                  // op holds the dispatch object label
        std::set<uint32_t> fns, targets;
        uint32_t unresolved = 0, total = 0;
    };
    std::map<uint32_t, SlotRoll> slotRoll;
    struct CalleeRoll { std::vector<GSite> sites; std::set<uint32_t> fns; uint32_t total = 0; };
    std::map<uint32_t, CalleeRoll> calleeRoll;
    struct GlobRoll {
        std::vector<GSite> sites; std::set<uint32_t> fns;
        bool r = false, w = false, lea = false; uint32_t maxSize = 0; std::string sym; uint32_t total = 0;
    };
    std::map<uint32_t, GlobRoll> globRoll;

    if (group != DigestGroup::None) {
        for (auto& r : rows) {
            auto& A = r.an;
            if (group == DigestGroup::Field) {
                for (auto& ob : A.objs) for (auto& kv : ob.fields) {
                    const digestx::FieldAcc& f = kv.second;
                    auto& roll = fieldRoll[f.off];
                    roll.objs.insert(ob.label);
                    if (f.maxSize > roll.maxSize) roll.maxSize = f.maxSize;
                    roll.stored.insert(f.storedConst.begin(), f.storedConst.end());
                    roll.cmpI.insert(f.cmpImm.begin(), f.cmpImm.end());
                    roll.testI.insert(f.testImm.begin(), f.testImm.end());
                    if (f.feedsCmp) roll.feedsBranch = true;
                    for (auto& s : f.wSiteOp) { GSite g; g.fn = r.rva; g.fnName = r.name; g.site = s.first; g.op = s.second;
                        roll.writes.push_back(g); roll.wFns.insert(r.rva); if (*opNote(s.second)) roll.anyBitOp = true; }
                    for (auto& s : f.rSiteOp) { GSite g; g.fn = r.rva; g.fnName = r.name; g.site = s.first; g.op = s.second;
                        roll.reads.push_back(g); roll.rFns.insert(r.rva); if (*opNote(s.second)) roll.anyBitOp = true; }
                    // A bit/arith op applied to the LOADED value in a register
                    // (the `mov / bts / mov` shape). Reported on its own line
                    // rather than folded into the write count: `bt` only tests,
                    // and only some of these are followed by a store-back, so
                    // counting them as writers would overstate what we saw.
                    for (auto& s : f.viaRegOp) { GSite g; g.fn = r.rva; g.fnName = r.name; g.site = s.first;
                        g.op = s.second;
                        roll.viaReg.push_back(g); roll.mFns.insert(r.rva);
                        if (*opNote(s.second)) roll.anyBitOp = true; }
                    roll.viaRegMore += f.viaRegMore;
                    roll.writeMore += f.wSiteMore; roll.readMore += f.rSiteMore;
                    // An offset only ever `lea`'d has no r/w sites at all; without
                    // this it would vanish from the rollup even though the
                    // address was handed to a callee that certainly used it.
                    if (f.leas && f.wSiteOp.empty() && f.rSiteOp.empty()) {
                        GSite g; g.fn = r.rva; g.fnName = r.name; g.site = f.firstSite; g.op = "lea";
                        roll.leas.push_back(g); roll.lFns.insert(r.rva); }
                }
            } else if (group == DigestGroup::VSlot) {
                for (auto& v : A.vcalls) {
                    if (v.slot == 0xFFFFFFFFu) continue;          // `call reg`: no slot to roll up
                    if (v.ripAbs) continue;                       // an IAT/fnptr call, not a vtable slot
                    auto& roll = slotRoll[v.slot];
                    GSite g; g.fn = r.rva; g.fnName = r.name; g.site = v.site;
                    if (v.obj >= 0) { g.op = "obj" + std::to_string(v.obj);
                        for (auto& ob : A.objs) if (ob.id == v.obj) { g.op += " (" + ob.label + ")"; break; } }
                    else if (v.baseReg >= 0) g.op = std::string("via ") + digestx::GpName(v.baseReg);
                    roll.sites.push_back(g); roll.fns.insert(r.rva);
                    roll.total += v.count;
                    if (v.target) roll.targets.insert(v.target); else roll.unresolved += v.count;
                }
            } else if (group == DigestGroup::Callee) {
                for (auto& c : A.calls) { auto& roll = calleeRoll[c.target];
                    GSite g; g.fn = r.rva; g.fnName = r.name; g.site = c.site;
                    roll.sites.push_back(g); roll.fns.insert(r.rva); roll.total += c.count; }
                // Indirect dispatches that DID resolve are calls to that callee
                // too; omitting them would make a virtual-only callee look
                // uncalled, which is a wrong answer rather than a terse one.
                for (auto& v : A.vcalls) if (v.target) { auto& roll = calleeRoll[v.target];
                    GSite g; g.fn = r.rva; g.fnName = r.name; g.site = v.site;
                    g.op = (v.slot != 0xFFFFFFFFu && !v.ripAbs) ? ("vt+0x" + digestx::Hex(v.slot).substr(2)) : "indirect";
                    roll.sites.push_back(g); roll.fns.insert(r.rva); roll.total += v.count; }
            } else if (group == DigestGroup::Global) {
                for (auto& gl : A.globals) { auto& roll = globRoll[gl.rva];
                    GSite g; g.fn = r.rva; g.fnName = r.name; g.site = gl.site;
                    g.op = std::string(gl.lea ? "&" : "") + (gl.r ? "r" : "") + (gl.w ? "w" : "");
                    roll.sites.push_back(g); roll.fns.insert(r.rva); roll.total += gl.count;
                    roll.r = roll.r || gl.r; roll.w = roll.w || gl.w; roll.lea = roll.lea || gl.lea;
                    if (gl.size > roll.maxSize) roll.maxSize = gl.size;
                    if (roll.sym.empty()) roll.sym = gl.sym; }
            }
        }
    }

    // Caps for the rollup views. Every one prints the TRUE total it capped.
    const size_t grpKeyCap  = fullLists ? (size_t)-1 : 60;
    const size_t grpSiteCap = fullLists ? (size_t)-1 : 6;
    auto siteStr = [&](const GSite& g) {
        char b[160]; std::string note = opNote(g.op);
        snprintf(b, sizeof b, "0x%X %s%s%s in %s", g.site, g.op.c_str(),
                 note.empty() ? "" : " (", note.empty() ? "" : (note + ")").c_str(), g.fnName.c_str());
        return std::string(b); };

    if (group != DigestGroup::None && !json) {
        std::ostringstream o;
        const char* gn = group == DigestGroup::Field ? "field offset"
                       : group == DigestGroup::VSlot ? "vtable slot"
                       : group == DigestGroup::Callee ? "callee" : "global";
        o << "=== DIGEST  " << moduleName << "  GROUPED BY " << gn
          << "  (" << rows.size() << " function" << (rows.size() == 1 ? "" : "s") << ") ===\n";
        for (auto& r : rows) { char h[16]; snprintf(h, 16, "%X", r.rva); o << "   fn 0x" << h << "  " << r.name << "\n"; }
        o << "\n";

        if (group == DigestGroup::Field) {
            o << "offsets are POOLED across every tracked object in every function above; each\n"
                 "rollup names the objects it pooled.  w: wrote memory   m: modified the loaded\n"
                 "value in a register, then stored it back   r: read   &: took the address.\n"
                 "A bts/btr/or/and on either side marks the offset as a BITMASK, not a scalar.\n\n";
            size_t shown = 0;
            for (auto& kv : fieldRoll) {
                if (shown >= grpKeyCap) break; ++shown;
                auto& roll = kv.second;
                char b[96]; snprintf(b, sizeof b, "+%-8s %c  ", digestx::Hex(kv.first).c_str(),
                                     roll.maxSize ? digestx::SizeLetter(roll.maxSize) : '-');
                o << b;
                o << "written by " << roll.wFns.size() << " fn(s)/" << roll.writes.size() << " site(s)"
                  << ",  read by " << roll.rFns.size() << " fn(s)/" << roll.reads.size() << " site(s)";
                if (!roll.viaReg.empty()) o << ",  modified-in-reg by " << roll.mFns.size() << " fn(s)";
                if (!roll.leas.empty()) o << ",  addr-taken by " << roll.lFns.size() << " fn(s)";
                if (roll.anyBitOp) o << "   [BIT OPS SEEN -> likely a bitmask]";
                o << "\n";
                auto emit = [&](const char* tag, std::vector<GSite>& v, uint32_t more) {
                    if (v.empty()) return;
                    size_t k = 0;
                    for (auto& g : v) { if (k >= grpSiteCap) break; ++k;
                        o << "            " << (k == 1 ? tag : "     ") << " " << siteStr(g) << "\n"; }
                    if (v.size() > k) o << "               … +" << (v.size() - k) << " more site(s) (--full-lists)\n";
                    if (more) o << "               … +" << more << " further site(s) beyond the per-field record cap\n"; };
                emit("w:", roll.writes, roll.writeMore);
                emit("m:", roll.viaReg, roll.viaRegMore);   // modified in a register, then stored back
                emit("r:", roll.reads, roll.readMore);
                emit("&:", roll.leas, 0);
                { std::ostringstream v;
                  auto lst = [&](const char* pre, const std::set<int64_t>& s) { if (s.empty()) return;
                      v << "  " << pre; size_t i = 0; for (int64_t x : s) { if (i++) v << "|"; v << digestx::Hex(x); } };
                  lst("<- ", roll.stored); lst("cmp ", roll.cmpI); lst("test ", roll.testI);
                  if (roll.feedsBranch) v << "   -> feeds a branch";
                  if (!v.str().empty()) o << "           " << v.str() << "\n"; }
                { o << "            objs:"; size_t i = 0;
                  for (auto& l : roll.objs) { if (i++) o << ","; o << " " << l; if (i >= 3) { o << ", … +" << (roll.objs.size() - i) << " more"; break; } }
                  o << "\n"; }
            }
            if (fieldRoll.size() > shown) o << "… +" << (fieldRoll.size() - shown) << " more offset(s) of "
                                            << fieldRoll.size() << " total not shown (--full-lists)\n";
            else o << "(" << fieldRoll.size() << " distinct offset(s) total)\n";
        }
        else if (group == DigestGroup::VSlot) {
            size_t shown = 0;
            for (auto& kv : slotRoll) {
                if (shown >= grpKeyCap) break; ++shown;
                auto& roll = kv.second;
                char b[64]; snprintf(b, sizeof b, "vt+0x%-6X ", kv.first); o << b;
                o << "dispatched from " << roll.sites.size() << " site(s) in " << roll.fns.size() << " fn(s)";
                if (!roll.targets.empty()) { o << ";  observed targets: "; size_t i = 0;
                    for (uint32_t t : roll.targets) { if (i++) o << ", "; o << nameOf(t);
                        if (i >= 6) { o << ", … +" << (roll.targets.size() - i) << " more"; break; } } }
                if (roll.unresolved) o << (roll.targets.empty() ? ";  " : ";  ") << roll.unresolved
                                       << " dispatch(es) UNRESOLVED (no vtable could be pinned)";
                o << "\n";
                size_t k = 0;
                for (auto& g : roll.sites) { if (k >= grpSiteCap) break; ++k;
                    char c[192]; snprintf(c, sizeof c, "              0x%X on %s in %s", g.site,
                                          g.op.empty() ? "?" : g.op.c_str(), g.fnName.c_str());
                    o << c << "\n"; }
                if (roll.sites.size() > k) o << "              … +" << (roll.sites.size() - k) << " more site(s) (--full-lists)\n";
            }
            if (slotRoll.size() > shown) o << "… +" << (slotRoll.size() - shown) << " more slot(s) of "
                                          << slotRoll.size() << " total not shown (--full-lists)\n";
            else o << "(" << slotRoll.size() << " distinct vtable slot(s) total)\n";
        }
        else if (group == DigestGroup::Callee) {
            // Most-called first: a callee shared by the whole cluster is the
            // interesting one, and offset order means nothing here.
            std::vector<std::pair<uint32_t, CalleeRoll*>> v;
            for (auto& kv : calleeRoll) v.push_back({ kv.first, &kv.second });
            std::sort(v.begin(), v.end(), [](auto& a, auto& b) {
                if (a.second->fns.size() != b.second->fns.size()) return a.second->fns.size() > b.second->fns.size();
                if (a.second->sites.size() != b.second->sites.size()) return a.second->sites.size() > b.second->sites.size();
                return a.first < b.first; });
            size_t shown = 0;
            for (auto& e : v) {
                if (shown >= grpKeyCap) break; ++shown;
                char b[24]; snprintf(b, sizeof b, "0x%-8X", e.first);
                o << b << " " << nameOf(e.first) << "   called from " << e.second->fns.size()
                  << " fn(s) / " << e.second->sites.size() << " site(s)\n";
                size_t k = 0;
                for (auto& g : e.second->sites) { if (k >= grpSiteCap) break; ++k;
                    char c[192]; snprintf(c, sizeof c, "              0x%X %s in %s", g.site,
                                          g.op.empty() ? "direct" : g.op.c_str(), g.fnName.c_str());
                    o << c << "\n"; }
                if (e.second->sites.size() > k) o << "              … +" << (e.second->sites.size() - k) << " more site(s) (--full-lists)\n";
            }
            if (v.size() > shown) o << "… +" << (v.size() - shown) << " more callee(s) of " << v.size() << " total not shown (--full-lists)\n";
            else o << "(" << v.size() << " distinct callee(s) total)\n";
        }
        else {   // Global
            size_t shown = 0;
            for (auto& kv : globRoll) {
                if (shown >= grpKeyCap) break; ++shown;
                auto& roll = kv.second;
                char b[64]; snprintf(b, sizeof b, "0x%-9llX %c  ", (unsigned long long)(base + kv.first),
                                     roll.maxSize ? digestx::SizeLetter(roll.maxSize) : '-');
                o << b;
                if (roll.lea) o << "&"; if (roll.r) o << "r"; if (roll.w) o << "w";
                o << "  referenced by " << roll.fns.size() << " fn(s) / " << roll.sites.size() << " site(s)";
                if (!roll.sym.empty()) o << "   " << roll.sym;
                o << "\n";
                size_t k = 0;
                for (auto& g : roll.sites) { if (k >= grpSiteCap) break; ++k;
                    char c[192]; snprintf(c, sizeof c, "              0x%X %s in %s", g.site, g.op.c_str(), g.fnName.c_str());
                    o << c << "\n"; }
                if (roll.sites.size() > k) o << "              … +" << (roll.sites.size() - k) << " more site(s) (--full-lists)\n";
            }
            if (globRoll.size() > shown) o << "… +" << (globRoll.size() - shown) << " more global(s) of "
                                          << globRoll.size() << " total not shown (--full-lists)\n";
            else o << "(" << globRoll.size() << " distinct global(s) total)\n";
        }

        // Decode accounting still applies: a rollup built over a partial decode
        // is a partial rollup, and saying nothing would present it as complete.
        {
            uint32_t uj = 0, um = 0; bool capd = false, fxc = false;
            for (auto& r : rows) { uj += r.an.unresolvedIndirectJmp; um += r.an.unmappedBytes;
                capd = capd || r.an.hitInsnCap; fxc = fxc || r.an.fixpointCapped; }
            if (uj || um || capd || fxc) {
                o << "!! ";
                if (uj) o << uj << " unresolved indirect JMP (code behind them NOT mapped)  ";
                if (um) o << um << "b decoded but not dataflow-mapped  ";
                if (capd) o << "instruction cap hit — ROLLUP IS PARTIAL  ";
                if (fxc) o << "dataflow did not converge in budget";
                o << "\n";
            }
        }
        std::cout << o.str();
        return 0;
    }

    if (group != DigestGroup::None && json) {
        std::ostringstream o;
        const char* gn = group == DigestGroup::Field ? "field" : group == DigestGroup::VSlot ? "vslot"
                       : group == DigestGroup::Callee ? "callee" : "global";
        o << "{ \"module\":\"" << JsonEsc(moduleName) << "\",\"imageBase\":\"0x" << std::hex << base << std::dec
          << "\",\"groupBy\":\"" << gn << "\",\"functions\":[";
        for (size_t i = 0; i < rows.size(); ++i) { char h[16]; snprintf(h, 16, "%X", rows[i].rva);
            o << (i ? "," : "") << "{\"rva\":\"0x" << h << "\",\"name\":\"" << JsonEsc(rows[i].name) << "\"}"; }
        o << "],\n  \"groups\":[\n";
        auto sitesJson = [&](const std::vector<GSite>& v) {
            std::ostringstream s; s << "["; size_t i = 0;
            for (auto& g : v) { char h[16], fh[16]; snprintf(h, 16, "%X", g.site); snprintf(fh, 16, "%X", g.fn);
                s << (i++ ? "," : "") << "{\"site\":\"0x" << h << "\",\"fn\":\"0x" << fh
                  << "\",\"fnName\":\"" << JsonEsc(g.fnName) << "\",\"op\":\"" << JsonEsc(g.op) << "\"}"; }
            s << "]"; return s.str(); };
        bool first = true;
        if (group == DigestGroup::Field) {
            for (auto& kv : fieldRoll) { auto& roll = kv.second;
                o << (first ? "  " : ",\n  "); first = false;
                o << "{\"off\":" << kv.first << ",\"offHex\":\"" << digestx::Hex(kv.first) << "\",\"size\":" << roll.maxSize
                  << ",\"writerFns\":" << roll.wFns.size() << ",\"readerFns\":" << roll.rFns.size()
                  << ",\"modifyInRegFns\":" << roll.mFns.size()
                  << ",\"bitOps\":" << (roll.anyBitOp ? "true" : "false")
                  << ",\"feedsBranch\":" << (roll.feedsBranch ? "true" : "false")
                  << ",\"writeSitesCapped\":" << roll.writeMore << ",\"readSitesCapped\":" << roll.readMore
                  << ",\"writes\":" << sitesJson(roll.writes) << ",\"reads\":" << sitesJson(roll.reads)
                  << ",\"leas\":" << sitesJson(roll.leas)
                  << ",\"modifiedInRegister\":" << sitesJson(roll.viaReg)
                  << ",\"modifiedInRegisterCapped\":" << roll.viaRegMore;
                auto arr = [&](const char* nm, const std::set<int64_t>& s) { o << ",\"" << nm << "\":["; size_t j = 0;
                    for (int64_t x : s) o << (j++ ? "," : "") << x; o << "]"; };
                arr("stored", roll.stored); arr("cmp", roll.cmpI); arr("test", roll.testI);
                o << ",\"objs\":["; { size_t j = 0; for (auto& l : roll.objs) o << (j++ ? "," : "") << "\"" << JsonEsc(l) << "\""; }
                o << "]}"; }
        } else if (group == DigestGroup::VSlot) {
            for (auto& kv : slotRoll) { auto& roll = kv.second; char sh[16]; snprintf(sh, 16, "%X", kv.first);
                o << (first ? "  " : ",\n  "); first = false;
                o << "{\"slot\":\"0x" << sh << "\",\"fns\":" << roll.fns.size() << ",\"sites\":" << roll.sites.size()
                  << ",\"unresolved\":" << roll.unresolved << ",\"targets\":[";
                size_t j = 0; for (uint32_t t : roll.targets) { char th[16]; snprintf(th, 16, "%X", t);
                    o << (j++ ? "," : "") << "{\"rva\":\"0x" << th << "\",\"name\":\"" << JsonEsc(nameOf(t)) << "\"}"; }
                o << "],\"dispatchSites\":" << sitesJson(roll.sites) << "}"; }
        } else if (group == DigestGroup::Callee) {
            for (auto& kv : calleeRoll) { auto& roll = kv.second; char th[16]; snprintf(th, 16, "%X", kv.first);
                o << (first ? "  " : ",\n  "); first = false;
                o << "{\"callee\":\"0x" << th << "\",\"name\":\"" << JsonEsc(nameOf(kv.first))
                  << "\",\"callerFns\":" << roll.fns.size() << ",\"sites\":" << sitesJson(roll.sites) << "}"; }
        } else {
            for (auto& kv : globRoll) { auto& roll = kv.second; char gh[24];
                snprintf(gh, 24, "%llX", (unsigned long long)(base + kv.first));
                o << (first ? "  " : ",\n  "); first = false;
                o << "{\"global\":\"0x" << gh << "\",\"size\":" << roll.maxSize
                  << ",\"r\":" << (roll.r ? "true" : "false") << ",\"w\":" << (roll.w ? "true" : "false")
                  << ",\"lea\":" << (roll.lea ? "true" : "false")
                  << ",\"sym\":\"" << JsonEsc(roll.sym) << "\",\"fns\":" << roll.fns.size()
                  << ",\"sites\":" << sitesJson(roll.sites) << "}"; }
        }
        o << "\n  ]";
        { uint32_t uj = 0, um = 0; bool capd = false, fxc = false;
          for (auto& r : rows) { uj += r.an.unresolvedIndirectJmp; um += r.an.unmappedBytes;
              capd = capd || r.an.hitInsnCap; fxc = fxc || r.an.fixpointCapped; }
          o << ",\n  \"accounting\":{\"unresolvedIndirectJmp\":" << uj << ",\"unmappedBytes\":" << um
            << ",\"insnCapHit\":" << (capd ? "true" : "false") << ",\"fixpointCapped\":" << (fxc ? "true" : "false")
            << ",\"listsComplete\":" << (fullLists ? "true" : "false") << "} }\n"; }
        std::cout << o.str();
        return 0;
    }

    // ============================================================
    //  --select : project out ONE kind of fact.
    // ------------------------------------------------------------
    //  Only the named sections are printed, plus a ONE-LINE function header so
    //  each fact still has an owner. Nothing else appears — that is the whole
    //  point: a 40-function region should answer the question you asked in 15
    //  lines, not bury it in 900.
    //
    //  Caps are per-section and every one of them prints the true total it
    //  truncated, so a short list is always visibly short.
    // ============================================================
    if (sel.any) {
        const bool selJson = json;
        // Budgets. The caller narrowed the output themselves, so a projection
        // can afford to be more generous than the classic report — but it
        // still refuses to run away, and still says what it dropped.
        const size_t selFieldCap  = fullLists ? (size_t)-1 : (single ? 60 : 20);
        const size_t selListCap   = fullLists ? (size_t)-1 : (single ? 40 : 12);

        std::ostringstream o;
        if (selJson) o << "{ \"module\":\"" << JsonEsc(moduleName) << "\",\"imageBase\":\"0x"
                       << std::hex << base << std::dec << "\",\"select\":\"";
        else {
            o << "=== DIGEST  " << moduleName << "  --select ";
        }
        { std::vector<const char*> names;
          if (sel.fields) names.push_back("fields");     if (sel.vcalls) names.push_back("vcalls");
          if (sel.globals) names.push_back("globals");   if (sel.strings) names.push_back("strings");
          if (sel.imm) names.push_back("imm");           if (sel.branches) names.push_back("branches");
          if (sel.calls) names.push_back("calls");
          for (size_t i = 0; i < names.size(); ++i) o << (i ? "," : "") << names[i]; }
        if (selJson) o << "\",\"functions\":[\n";
        else o << "  (" << rows.size() << " function" << (rows.size() == 1 ? "" : "s") << ") ===\n\n";

        for (size_t ri = 0; ri < rows.size(); ++ri) {
            auto& r = rows[ri]; auto& A = r.an;
            char h[16]; snprintf(h, 16, "%X", r.rva);
            if (selJson) {
                o << (ri ? ",\n" : "") << "  {\"name\":\"" << JsonEsc(r.name) << "\",\"rva\":\"0x" << h
                  << "\",\"size\":" << r.size << ",\"sizeFrom\":\"" << (r.noUnwind ? "decode" : "pdata") << "\"";
            } else {
                o << "## " << r.name << "  (" << moduleName << "+0x" << h << ")  [" << r.size << "b]\n";
            }

            if (sel.fields) {
                if (selJson) {
                    o << ",\n   \"fields\":[";
                    size_t j = 0;
                    for (auto& ob : A.objs) for (auto& kv : ob.fields) { auto& f = kv.second;
                        o << (j++ ? "," : "") << "{\"obj\":" << ob.id << ",\"objLabel\":\"" << JsonEsc(ob.label)
                          << "\",\"off\":" << f.off << ",\"offHex\":\"" << digestx::Hex(f.off) << "\",\"size\":" << f.maxSize
                          << ",\"r\":" << f.reads << ",\"w\":" << f.writes << ",\"lea\":" << f.leas
                          << ",\"feedsBranch\":" << (f.feedsCmp ? "true" : "false");
                        auto arr = [&](const char* nm, const std::set<int64_t>& s) { if (s.empty()) return;
                            o << ",\"" << nm << "\":["; size_t k = 0; for (int64_t v : s) o << (k++ ? "," : "") << v; o << "]"; };
                        arr("stored", f.storedConst); arr("cmp", f.cmpImm); arr("test", f.testImm);
                        o << ",\"ops\":["; { size_t k = 0;
                            for (auto& s : f.wSiteOp) { char sh[16]; snprintf(sh, 16, "%X", s.first);
                                o << (k++ ? "," : "") << "{\"site\":\"0x" << sh << "\",\"op\":\"" << JsonEsc(s.second) << "\",\"rw\":\"w\"}"; }
                            for (auto& s : f.rSiteOp) { char sh[16]; snprintf(sh, 16, "%X", s.first);
                                o << (k++ ? "," : "") << "{\"site\":\"0x" << sh << "\",\"op\":\"" << JsonEsc(s.second) << "\",\"rw\":\"r\"}"; }
                            for (auto& s : f.viaRegOp) { char sh[16]; snprintf(sh, 16, "%X", s.first);
                                o << (k++ ? "," : "") << "{\"site\":\"0x" << sh << "\",\"op\":\"" << JsonEsc(s.second) << "\",\"rw\":\"m\"}"; } }
                        o << "],\"opsCapped\":" << (f.wSiteMore + f.rSiteMore + f.viaRegMore) << "}"; }
                    o << "]";
                } else {
                    size_t total = 0; for (auto& ob : A.objs) total += ob.fields.size();
                    o << "   FIELDS (" << total << " offset(s) over " << A.objs.size() << " tracked object(s))\n";
                    size_t spent = 0, hidden = 0;
                    for (auto& ob : A.objs) {
                        if (spent >= selFieldCap) { hidden += ob.fields.size(); continue; }
                        char b[160]; snprintf(b, sizeof b, "    obj%d %s", ob.id, ob.label.c_str()); o << b;
                        if (!ob.regs.empty()) { o << " ["; size_t i = 0; for (int rg : ob.regs) { if (i++) o << ","; o << digestx::GpName(rg); } o << "]"; }
                        if (ob.vt) { char v[128]; snprintf(v, sizeof v, "  vtbl_%llX (%s)", (unsigned long long)(base + ob.vt), ob.vtHow.c_str()); o << v; }
                        o << "\n";
                        size_t fi = 0;
                        for (auto& kv : ob.fields) {
                            if (spent >= selFieldCap) { hidden += ob.fields.size() - fi; break; }
                            o << fieldLine(kv.second);
                            // In the fields PROJECTION the instruction that did
                            // the write is worth the extra tokens: bts/btr here
                            // is what marks the offset as a bitmask.
                            { std::set<std::string> ops;
                              for (auto& s : kv.second.wSiteOp) if (s.second != "mov") ops.insert(s.second);
                              for (auto& s : kv.second.rSiteOp) if (s.second != "mov" && s.second != "movzx" &&
                                                                    s.second != "movsx" && s.second != "movsxd" &&
                                                                    s.second != "cmp" && s.second != "test") ops.insert(s.second);
                              // …and the register-side RMW, which is the only
                              // evidence that a mov-written field is a bitmask.
                              for (auto& s : kv.second.viaRegOp) ops.insert(s.second + "(reg)");
                              if (!ops.empty()) { o << "  ["; size_t i = 0; for (auto& m : ops) { if (i++) o << ","; o << m; } o << "]"; } }
                            o << "\n"; ++fi; ++spent; }
                    }
                    if (hidden) o << "    … +" << hidden << " more field(s) of " << total
                                  << " total not shown (--full-lists)\n";
                }
            }

            if (sel.vcalls) {
                size_t nres = 0; for (auto& v : A.vcalls) if (v.resolved()) ++nres;
                if (selJson) {
                    o << ",\n   \"vcalls\":{\"total\":" << A.vcalls.size() << ",\"resolved\":" << nres << ",\"sites\":[";
                    size_t j = 0;
                    for (auto& v : A.vcalls) { char sa[16]; snprintf(sa, 16, "%X", v.site);
                        o << (j++ ? "," : "") << "{\"site\":\"0x" << sa << "\"";
                        if (v.ripAbs) { char g[16]; snprintf(g, 16, "%X", v.ripRva); o << ",\"kind\":\"fnptr\",\"ptr\":\"0x" << g << "\""; }
                        else if (v.slot != 0xFFFFFFFFu) { char g[16]; snprintf(g, 16, "%X", v.slot); o << ",\"kind\":\"vtable\",\"slot\":\"vt+0x" << g << "\""; }
                        else o << ",\"kind\":\"reg\"";
                        if (v.obj >= 0) { o << ",\"obj\":" << v.obj;
                            for (auto& ob : A.objs) if (ob.id == v.obj) { o << ",\"objLabel\":\"" << JsonEsc(ob.label) << "\""; break; } }
                        if (v.vt) { char g[16]; snprintf(g, 16, "%X", v.vt); o << ",\"vtable\":\"0x" << g << "\""; }
                        if (!v.importName.empty()) o << ",\"target\":\"" << JsonEsc(v.importName) << "\",\"import\":true,\"resolved\":true";
                        else if (v.target) o << ",\"target\":\"" << JsonEsc(nameOf(v.target)) << "\",\"resolved\":true";
                        else o << ",\"resolved\":false";
                        o << ",\"count\":" << v.count << "}"; }
                    o << "]}";
                } else {
                    o << "   VCALLS (" << A.vcalls.size() << " distinct site(s), " << nres << " resolved, "
                      << (A.vcalls.size() - nres) << " unresolved)\n";
                    size_t shown = 0;
                    for (auto& v : A.vcalls) {
                        if (shown >= selListCap) break; ++shown;
                        std::ostringstream l; char b[112];
                        snprintf(b, sizeof b, "      0x%-8X ", v.site); l << b;
                        if (v.ripAbs) { snprintf(b, sizeof b, "call [0x%llX]", (unsigned long long)(base + v.ripRva)); l << b; }
                        else if (v.slot != 0xFFFFFFFFu) { snprintf(b, sizeof b, "call vt+0x%-4X", v.slot); l << b;
                            if (v.obj >= 0) { l << " on obj" << v.obj;
                                for (auto& ob : A.objs) if (ob.id == v.obj) { l << " (" << ob.label << ")"; break; } }
                            else if (v.baseReg >= 0) l << " via " << digestx::GpName(v.baseReg); }
                        else l << "call " << (v.baseReg >= 0 ? digestx::GpName(v.baseReg) : "?") << "  (register target)";
                        if (!v.importName.empty()) l << " -> " << v.importName << "  [import]";
                        else if (v.target) { l << " -> " << nameOf(v.target);
                            if (v.vt) { snprintf(b, sizeof b, "  [vtbl_%llX]", (unsigned long long)(base + v.vt)); l << b; } }
                        else l << "  (unresolved)";
                        if (v.count > 1) l << "  x" << v.count;
                        o << l.str() << "\n"; }
                    if (A.vcalls.size() > shown) o << "      … +" << (A.vcalls.size() - shown) << " more of "
                                                   << A.vcalls.size() << " site(s) (--full-lists)\n";
                }
            }

            if (sel.globals) {
                if (selJson) {
                    o << ",\n   \"globals\":[";
                    size_t j = 0;
                    for (auto& g : A.globals) { char sa[16], ga[24]; snprintf(sa, 16, "%X", g.site);
                        snprintf(ga, 24, "%llX", (unsigned long long)(base + g.rva));
                        o << (j++ ? "," : "") << "{\"site\":\"0x" << sa << "\",\"addr\":\"0x" << ga
                          << "\",\"size\":" << g.size << ",\"r\":" << (g.r ? "true" : "false")
                          << ",\"w\":" << (g.w ? "true" : "false") << ",\"lea\":" << (g.lea ? "true" : "false")
                          << ",\"sym\":\"" << JsonEsc(g.sym) << "\",\"count\":" << g.count << "}"; }
                    o << "]";
                } else {
                    o << "   GLOBALS (" << A.globals.size() << " distinct data ref(s))\n";
                    size_t shown = 0;
                    for (auto& g : A.globals) { if (shown >= selListCap) break; ++shown;
                        char b[200]; snprintf(b, sizeof b, "      0x%-8X 0x%-11llX %c  %s%s%s", g.site,
                                              (unsigned long long)(base + g.rva),
                                              g.size ? digestx::SizeLetter(g.size) : '-',
                                              g.lea ? "&" : "", g.r ? "r" : "", g.w ? "w" : "");
                        o << b; if (!g.sym.empty()) o << "  " << g.sym;
                        if (g.count > 1) o << "  x" << g.count; o << "\n"; }
                    if (A.globals.size() > shown) o << "      … +" << (A.globals.size() - shown) << " more of "
                                                    << A.globals.size() << " ref(s) (--full-lists)\n";
                }
            }

            if (sel.strings) {
                if (selJson) {
                    o << ",\n   \"strings\":[";
                    size_t j = 0;
                    for (auto& s : A.strRefs) { char sa[16], ga[24]; snprintf(sa, 16, "%X", s.site);
                        snprintf(ga, 24, "%llX", (unsigned long long)(base + s.rva));
                        o << (j++ ? "," : "") << "{\"site\":\"0x" << sa << "\",\"addr\":\"0x" << ga
                          << "\",\"value\":\"" << JsonEsc(s.value) << "\",\"count\":" << s.count << "}"; }
                    o << "],\"stringsFromByteScan\":[";
                    for (size_t k = 0; k < r.strs.size(); ++k) o << (k ? "," : "") << "\"" << JsonEsc(r.strs[k]) << "\"";
                    o << "]";
                } else {
                    o << "   STRINGS (" << A.strRefs.size() << " referenced on a DECODED path)\n";
                    size_t shown = 0;
                    for (auto& s : A.strRefs) { if (shown >= selListCap) break; ++shown;
                        char b[48]; snprintf(b, sizeof b, "      0x%-8X ", s.site);
                        o << b << "\"" << s.value << "\""; if (s.count > 1) o << "  x" << s.count; o << "\n"; }
                    if (A.strRefs.size() > shown) o << "      … +" << (A.strRefs.size() - shown) << " more of "
                                                    << A.strRefs.size() << " (--full-lists)\n";
                    // The byte scan can see strings the decode never reached
                    // (an unresolved indirect branch hides its block). Naming
                    // the difference is more useful than silently picking one.
                    if (r.strs.size() > A.strRefs.size())
                        o << "      (byte scan over the extent also sees " << r.strs.size()
                          << "; the excess sits in code the dataflow never reached)\n";
                }
            }

            if (sel.imm) {
                // Immediates are grouped by VALUE, not listed by site. What
                // identifies a mode/enum is the distinct value SET (`1 / 3 / 6`
                // handed to one callee, `4` as an early-out), and an
                // address-ordered site list buries that set below a cap: the
                // ladder in this very binary sat at site #82 of 142. Values
                // ascend, so the small enum constants land at the top.
                struct IV { uint32_t sites = 0; std::set<std::string> ops; std::vector<const digestx::ImmFact*> refs; };
                std::map<int64_t, IV> byVal;
                for (auto& f : A.imms) { auto& iv = byVal[f.value]; iv.sites += f.count; iv.ops.insert(f.op); iv.refs.push_back(&f); }
                // Within a value, show the most INFORMATIVE contexts first and
                // collapse repeats of the same context. A value compared against
                // a known field, or handed to a named callee, identifies an
                // enum; the same value in an unattributed register does not, and
                // letting the latter win the display slots is how `cmp al,4` and
                // the 1/3/6 ladder ended up invisible below the cap.
                auto rank = [](const digestx::ImmFact* f) {
                    bool noProv = f->ctx.find("no field provenance") != std::string::npos;
                    if (noProv) return 3;
                    if (f->op == "cmp" || f->op == "test") return 0;   // a predicate over a known field
                    if (f->op == "arg") return 1;                      // handed to a named callee
                    return 2; };
                for (auto& kv : byVal) {
                    std::stable_sort(kv.second.refs.begin(), kv.second.refs.end(),
                                     [&](const digestx::ImmFact* a, const digestx::ImmFact* b) { return rank(a) < rank(b); });
                    std::set<std::string> seenCtx; std::vector<const digestx::ImmFact*> uniq;
                    for (auto* f : kv.second.refs) if (seenCtx.insert(f->op + "|" + f->ctx).second) uniq.push_back(f);
                    kv.second.refs.swap(uniq);
                }
                if (selJson) {
                    o << ",\n   \"imm\":[";
                    size_t j = 0;
                    for (auto& f : A.imms) { char sa[16]; snprintf(sa, 16, "%X", f.site);
                        o << (j++ ? "," : "") << "{\"site\":\"0x" << sa << "\",\"value\":" << f.value
                          << ",\"hex\":\"" << digestx::Hex(f.value) << "\",\"op\":\"" << JsonEsc(f.op)
                          << "\",\"ctx\":\"" << JsonEsc(f.ctx) << "\",\"count\":" << f.count << "}"; }
                    o << "],\n   \"immByValue\":[";
                    j = 0;
                    for (auto& kv : byVal) { o << (j++ ? "," : "") << "{\"value\":" << kv.first
                          << ",\"hex\":\"" << digestx::Hex(kv.first) << "\",\"sites\":" << kv.second.sites << ",\"ops\":[";
                        size_t k = 0; for (auto& op : kv.second.ops) o << (k++ ? "," : "") << "\"" << JsonEsc(op) << "\"";
                        o << "],\"where\":["; k = 0;
                        for (auto* f : kv.second.refs) { char sa[16]; snprintf(sa, 16, "%X", f->site);
                            o << (k++ ? "," : "") << "{\"site\":\"0x" << sa << "\",\"op\":\"" << JsonEsc(f->op)
                              << "\",\"ctx\":\"" << JsonEsc(f->ctx) << "\"}"; }
                        o << "]}"; }
                    o << "]";
                    { std::map<std::string, std::set<int64_t>> ladder;
                      for (auto& f : A.imms) if (f.op == "arg") ladder[f.ctx].insert(f.value);
                      o << ",\n   \"modeLadders\":["; size_t k = 0;
                      for (auto& kv : ladder) { if (kv.second.size() < 2) continue;
                          o << (k++ ? "," : "") << "{\"ctx\":\"" << JsonEsc(kv.first) << "\",\"values\":[";
                          size_t j2 = 0; for (int64_t v : kv.second) o << (j2++ ? "," : "") << v; o << "]}"; }
                      o << "]"; }
                } else {
                    o << "   IMMEDIATES (" << A.imms.size() << " site(s), " << byVal.size()
                      << " distinct value(s); grouped by value, ascending)\n";
                    size_t shown = 0;
                    for (auto& kv : byVal) {
                        if (shown >= selListCap) break; ++shown;
                        char b[64]; snprintf(b, sizeof b, "      %-11s x%-3u ", digestx::Hex(kv.first).c_str(), kv.second.sites);
                        o << b;
                        { size_t k = 0; for (auto& op : kv.second.ops) { if (k++) o << ","; o << op; } }
                        o << "   ";
                        size_t k = 0;
                        for (auto* f : kv.second.refs) {
                            if (k >= 4) { o << ", … +" << (kv.second.refs.size() - k) << " more distinct context(s)"; break; }
                            if (k++) o << ", ";
                            char c[160]; snprintf(c, sizeof c, "%s @0x%X", f->ctx.c_str(), f->site); o << c; }
                        o << "\n"; }
                    if (byVal.size() > shown) o << "      … +" << (byVal.size() - shown) << " more of "
                                                << byVal.size() << " distinct value(s) (--full-lists)\n";
                    // MODE LADDERS. An argument register that carries SEVERAL
                    // constants at one call site is a mode/enum ladder: three
                    // paths setting edx to 1, 3 and 6 converge on one call. The
                    // per-value view cannot show this (each value is a separate
                    // row, and a common value like 1 has its ladder context
                    // crowded out), yet the ladder is precisely the thing you
                    // came to `--select imm` to find.
                    std::map<std::string, std::set<int64_t>> ladder;
                    for (auto& f : A.imms) if (f.op == "arg") ladder[f.ctx].insert(f.value);
                    size_t nl = 0; for (auto& kv : ladder) if (kv.second.size() > 1) ++nl;
                    if (nl) {
                        o << "   MODE LADDERS (" << nl << " arg register(s) carrying >1 constant at one site)\n";
                        for (auto& kv : ladder) { if (kv.second.size() < 2) continue;
                            o << "      " << kv.first << " = "; size_t k = 0;
                            for (int64_t v : kv.second) { if (k++) o << " | "; o << digestx::Hex(v); }
                            // name the site(s) so the claim is checkable
                            std::set<uint32_t> sites;
                            for (auto& f : A.imms) if (f.op == "arg" && f.ctx == kv.first) sites.insert(f.site);
                            o << "   @"; k = 0;
                            for (uint32_t s2 : sites) { if (k++) o << ","; char c[16]; snprintf(c, sizeof c, "0x%X", s2); o << c;
                                if (k >= 3) { o << ",…"; break; } }
                            o << "\n"; }
                    }
                }
            }

            if (sel.branches) {
                if (selJson) {
                    o << ",\n   \"branches\":{\"total\":" << A.branches.size()
                      << ",\"withoutPredicate\":" << A.branchesNoPred << ",\"sites\":[";
                    size_t j = 0;
                    for (auto& b2 : A.branches) { char sa[16], ta[16];
                        snprintf(sa, 16, "%X", b2.site); snprintf(ta, 16, "%X", b2.target);
                        o << (j++ ? "," : "") << "{\"site\":\"0x" << sa << "\",\"cc\":\"" << JsonEsc(b2.cc) << "\"";
                        if (b2.target) o << ",\"target\":\"0x" << ta << "\"";
                        if (!b2.pred.empty()) { char pa[16]; snprintf(pa, 16, "%X", b2.predSite);
                            o << ",\"pred\":\"" << JsonEsc(b2.pred) << "\",\"predSite\":\"0x" << pa << "\""; }
                        else o << ",\"pred\":null";
                        o << "}"; }
                    o << "]}";
                } else {
                    o << "   BRANCHES (" << A.branches.size() << " predicate(s)";
                    if (A.branchesNoPred) o << ", " << A.branchesNoPred << " with NO attributable flag setter";
                    o << ")\n";
                    size_t shown = 0;
                    for (auto& b2 : A.branches) { if (shown >= selListCap) break; ++shown;
                        char b3[224];
                        if (b2.target) snprintf(b3, sizeof b3, "      0x%-8X %-6s -> 0x%-8X  %s", b2.site, b2.cc.c_str(),
                                                b2.target, b2.pred.empty() ? "(flag setter not attributable)" : b2.pred.c_str());
                        else snprintf(b3, sizeof b3, "      0x%-8X %-6s %-13s %s", b2.site, b2.cc.c_str(), "",
                                      b2.pred.empty() ? "(flag setter not attributable)" : b2.pred.c_str());
                        o << b3 << "\n"; }
                    if (A.branches.size() > shown) o << "      … +" << (A.branches.size() - shown) << " more of "
                                                     << A.branches.size() << " (--full-lists)\n";
                }
            }

            if (sel.calls) {
                if (selJson) {
                    o << ",\n   \"calls\":[";
                    size_t j = 0;
                    for (auto& c : A.calls) { char sa[16], ta[16]; snprintf(sa, 16, "%X", c.site); snprintf(ta, 16, "%X", c.target);
                        o << (j++ ? "," : "") << "{\"site\":\"0x" << sa << "\",\"target\":\"0x" << ta
                          << "\",\"name\":\"" << JsonEsc(nameOf(c.target)) << "\",\"count\":" << c.count << "}"; }
                    o << "],\"indirectCallSites\":" << A.indirectCallSites;
                } else {
                    o << "   CALLS (" << A.calls.size() << " direct site(s)";
                    if (A.indirectCallSites) o << ", +" << A.indirectCallSites << " indirect — see --select vcalls";
                    o << ")\n";
                    size_t shown = 0;
                    for (auto& c : A.calls) { if (shown >= selListCap) break; ++shown;
                        char b[200]; snprintf(b, sizeof b, "      0x%-8X -> 0x%-8X %s", c.site, c.target, nameOf(c.target).c_str());
                        o << b; if (c.count > 1) o << "  x" << c.count; o << "\n"; }
                    if (A.calls.size() > shown) o << "      … +" << (A.calls.size() - shown) << " more of "
                                                  << A.calls.size() << " site(s) (--full-lists)\n";
                }
            }

            // DECODE ACCOUNTING travels with every projection. A projection over
            // a partial decode is a partial projection; hiding that would turn
            // "nothing here" into a confident wrong answer.
            if (selJson) {
                o << ",\n   \"decode\":{\"insns\":" << A.insnCount << ",\"blocks\":" << A.blockCount
                  << ",\"decodedBytes\":" << A.decodedBytes << ",\"undecodedBytes\":" << A.undecodedBytes
                  << ",\"unmappedBytes\":" << A.unmappedBytes
                  << ",\"unresolvedIndirectJmp\":" << A.unresolvedIndirectJmp
                  << ",\"insnCapHit\":" << (A.hitInsnCap ? "true" : "false")
                  << ",\"fixpointCapped\":" << (A.fixpointCapped ? "true" : "false") << "}}";
            } else {
                std::ostringstream w;
                if (A.unresolvedIndirectJmp) w << "  " << A.unresolvedIndirectJmp << " unresolved indirect JMP (code behind it NOT mapped)";
                if (A.unmappedBytes)         w << "  " << A.unmappedBytes << "b decoded but NOT dataflow-mapped";
                if (A.hitInsnCap)            w << "  instruction cap hit — PROJECTION IS PARTIAL";
                if (A.fixpointCapped)        w << "  dataflow did not converge in the sweep budget";
                if (!w.str().empty()) o << "   !! " << w.str() << "\n";
                o << "\n";
            }
        }
        if (selJson) o << "\n] }\n";
        narrateToStderr.restore();
        std::cout << o.str();
        return 0;
    }

    if (json) {
        std::ostringstream o; o << "{ \"module\": \"" << JsonEsc(moduleName) << "\", \"imageBase\": \"0x"
          << std::hex << base << std::dec << "\", \"functions\": [\n";
        for (size_t i = 0; i < rows.size(); ++i) { auto& r = rows[i]; auto& A = r.an; char h[16]; snprintf(h, 16, "%X", r.rva);
            o << "  {\"name\":\"" << JsonEsc(r.name) << "\",\"rva\":\"0x" << h << "\",\"size\":" << r.size
              << ",\"sizeFrom\":\"" << (r.noUnwind ? "decode" : "pdata") << "\""
              << ",\"indirect\":" << r.indirect << ",\"strings\":[";
            for (size_t k = 0; k < r.strs.size(); ++k) o << (k ? "," : "") << "\"" << JsonEsc(r.strs[k]) << "\""; o << "],\"calls\":[";
            for (size_t k = 0; k < r.calls.size(); ++k) o << (k ? "," : "") << "\"" << JsonEsc(r.calls[k]) << "\""; o << "],";
            o << "\"tailCalls\":["; { size_t k = 0; for (uint32_t t : A.tailCallees) o << (k++ ? "," : "") << "\"" << JsonEsc(nameOf(t)) << "\""; } o << "],\n";
            o << "   \"decode\":{\"insns\":" << A.insnCount << ",\"blocks\":" << A.blockCount
              << ",\"decodedBytes\":" << A.decodedBytes << ",\"undecodedBytes\":" << A.undecodedBytes
              << ",\"unmappedBytes\":" << A.unmappedBytes
              << ",\"unresolvedIndirectJmp\":" << A.unresolvedIndirectJmp
              << ",\"jumpTablesResolved\":" << A.jumpTablesResolved
              << ",\"jumpTableTargets\":" << A.jumpTableTargets
              << ",\"insnCapHit\":" << (A.hitInsnCap ? "true" : "false")
              << ",\"fixpointCapped\":" << (A.fixpointCapped ? "true" : "false") << "},\n";
            o << "   \"isVtableSlotOf\":[";
            for (size_t k = 0; k < A.ownSlots.size(); ++k) { char vh[20], sh[20];
                snprintf(vh, 20, "0x%X", A.ownSlots[k].first); snprintf(sh, 20, "0x%X", A.ownSlots[k].second);
                o << (k ? "," : "") << "{\"vtable\":\"" << vh << "\",\"slot\":\"" << sh << "\"}"; }
            o << "],\n";
            o << "   \"objects\":[";
            for (size_t k = 0; k < A.objs.size(); ++k) { auto& ob = A.objs[k];
                o << (k ? "," : "") << "\n    {\"id\":" << ob.id << ",\"label\":\"" << JsonEsc(ob.label) << "\"";
                if (ob.paramIdx) o << ",\"param\":" << ob.paramIdx;
                if (ob.globalRva) { char g[20]; snprintf(g, 20, "0x%X", ob.globalRva); o << ",\"global\":\"" << g << "\""; }
                if (ob.vt) { char g[20]; snprintf(g, 20, "0x%X", ob.vt); o << ",\"vtable\":\"" << g << "\",\"vtableHow\":\"" << JsonEsc(ob.vtHow) << "\""; }
                o << ",\"fields\":[";
                size_t fi = 0;
                for (auto& kv : ob.fields) { auto& f = kv.second;
                    o << (fi++ ? "," : "") << "{\"off\":" << f.off << ",\"size\":" << f.maxSize
                      << ",\"r\":" << f.reads << ",\"w\":" << f.writes << ",\"lea\":" << f.leas;
                    auto arr = [&](const char* nm, const std::set<int64_t>& s) { if (s.empty()) return;
                        o << ",\"" << nm << "\":["; size_t j = 0; for (int64_t v : s) o << (j++ ? "," : "") << v; o << "]"; };
                    arr("stored", f.storedConst); arr("cmp", f.cmpImm); arr("test", f.testImm);
                    if (!f.storedSym.empty()) { o << ",\"storedSym\":["; size_t j = 0; for (auto& s2 : f.storedSym) o << (j++ ? "," : "") << "\"" << JsonEsc(s2) << "\""; o << "]"; }
                    if (!f.passedTo.empty()) { o << ",\"passedTo\":["; size_t j = 0; for (auto& s2 : f.passedTo) o << (j++ ? "," : "") << "\"" << JsonEsc(s2) << "\""; o << "]"; }
                    o << "}"; }
                o << "]}"; }
            o << "],\n   \"indirectCalls\":[";
            for (size_t k = 0; k < A.vcalls.size(); ++k) { auto& v = A.vcalls[k]; char sa[20]; snprintf(sa, 20, "0x%X", v.site);
                o << (k ? "," : "") << "{\"site\":\"" << sa << "\"";
                if (v.ripAbs) { char g[20]; snprintf(g, 20, "0x%X", v.ripRva); o << ",\"kind\":\"fnptr\",\"ptr\":\"" << g << "\""; }
                else if (v.slot != 0xFFFFFFFFu) { char g[20]; snprintf(g, 20, "0x%X", v.slot); o << ",\"kind\":\"vtable\",\"slot\":\"" << g << "\""; }
                else o << ",\"kind\":\"reg\"";
                if (v.obj >= 0) o << ",\"obj\":" << v.obj << ",\"objOff\":" << v.objOff;
                if (v.baseReg >= 0) o << ",\"baseReg\":\"" << digestx::GpName(v.baseReg) << "\"";
                if (v.vt) { char g[20]; snprintf(g, 20, "0x%X", v.vt); o << ",\"vtable\":\"" << g << "\""; }
                if (!v.importName.empty()) o << ",\"target\":\"" << JsonEsc(v.importName) << "\",\"import\":true,\"resolved\":true";
                else if (v.target) o << ",\"target\":\"" << JsonEsc(nameOf(v.target)) << "\",\"resolved\":true";
                else o << ",\"resolved\":false";
                o << ",\"count\":" << v.count << "}"; }
            o << "],\n   \"directCallArgs\":[";
            for (size_t k = 0; k < A.dcalls.size(); ++k) { auto& d = A.dcalls[k]; char sa[20]; snprintf(sa, 20, "0x%X", d.site);
                o << (k ? "," : "") << "{\"site\":\"" << sa << "\",\"target\":\"" << JsonEsc(nameOf(d.target)) << "\",\"args\":[";
                for (size_t j = 0; j < d.args.size(); ++j) o << (j ? "," : "") << "\"" << JsonEsc(d.args[j]) << "\"";
                o << "],\"count\":" << d.count << "}"; }
            o << "]";
            if (!A.vtables.empty()) { o << ",\n   \"vtables\":[";
                for (size_t k = 0; k < A.vtables.size(); ++k) { auto& vd = A.vtables[k]; char g[20]; snprintf(g, 20, "0x%X", vd.rva);
                    o << (k ? "," : "") << "{\"rva\":\"" << g << "\",\"how\":\"" << JsonEsc(vd.how) << "\",\"slotCount\":" << vd.totalSlots
                      << ",\"capped\":" << (vd.capped ? "true" : "false") << ",\"slots\":[";
                    for (size_t j = 0; j < vd.slots.size(); ++j) { auto& sl = vd.slots[j]; char so[20], to[20];
                        snprintf(so, 20, "0x%X", sl.off); snprintf(to, 20, "0x%X", sl.target);
                        o << (j ? "," : "") << "{\"slot\":\"" << so << "\",\"target\":\"" << to << "\",\"name\":\""
                          << JsonEsc(nameOf(sl.target)) << "\",\"body\":\"" << JsonEsc(sl.summary) << "\"}"; }
                    o << "]}"; }
                o << "]"; }
            o << "}" << (i + 1 < rows.size() ? "," : "") << "\n"; }
        o << "] }\n";
        if (jsonSink) { *jsonSink = o.str(); return 0; }
        narrateToStderr.restore();
        std::cout << o.str(); return 0;
    }

    std::ostringstream o;
    // PRIOR KNOWLEDGE. The annotation store is the most valuable thing in this workflow and the
    // easiest to walk straight past: an agent working this binary re-derived a subsystem for
    // hours, then found 233 already-annotated functions only because a `tag` call collided with
    // an existing record. Digest is where everyone looks first, so it is where "someone already
    // solved this" has to appear -- with enough of the note inline to be worth reading, and a
    // pointer to `show` for the rest.
    std::map<uint32_t, annot::Record> annoRecs;
    { std::string sha = annot::Sha256File(path); if (!sha.empty()) annoRecs = annot::Load(sha); }
    o << "=== DIGEST  " << moduleName << "  (" << rows.size() << " function" << (rows.size() == 1 ? "" : "s")
      << (expandCallees ? ", callee-expanded depth " + std::to_string(depth) : "") << ") ===\n\n";
    for (auto& r : rows) {
        auto& A = r.an;
        char h[16]; snprintf(h, 16, "%X", r.rva);
        o << "## " << r.name << "  (" << moduleName << "+0x" << h << ")  [" << r.size << "b"
          << (r.noUnwind ? ", extent from decode: no .pdata unwind entry (leaf)" : "") << "]\n";
        { auto ai = annoRecs.find(r.rva);
          if (ai != annoRecs.end()) { const annot::Record& R = ai->second;
            o << "   *** ANNOTATED by a previous session";
            if (!R.confidence.empty()) o << " (confidence: " << R.confidence << ")";
            if (!R.by.empty()) o << " by " << R.by;
            o << " -- do not re-derive this\n";
            if (!R.tags.empty()) { o << "       tags: ";
                for (size_t k = 0; k < R.tags.size(); ++k) o << (k ? ", " : "") << R.tags[k]; o << "\n"; }
            if (!R.note.empty()) { std::string n = R.note;
                for (auto& c : n) if (c == '\n' || c == '\r' || c == '\t') c = ' ';
                if (n.size() > 300) n = n.substr(0, 300) + " …";
                o << "       note: " << n << "\n"; }
            o << "       full note + evidence:  show " << moduleName << " 0x" << h << "\n"; } }
        if (!r.strs.empty()) { o << "   strings: "; for (size_t k = 0; k < r.strs.size() && k < strCap; ++k) o << (k ? ", " : "") << "\"" << r.strs[k] << "\"";
            if (r.strs.size() > strCap) o << ", … +" << (r.strs.size() - strCap); o << "\n"; }
        if (!r.calls.empty() || r.indirect) { o << "   calls: "; size_t shown = 0;
            for (size_t k = 0; k < r.calls.size() && k < callCap; ++k) { o << (k ? ", " : "") << r.calls[k]; ++shown; }
            if (r.calls.size() > callCap) o << ", … +" << (r.calls.size() - callCap);
            if (r.indirect) o << (shown ? "  " : "") << "(+" << r.indirect << " indirect — mapped below)"; o << "\n"; }
        if (!A.ownSlots.empty()) {
            o << "   this fn IS";
            size_t k = 0;
            for (auto& os : A.ownSlots) { if (k++) o << ",";
                char b[80]; snprintf(b, sizeof b, " vt+0x%X of vtbl_%llX", os.second, (unsigned long long)(base + os.first)); o << b;
                if (k >= 4) { o << ", … +" << (A.ownSlots.size() - k) << " more"; break; } }
            if (A.ownSlots.size() > 1) o << "  (several homes: `this` type is ambiguous, left unpinned)";
            o << "\n"; }

        // ---- FIELD MAP ----
        if (!A.objs.empty()) {
            o << "   FIELDS (offsets are the point; size b/w/d/q/o/y, r=read w=write &=addr-taken)\n";
            size_t shownObjs = 0, hiddenFields = 0, spent = 0;
            for (auto& ob : A.objs) {
                if (shownObjs >= objCap || spent >= fieldLineBudget) break;
                ++shownObjs;
                char b[160]; snprintf(b, sizeof b, "    obj%d %s", ob.id, ob.label.c_str());
                o << b;
                if (!ob.regs.empty()) { o << " ["; size_t i = 0; for (int rg : ob.regs) { if (i++) o << ","; o << digestx::GpName(rg); } o << "]"; }
                if (ob.vt) { char v[128]; snprintf(v, sizeof v, "  vtbl_%llX (%s)", (unsigned long long)(base + ob.vt), ob.vtHow.c_str()); o << v; }
                o << "\n";
                size_t fi = 0;
                for (auto& kv : ob.fields) {
                    if (spent >= fieldLineBudget) { hiddenFields += ob.fields.size() - fi; break; }
                    o << fieldLine(kv.second) << "\n"; ++fi; ++spent; }
            }
            for (size_t k = shownObjs; k < A.objs.size(); ++k) hiddenFields += A.objs[k].fields.size();
            if (A.objs.size() > shownObjs) o << "    … +" << (A.objs.size() - shownObjs) << " more object(s) not shown\n";
            if (hiddenFields) o << "    … +" << hiddenFields << " more field(s) not shown — rerun with --full-lists for the complete map\n";
        }

        // ---- INDIRECT CALLS ----
        if (!A.vcalls.empty()) {
            size_t nres = 0; for (auto& v : A.vcalls) if (v.target) ++nres;
            o << "   INDIRECT CALLS (" << A.vcalls.size() << " distinct site" << (A.vcalls.size() == 1 ? "" : "s")
              << ", " << nres << " resolved)\n";
            size_t shown = 0;
            for (auto& v : A.vcalls) {
                if (shown++ >= vcallCap) break;
                std::ostringstream l; char b[96];
                snprintf(b, sizeof b, "      +%-6s ", digestx::Hex((int64_t)(v.site - r.rva)).c_str()); l << b;
                if (v.ripAbs) { snprintf(b, sizeof b, "call [0x%llX]", (unsigned long long)(base + v.ripRva)); l << b; }
                else if (v.slot != 0xFFFFFFFFu) {
                    snprintf(b, sizeof b, "call vt+0x%X", v.slot); l << b;
                    // Naming the DISPATCH OBJECT is most of the value even when the
                    // table itself stays unresolved: it says which object's virtual
                    // is being invoked, which is the next thing you'd go look up.
                    if (v.obj >= 0) { l << " on obj" << v.obj;
                        for (auto& ob : A.objs) if (ob.id == v.obj) { l << " (" << ob.label << ")"; break; } }
                    else if (v.baseReg >= 0) l << " via " << digestx::GpName(v.baseReg);
                } else { l << "call " << (v.baseReg >= 0 ? digestx::GpName(v.baseReg) : "?"); }
                if (v.target) { l << " -> " << nameOf(v.target);
                    if (v.vt) { snprintf(b, sizeof b, "  [vtbl_%llX]", (unsigned long long)(base + v.vt)); l << b; } }
                else l << "  (unresolved)";
                if (v.count > 1) l << "  x" << v.count;
                o << l.str() << "\n";
            }
            if (A.vcalls.size() > shown) o << "      … +" << (A.vcalls.size() - shown) << " more site(s) (--full-lists)\n";
        }

        // ---- DIRECT CALL ARGUMENTS ----
        if (!A.dcalls.empty()) {
            o << "   CALL ARGS (resolved operands only)\n";
            size_t shown = 0;
            for (auto& d : A.dcalls) {
                if (shown++ >= dcallCap) break;
                char b[64]; snprintf(b, sizeof b, "      +%-6s ", digestx::Hex((int64_t)(d.site - r.rva)).c_str());
                o << b << nameOf(d.target) << "(";
                for (size_t j = 0; j < d.args.size(); ++j) { if (j) o << ", "; o << d.args[j]; }
                o << ")"; if (d.count > 1) o << "  x" << d.count; o << "\n"; }
            if (A.dcalls.size() > shown) o << "      … +" << (A.dcalls.size() - shown) << " more call site(s) (--full-lists)\n";
        }

        // ---- VTABLES ----
        // A function that is a shared thunk can sit in 17 tables, and dumping
        // all of them buries the map. Show the first few in full and name the
        // rest, so nothing is hidden without being counted.
        const size_t vtTableCap = fullLists ? 9999 : (single ? 3 : 1);
        size_t vtShown = 0;
        for (auto& vd : A.vtables) {
            if (vtShown++ >= vtTableCap) continue;
            char b[128]; snprintf(b, sizeof b, "   VTABLE vtbl_%llX  (%u slots%s)%s%s\n",
                (unsigned long long)(base + vd.rva), vd.totalSlots, vd.capped ? ", listing capped" : "",
                vd.how.empty() ? "" : "  — ", vd.how.c_str());
            o << b;
            for (auto& sl : vd.slots) {
                snprintf(b, sizeof b, "      vt+0x%-4X 0x%llX  ", sl.off, (unsigned long long)(base + sl.target));
                o << b << (sl.summary.empty() ? nameOf(sl.target) : sl.summary) << "\n"; }
            if (vd.capped) o << "      … +" << (vd.totalSlots - vd.slots.size()) << " more slot(s) not listed (--full-lists)\n";
        }
        if (A.vtables.size() > vtTableCap)
            o << "   … +" << (A.vtables.size() - vtTableCap) << " more vtable(s) this fn appears in, not listed (--full-lists)\n";

        // ---- DECODE ACCOUNTING (never silently omit anything) ----
        {
            std::ostringstream w;
            if (A.unresolvedIndirectJmp) w << "  " << A.unresolvedIndirectJmp << " unresolved indirect JMP (code behind it NOT mapped)";
            if (A.unmappedBytes)         w << "  " << A.unmappedBytes << "b decoded but NOT dataflow-mapped (blocks only entered via an unresolved branch)";
            if (A.undecodedBytes)        w << "  " << A.undecodedBytes << "b of the .pdata extent not decoded (jump tables/padding/unreachable)";
            if (A.hitInsnCap)            w << "  instruction cap hit — MAP IS PARTIAL";
            if (A.fixpointCapped)        w << "  dataflow did not converge in the sweep budget — values may be incomplete";
            char b[160]; snprintf(b, sizeof b, "   decode: %u insn / %u blocks / %ub", A.insnCount, A.blockCount, A.decodedBytes);
            o << b;
            if (A.jumpTablesResolved) o << ", " << A.jumpTablesResolved << " jumptable(s) -> " << A.jumpTableTargets << " targets";
            o << "\n";
            if (!w.str().empty()) o << "   !! " << w.str() << "\n";
        }
        o << "\n";
    }
    std::string out = o.str();
    if (budget > 0 && (long)out.size() > budget) {
        size_t cut = out.rfind('\n', (size_t)budget); if (cut == std::string::npos) cut = (size_t)budget;
        size_t droppedLines = (size_t)std::count(out.begin() + cut, out.end(), '\n');
        out = out.substr(0, cut);
        out += "\n… [TRUNCATED to --budget " + std::to_string(budget) + " chars on a line boundary; "
             + std::to_string(droppedLines) + " line(s) dropped. Raise --budget or lower --max/--depth]\n";
    }
    std::cout << out;
    return 0;
}

// Apply project labels to a decompile: every `fn_<VA>` / `sub_<VA>` token whose RVA has a project
// name (the function's own name + all callees) is rewritten to that name. Whole-token, unknown tokens
// left as-is. (The GUI does this via applyFunctionNames; this brings the CLI to parity.)
static void ApplyLabelsToDecompile(std::string& out, const std::map<uint32_t, std::string>& labels, uint64_t base) {
    rmnames::RewriteText(out, labels, base);   // sub_/fn_/FUN_/thunk_FUN_<VA> -> provider names (Names.h)
}

// ============================================================
// Decompile cache + background prefetch  (feature: fast repeat decompiles + auto-warm context)
// ------------------------------------------------------------
// First-time native decompiles are slow. We cache the finished (pre-label) text per (binary, rva, raw)
// under %LOCALAPPDATA%\ReverseMe\cache\<peId>\<rva>[_raw].txt. peId embeds the DLL size+mtime, so the
// cache self-invalidates when the binary changes. On a MISS, `func` also enqueues the function's callees
// + callers and spawns ONE detached background worker (`__prefetch`) that decompiles that surrounding
// context into the cache while you think. A later `func` prepends its own neighbors to the FRONT of the
// queue, so whatever you look at next gets decompiled first. Disable with REVERSEME_NO_CACHE /
// REVERSEME_NO_PREFETCH.
// ============================================================
namespace NativeDecompile { const char* EmitterBuildStamp(); }   // defined in NativeDecompile.cpp
namespace dcbridge { const char* EmitterBuildStamp(); }          // dc engine stamp (dc/Bridge.cpp); folded into the cache key
// PowerPC decompile-prefetch hooks (full decls in ppc/PpcCli.h, included far below for the dispatcher).
// Declared here WITHOUT default args so the func handler and prefetch worker above the include can use
// them; the later include adds the default for `cap`.
namespace ppc { namespace cli { bool IsPpcFile(const std::string&); bool CollectNeighbors(const std::string&, uint32_t, std::vector<uint32_t>&, size_t); } }

namespace DecompCache {
    namespace fs = std::filesystem;
    inline bool Disabled() { const char* e = getenv("REVERSEME_NO_CACHE"); return e && *e; }
    inline bool PrefetchDisabled() { const char* e = getenv("REVERSEME_NO_PREFETCH"); return e && *e; }
    // ---- BUMP THIS whenever a change alters decompiler OUTPUT TEXT ---------------------
    // Cached text is generator output, so a decompiler change makes every cached entry stale.
    // Serving stale text is the failure mode that makes a "verified" fix a lie: you fix a
    // pseudocode defect, rerun the repro, and silently get the OLD, WRONG text back.
    //
    // This used to be keyed on the exe's own size+mtime, which is correct-by-construction but
    // far too coarse — EVERY rebuild invalidated everything. Measured over one day of tool work:
    // 87 stranded buckets / 75,366 files, with typical bucket sizes of 200-400 entries, i.e. the
    // agents doing the actual RE almost never saw a warm cache. Nearly all of those rebuilds
    // touched verbs, tagging, or indexing — not the decompiler.
    //
    // So the key is a format version — but NOT this integer alone. Relying on a human to bump it
    // failed exactly once and cost two false conclusions, so SelfId() now folds in the compile
    // stamp of NativeDecompile.cpp (the TU that emits the text). Rebuilding the emitter therefore
    // invalidates the cache by itself, while edits to Cli.cpp verbs still keep it warm.
    //
    // BUMP THIS INTEGER only for text changes the automatic stamp cannot see: the post-pass
    // pipeline in DecompPostProcess.h compiles into a different TU, so changes there do not move
    // the emitter stamp. When in doubt, bump — a cold cache costs seconds, stale text costs a
    // wrong conclusion.
    //
    // REVERSEME_CACHE_STAMP=exe still forces the old per-build keying (invalidate on ANY rebuild).
    // v2: correctness pass -- switch-chain terminal case folded in (was
    // fabricating a trailing `if (reg == K)`), RIP globals resolved in cleaned
    // output, call-return no longer aliased to the pre-call RAX binding,
    // arity floor from home-slot spills + live-in fix, switch selector resolved
    // at the jump. All of these change emitted text, so the cache MUST miss.
    // v4: readable output folds provably-zero webs to 0 (ZeroFold.cpp) -- removes dead `__int64 v;`
    // decls and `(unsigned __int8)0` cast-noise the OutOfSSA copies left. Changes emitted text.
    // v5: readable output (no TLS struct type) keeps the gs:[58h]+index*8 TLS block pointer as one shared
    // local instead of rematerialising the whole load into every use. Changes emitted text.
    static constexpr int kDecompFormatVersion = 5;

    inline std::string SelfId() {
        static std::string cached;
        if (!cached.empty()) return cached;
        const char* mode = getenv("REVERSEME_CACHE_STAMP");
        if (mode && !strcasecmp(mode, "exe")) {
            // Old per-build keying: size+mtime of our OWN executable. GetModuleFileNameW ->
            // readlink(/proc/self/exe); GetFileAttributesExW -> stat.
            uint64_t sz = 0, mt = 0;
            char self[4096]{}; ssize_t rl = readlink("/proc/self/exe", self, sizeof(self) - 1);
            if (rl > 0) { self[rl] = '\0'; struct stat st{};
                if (stat(self, &st) == 0) { sz = (uint64_t)st.st_size; mt = (uint64_t)st.st_mtime; } }
            char t[64]; snprintf(t, sizeof t, "%llx%llx",
                                 (unsigned long long)sz, (unsigned long long)mt);
            cached = t; return cached;
        }
        // Default: the manual format version COMBINED with the emitter TU's compile stamp.
        // The bare integer was a footgun — it made cache correctness depend on a human
        // remembering to bump it, and the one time that was missed, a freshly patched binary
        // kept serving pre-patch text (proven by planting a probe string: the exe contained it,
        // the output did not). Folding in NativeDecompile.cpp's compile stamp makes the common
        // case automatic while preserving the property this design was chosen for: editing
        // Cli.cpp verbs, tagging, or indexing does NOT recompile the emitter, so the cache
        // stays warm. Residual manual obligation is now narrow and specific: bump the integer
        // if you change emitted text from the post-pass pipeline in DecompPostProcess.h, which
        // lives in a different TU and therefore cannot move this stamp.
        uint64_t hv = 1469598103934665603ull;                       // FNV-1a 64
        for (const char* s = NativeDecompile::EmitterBuildStamp(); *s; ++s) {
            hv ^= (unsigned char)*s; hv *= 1099511628211ull; }
        for (const char* s = dcbridge::EmitterBuildStamp(); *s; ++s) {   // dc engine too: dc text is cached on the default path
            hv ^= (unsigned char)*s; hv *= 1099511628211ull; }
        char t[40]; snprintf(t, sizeof t, "v%d-%08llx", kDecompFormatVersion,
                             (unsigned long long)(hv & 0xFFFFFFFFull));
        cached = t; return cached;
    }
    inline std::string PeId(const std::string& path) {
        uint64_t sz = 0, mt = 0; struct stat st{};
        if (stat(path.c_str(), &st) == 0) { sz = (uint64_t)st.st_size; mt = (uint64_t)st.st_mtime; }
        size_t s = path.find_last_of("/\\"); std::string b = (s == std::string::npos) ? path : path.substr(s + 1);
        for (char& c : b) if (!isalnum((unsigned char)c) && c != '.' && c != '_' && c != '-') c = '_';
        char t[224]; snprintf(t, sizeof t, "%s_%llx_%llx_g%s", b.c_str(),
                              (unsigned long long)sz, (unsigned long long)mt,
                              SelfId().c_str());
        return t;
    }
    // Cache root: %LOCALAPPDATA%\ReverseMe\cache on Windows has no Linux analogue.
    // Use $XDG_CACHE_HOME, else $HOME/.cache, else /tmp — the standard Linux ladder.
    inline fs::path CacheRoot() {
        const char* xdg = getenv("XDG_CACHE_HOME");
        std::string base;
        if (xdg && *xdg) base = xdg;
        else { const char* home = getenv("HOME"); base = (home && *home) ? std::string(home) + "/.cache" : std::string("/tmp"); }
        return fs::path(base) / "ReverseMe" / "cache";
    }
    inline fs::path Dir(const std::string& peId) {
        return CacheRoot() / fs::path(peId); }   // peId is sanitized ASCII
    inline fs::path File(const std::string& peId, uint32_t rva, bool raw) {
        char n[32]; snprintf(n, sizeof n, "%08X%s.txt", rva, raw ? "_raw" : ""); return Dir(peId) / n; }
    // ---- garbage-collect buckets left by OTHER builds of this tool ------------------
    // The bucket name is `<binary>_<size>_<mtime>_g<toolstamp>`. The tool stamp is in the key
    // because cached text is GENERATOR OUTPUT — a rebuilt decompiler must never serve stale text —
    // but the consequence is that every rebuild strands a whole bucket. Measured after one day of
    // tool work: 70,079 files across dozens of orphaned buckets, none of them ever reachable again,
    // and nothing collected them.
    //
    // A stale bucket is identified exactly, not heuristically: same `<binary>_<size>_<mtime>` prefix,
    // different tool stamp. That can only ever match this same binary's own dead buckets — never the
    // live one, and never another binary's.
    inline int GcStaleBuckets(const std::string& curPeId, int maxDirs, uint64_t* filesOut = nullptr) {
        size_t g = curPeId.rfind("_g");
        if (g == std::string::npos) return 0;                       // pre-stamp name: leave it alone
        const std::string prefix = curPeId.substr(0, g + 2);        // "<binary>_<size>_<mtime>_g"
        std::error_code ec;
        fs::path root = Dir(curPeId).parent_path();
        int removed = 0; uint64_t files = 0;
        for (fs::directory_iterator it(root, ec), end; it != end && removed < maxDirs; it.increment(ec)) {
            if (ec) break;
            if (!it->is_directory(ec)) continue;
            const std::string name = it->path().filename().string();
            if (name == curPeId) continue;                          // the live bucket
            if (name.compare(0, prefix.size(), prefix) != 0) continue;
            std::error_code ec2;
            uint64_t n = 0;
            for (fs::directory_iterator f(it->path(), ec2), fend; !ec2 && f != fend; f.increment(ec2)) ++n;
            uint64_t gone = fs::remove_all(it->path(), ec2);
            if (!ec2) { ++removed; files += (gone ? gone : n); }
        }
        if (filesOut) *filesOut = files;
        return removed;
    }
    // The newest write to the annotation store (any module's names / types / tags). The dc engine prints names into the text
    // it caches, so an entry older than the last names write carries the OLD names (`func` kept printing sub_18000BD80 after a
    // name port). Recomputed per lookup, not per process: the GUI's warm backend lives for hours across writes. A few dozen
    // stat() calls; a write to another module's store also invalidates (safe side).
    inline std::filesystem::file_time_type StoreStamp() {
        std::filesystem::file_time_type newest{};
        std::error_code ec;
        for (auto& e : fs::directory_iterator(annot::StoreRoot(), ec)) {
            if (ec) break;
            auto ext = e.path().extension().string();
            if (ext != ".jsonl" && ext != ".json") continue;
            auto t = e.last_write_time(ec); if (!ec && t > newest) newest = t;
        }
        return newest;
    }
    // the store as this process saw it when it loaded names (first cache call precedes any decompile). A text decompiled
    // by a process whose names went stale mid-run (a port written by another process -- the GUI, `names import` -- while a
    // warm backend / the prefetch worker was up) must not be cached: written AFTER the store, it would look fresh to Get.
    inline std::filesystem::file_time_type LoadStamp() { static const auto t = StoreStamp(); return t; }
    inline bool Get(const std::string& peId, uint32_t rva, bool raw, std::string& out) {
        if (Disabled()) return false;
        (void)LoadStamp();
        { std::error_code ec; auto t = fs::last_write_time(File(peId, rva, raw), ec);
          if (ec || t < StoreStamp()) return false; }   // missing, or older than the last names write: decompile again
        std::ifstream f(File(peId, rva, raw), std::ios::binary); if (!f) return false;
        std::ostringstream ss; ss << f.rdbuf(); out = ss.str(); return !out.empty(); }
    inline void Put(const std::string& peId, uint32_t rva, bool raw, const std::string& text) {
        if (Disabled() || text.empty()) return;
        if (StoreStamp() > LoadStamp()) return;   // names changed since this process loaded them: the text may be stale
        std::error_code ec; fs::create_directories(Dir(peId), ec);
        std::ofstream f(File(peId, rva, raw), std::ios::binary | std::ios::trunc);
        if (f) f.write(text.data(), (std::streamsize)text.size()); }
    // ---- side variants: a differently-shaped artifact for the SAME function in the SAME bucket -----------
    // The `.txt` entries hold readable/raw decompile TEXT; the live debugger needs text PLUS a line map
    // (the `--linemap` jsonl, which carries both). That artifact can't reuse a `.txt` entry, so it gets its
    // own filename suffix (`_<kind>.txt`) sharing the bucket, the format-version/emitter key, and the
    // StoreStamp names-invalidation. `kind` is a short ASCII tag (e.g. "lm"), never "raw" (reserved above).
    inline fs::path FileSide(const std::string& peId, uint32_t rva, const char* kind) {
        char n[48]; snprintf(n, sizeof n, "%08X_%s.txt", rva, kind); return Dir(peId) / n; }
    inline bool GetSide(const std::string& peId, uint32_t rva, const char* kind, std::string& out) {
        if (Disabled()) return false;
        (void)LoadStamp();
        { std::error_code ec; auto t = fs::last_write_time(FileSide(peId, rva, kind), ec);
          if (ec || t < StoreStamp()) return false; }   // missing, or older than the last names write: regenerate
        std::ifstream f(FileSide(peId, rva, kind), std::ios::binary); if (!f) return false;
        std::ostringstream ss; ss << f.rdbuf(); out = ss.str(); return !out.empty(); }
    inline void PutSide(const std::string& peId, uint32_t rva, const char* kind, const std::string& text) {
        if (Disabled() || text.empty()) return;
        if (StoreStamp() > LoadStamp()) return;   // names changed since this process loaded them: regenerate instead
        std::error_code ec; fs::create_directories(Dir(peId), ec);
        std::ofstream f(FileSide(peId, rva, kind), std::ios::binary | std::ios::trunc);
        if (f) f.write(text.data(), (std::streamsize)text.size()); }
    // ---- priority queue (front = highest priority), guarded by a process-wide named mutex ----
    // The detached __prefetch worker races the foreground process for the queue file, so the
    // queue is guarded by a cross-process lock: a named mutex on Windows, flock() on a lock
    // file next to the queue elsewhere.
#ifdef _WIN32
    inline HANDLE Lock() { return rmwin::NamedMutexLock("Local\\ReverseMeDecompQueue", 4000); }
    inline void Unlock(HANDLE h) { rmwin::NamedMutexUnlock(h); }
#else
    inline HANDLE Lock() {
        std::error_code ec; fs::create_directories(CacheRoot(), ec);
        int fd = ::open((CacheRoot() / "queue.lock").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0644);
        if (fd < 0) return nullptr;
        for (int i = 0; i < 400 && flock(fd, LOCK_EX | LOCK_NB) != 0; ++i) usleep(10000);   // ~4 s, like the mutex wait
        return (HANDLE)(intptr_t)(fd + 1); }
    inline void Unlock(HANDLE h) { if (!h) return; int fd = (int)(intptr_t)h - 1; flock(fd, LOCK_UN); ::close(fd); }
#endif
    inline fs::path QueueFile(const std::string& peId) { return Dir(peId) / "queue.txt"; }
    inline std::vector<uint32_t> ReadQueue(const std::string& peId) {
        std::vector<uint32_t> q; std::ifstream f(QueueFile(peId)); std::string ln;
        while (std::getline(f, ln)) { uint32_t r = (uint32_t)strtoul(ln.c_str(), nullptr, 16); if (r) q.push_back(r); } return q; }
    inline void WriteQueue(const std::string& peId, const std::vector<uint32_t>& q) {
        std::error_code ec; fs::create_directories(Dir(peId), ec);
        std::ofstream f(QueueFile(peId), std::ios::trunc); for (uint32_t r : q) { char b[16]; snprintf(b, sizeof b, "%X\n", r); f << b; } }
    // Add rvas to the queue (front=true prepends = priority). Skips already-cached rvas + dups; caps size.
    inline void Push(const std::string& peId, const std::vector<uint32_t>& rvas, bool raw, bool front) {
        HANDLE h = Lock(); auto q = ReadQueue(peId);
        std::vector<uint32_t> add; std::set<uint32_t> seen(q.begin(), q.end()); std::string tmp;
        for (uint32_t r : rvas) if (r && seen.insert(r).second && !Get(peId, r, raw, tmp)) add.push_back(r);
        std::vector<uint32_t> merged;
        if (front) { merged = add; merged.insert(merged.end(), q.begin(), q.end()); }
        else { merged = q; merged.insert(merged.end(), add.begin(), add.end()); }
        if (merged.size() > 2000) merged.resize(2000);
        WriteQueue(peId, merged); Unlock(h); }
    inline bool PopFront(const std::string& peId, uint32_t& rva) {
        HANDLE h = Lock(); auto q = ReadQueue(peId); bool ok = false;
        if (!q.empty()) { rva = q.front(); q.erase(q.begin()); ok = true; WriteQueue(peId, q); }
        Unlock(h); return ok; }
    inline fs::path WorkerLock(const std::string& peId) { return Dir(peId) / "worker.pid"; }
#ifdef _WIN32
    // Windows: same contract as the POSIX branch below, via compat/win/win_process.cpp.
    inline bool WorkerRunning(const std::string& peId) {
        std::ifstream f(WorkerLock(peId)); long pid = 0; if (!(f >> pid) || pid <= 0) return false;
        return rmwin::PidAlive(pid); }
    inline void SpawnWorker(const std::string& moduleName, const std::string& dllPath, bool raw) {
        if (PrefetchDisabled()) return;
        std::vector<std::string> a = { rmwin::ExePath(), "__prefetch", moduleName, "--dll", dllPath }; if (raw) a.push_back("--raw");
        rmwin::SpawnDetached(a, /*idlePriority*/true); }
#else
    // POSIX: the worker is a detached (setsid) child running this same executable at the
    // lowest CPU priority, stdio on /dev/null. Liveness = the pid in worker.pid answers kill(pid, 0).
    inline bool WorkerRunning(const std::string& peId) {
        std::ifstream f(WorkerLock(peId)); long pid = 0; if (!(f >> pid) || pid <= 0) return false;
        return ::kill((pid_t)pid, 0) == 0 || errno == EPERM; }
    inline void SpawnWorker(const std::string& moduleName, const std::string& dllPath, bool raw) {
        if (PrefetchDisabled()) return;
        char self[4096]; ssize_t n = ::readlink("/proc/self/exe", self, sizeof self - 1); if (n <= 0) return; self[n] = 0;
        pid_t p = ::fork(); if (p < 0) return;
        if (p == 0) {                                   // child: detach, then exec the worker in a grandchild
            ::setsid(); pid_t g = ::fork(); if (g != 0) ::_exit(0);
            int dn = ::open("/dev/null", O_RDWR); if (dn >= 0) { dup2(dn, 0); dup2(dn, 1); dup2(dn, 2); if (dn > 2) ::close(dn); }
            (void)::nice(19);
            std::vector<std::string> a = { self, "__prefetch", moduleName, "--dll", dllPath }; if (raw) a.push_back("--raw");
            std::vector<char*> av; for (auto& x : a) av.push_back(const_cast<char*>(x.c_str())); av.push_back(nullptr);
            ::execv(self, av.data()); ::_exit(127); }
        int st = 0; ::waitpid(p, &st, 0); }           // reap the intermediate child; the worker is orphaned to init
#endif
}

#include "DecompFinish.h"
// --annotate: keep the emitter's per-line evidence comments (args/ret/arity/uninit notes).
static bool g_decompAnnotate = false;

// Resolve `reqRva` to its owning function (via .pdata) and decompile the whole owner to final pre-label
// text (Decompile + reconstruction passes + readability). Returns false if not code / decompile fails.
// Shared by `func` and the background prefetch worker so both produce identical cache entries.
static bool DecompileOwner(const std::string& pe, uint64_t base,
    const std::vector<uint8_t>& img, const std::vector<decpp::Sec>& secs, bool ppLoaded,
    uint32_t reqRva, bool raw, uint32_t& ownerRva, uint32_t& ownerEnd, std::string& out) {
    ownerRva = reqRva; ownerEnd = 0;
    if (ppLoaded && !decpp::isLikelyCode(secs, reqRva)) return false;
    uint32_t trueEnd = 0;
    if (ppLoaded) {
        uint32_t owS = 0, owE = 0;
        if (decpp::pdataBounds(img, secs, reqRva, owS, owE) && owE > owS) { ownerRva = owS; trueEnd = owE; }
        else { trueEnd = decpp::coalescePdataExtent(img, secs, reqRva);
            if (!trueEnd) { uint32_t nb = decpp::nextPdataBegin(img, secs, reqRva, 0xFFFFFFFFu); if (nb != 0xFFFFFFFFu && nb > reqRva) trueEnd = nb; } }
    }
    ownerEnd = trueEnd;
    uint32_t maxBytes = (trueEnd > ownerRva) ? (trueEnd - ownerRva) : 0;
    if (!NativeDecompile::Decompile(pe, ownerRva, maxBytes, pe, !raw, !raw, !raw, false, true, out)) return false;
    if (ppLoaded && !raw) {
        unsigned fnStart = 0, fnEnd = 0; std::string e2;
        if (NativeAnalyze::FindContainingFunction(pe, ownerRva, fnStart, fnEnd, e2) && fnEnd > fnStart) {
            if (trueEnd > fnEnd) fnEnd = trueEnd;
            decpp::postProcess(out, img, secs, base, fnStart, fnEnd, decpp::Opts{}); } }
    if (!raw) decpp::readability(out, true);
    return true;
}

// ---- callee arity (CalleeArity.h) over a file-image loaded with LoadPeImage ----
#include "CalleeArity.h"
struct ArityImage {
    const std::vector<uint8_t>* img = nullptr; const std::vector<decpp::Sec>* secs = nullptr; uint64_t base = 0;
    std::set<uint64_t> starts;    // primary (non-chained) .pdata begins, as VAs
    rmarity::Image view;
    void Init(const std::vector<uint8_t>& im, const std::vector<decpp::Sec>& sc, uint64_t b) {
        img = &im; secs = &sc; base = b;
        size_t pdOff = 0, nent = 0;
        if (decpp::pdataArray(im, sc, pdOff, nent))
            for (size_t i = 0; i < nent && pdOff + i * 12 + 12 <= im.size(); ++i) {
                uint32_t bg, uw; memcpy(&bg, &im[pdOff + i * 12], 4); memcpy(&uw, &im[pdOff + i * 12 + 8], 4);
                long long uo = decpp::rvaToOff(sc, uw);
                bool chained = uo >= 0 && (size_t)uo < im.size() && (((im[(size_t)uo] >> 3) & 0x1F) & 0x4);
                if (bg && !chained) starts.insert(b + bg);
            }
        view.id = img; view.fnStarts = &starts;
        view.read = [this](uint64_t va, uint8_t* buf, size_t n) -> bool {
            if (va < base) return false;
            long long o = decpp::rvaToOff(*secs, (uint32_t)(va - base));
            if (o < 0 || (size_t)o >= img->size()) return false;
            size_t k = std::min(n, img->size() - (size_t)o); memcpy(buf, img->data() + o, k);
            if (k < n) memset(buf + k, 0, n - k);
            return true; };
    }
};

// ---- compare: score our decompile against IDA / Ghidra references (see Compare.h) ----
#include "Compare.h"
// Engine hook for the IR decompiler (src/dc).
#include "dc/Bridge.h"
#include "types/Db.h"   // synthesise a this-struct types::Db for the default `func` field naming
#include <cctype>
static bool (*g_dcDecompileForCompare)(const std::string& pePath, uint32_t rva, std::string& out) = &dcbridge::DecompileForCompare;

namespace cmpdrv {
static std::string ToolsDir() {
    if (const char* e = getenv("REVERSEME_TOOLS_DIR"); e && *e) return e;
    std::vector<std::string> c = { rmstore::ExeDir() + "/../tools", rmstore::AnchorDir() + "/tools" };
    for (auto& d : c) { struct stat st{}; if (::stat((d + "/ref_ida.sh").c_str(), &st) == 0) return d; }
    return c[1];
}
static std::vector<std::string> RefDirs() {
    std::vector<std::string> v;
    if (const char* e = getenv("REVERSEME_REF_DIR"); e && *e) v.push_back(e);
    v.push_back(rmstore::SubDir("ref"));
    v.push_back(rmstore::AnchorDir() + "/.refcache");
    return v;
}
static std::string WriteRefDir() { auto v = RefDirs(); return v[0]; }
static std::string ShellQuote(const std::string& s) { std::string o = "'"; for (char c : s) { if (c == '\'') o += "'\\''"; else o += c; } return o + "'"; }

// Load refs for `tool`, producing missing ones via the exporter when allowed.
static void EnsureRefs(const std::string& tool, const std::string& pePath, const std::string& sha16,
                       const std::vector<uint32_t>& rvas, bool fetch, std::map<uint32_t, cmpx::Ref>& out) {
    // Earlier directories win (a stale copy further down the list never overrides).
    for (auto& d : RefDirs()) { std::map<uint32_t, cmpx::Ref> t; cmpx::LoadRefFile(d + "/" + sha16 + "." + tool + ".jsonl", t);
        for (auto& kv : t) out.emplace(kv.first, kv.second); }
    std::vector<uint32_t> miss; for (auto r : rvas) if (!out.count(r)) miss.push_back(r);
    if (miss.empty() || !fetch) return;
    std::string dir = WriteRefDir(); annot::EnsureDir(dir);
    std::string file = dir + "/" + sha16 + "." + tool + ".jsonl";
    std::string list; for (auto r : miss) { char b[16]; snprintf(b, sizeof b, "0x%X", r); if (!list.empty()) list += ","; list += b; }
    std::string listFile = dir + "/" + sha16 + "." + tool + ".pending";
    { std::ofstream lf(listFile); for (auto r : miss) { char b[16]; snprintf(b, sizeof b, "0x%X\n", r); lf << b; } }
    std::string cmd;
    if (tool == "ida") {
        std::string idb = pePath; struct stat st{}; if (::stat((pePath + ".i64").c_str(), &st) == 0) idb = pePath + ".i64";
        cmd = "bash " + ShellQuote(ToolsDir() + "/ref_ida.sh") + " --idb " + ShellQuote(idb) + " --out " + ShellQuote(file) + " --rva-file " + ShellQuote(listFile) + " --skip-existing";
    } else {
        cmd = "bash " + ShellQuote(ToolsDir() + "/ref_ghidra.sh") + " --exe " + ShellQuote(pePath) + " --out " + ShellQuote(file) + " --rva-file " + ShellQuote(listFile) + " --skip-existing";
    }
    fprintf(stderr, "[compare] %zu %s reference(s) missing; running: %s\n", miss.size(), tool.c_str(), cmd.c_str());
    int rc = system((cmd + " 1>&2").c_str());
    if (rc != 0) fprintf(stderr, "[compare] %s exporter exited %d\n", tool.c_str(), rc);
    std::remove(listFile.c_str());
    cmpx::LoadRefFile(file, out);
}

struct CorpusEntry { uint32_t rva; std::string cat; };
static std::vector<CorpusEntry> ReadCorpus(const std::string& path) {
    std::vector<CorpusEntry> v; std::ifstream f(path); std::string line;
    while (std::getline(f, line)) {
        size_t h = line.find('#'); std::string a = line.substr(0, h), cat;
        if (h != std::string::npos) { cat = line.substr(h + 1); cat.erase(0, cat.find_first_not_of(" \t")); while (!cat.empty() && isspace((unsigned char)cat.back())) cat.pop_back(); }
        a.erase(0, a.find_first_not_of(" \t")); while (!a.empty() && isspace((unsigned char)a.back())) a.pop_back();
        if (a.empty()) continue;
        cat = cat.substr(0, cat.find_first_of(" \t("));   // "tail_call must (object_create...)" -> "tail_call"
        v.push_back({ (uint32_t)strtoul(a.c_str(), nullptr, 16), cat.empty() ? "uncategorized" : cat });
    }
    return v;
}
} // namespace cmpdrv

#include "emit/EmitAll.h"
namespace types { class Db; }
namespace typescli { inline bool g_skipUserTypes = false;   // --no-user-types with --types: LoadDb attaches no user store
                     inline const types::Db* LoadDb(const std::string& module, const std::string& path, uint64_t base);
                     inline const types::Db* LoadUserDb(const std::string& module, const std::string& path); }   // types/CliHook.h
// `--types` anywhere in argv: load the module's type DB for the dc printer (docs/TYPES.md, DECOMPILER.md)
static bool WantTypes(int argc, char** argv) { for (int i = 2; i < argc; ++i) if (std::string(argv[i]) == "--types") return true; return false; }
static bool WantNoUserTypes(int argc, char** argv);
static bool UseTypes(const std::string& module, const std::string& path, uint64_t base) {
    const types::Db* db = typescli::LoadDb(module, path, base);
    if (!db) return false;
    dcbridge::SetTypes(db); return true;
}
// Without --types: the build's user-supplied types still print (`types <m> import/apply`, docs/TYPES.md);
// no user types = nothing changes. `--no-user-types` turns them off.
static bool WantNoUserTypes(int argc, char** argv) { for (int i = 2; i < argc; ++i) if (std::string(argv[i]) == "--no-user-types") return true; return false; }
static void UseUserTypes(const std::string& module, const std::string& path) {
    if (const types::Db* db = typescli::LoadUserDb(module, path)) dcbridge::SetTypes(db);
}
// `decompile-all <module> --out dir ...` / `emit <module> --out dir ...` (docs/EMIT.md): the CLI only
// resolves the module, the function list and the names; src/emit does the rest.
static bool SdkSelect(const std::string& mod, bool dropUnknown, std::string& residualFile, std::string& libsFile, std::string& err, const std::string& game = "");   // sdk/Select.h
static int RunEmitVerbs(int argc, char** argv, bool decompileAll) {
    std::vector<std::string> selArgs; bool wantRes = false, dropUnk = false; std::string gameKinds;   // --residual / --exclude-sdk [--drop-unknown]: see SdkSelect
    if (argc >= 3) { for (int i = 0; i < argc; ++i) { std::string s = argv[i];
            if (i >= 3 && (s == "--residual" || s == "--exclude-sdk")) { wantRes = true; continue; }
            if (i >= 3 && s == "--drop-unknown") { dropUnk = true; continue; }
            if (i >= 4 && argv[i - 1] == std::string("--game")) continue;
            if (i >= 3 && s == "--game" && i + 1 < argc) { gameKinds = argv[i + 1]; continue; }
            selArgs.push_back(s); }
        if (wantRes) { std::string rf, lf, err;
            if (!SdkSelect(ResolveModuleName(TrimCopy(argv[2])), dropUnk, rf, lf, err, gameKinds)) { std::cerr << "[ERROR] " << err << "\n"; return 2; }
            if (decompileAll) { selArgs.push_back("--exclude-list"); selArgs.push_back(lf); }
            else { selArgs.push_back("--bytes"); selArgs.push_back(lf); }
            static std::vector<char*> av; av.clear(); for (auto& s : selArgs) av.push_back(const_cast<char*>(s.c_str())); argv = av.data(); argc = (int)av.size(); } }
    if (argc < 3) { std::cerr << "usage: reverseme " << (decompileAll ? "decompile-all" : "emit") << " <module> --out <dir> ...   (docs/EMIT.md)\n"; return rmhelp::UsageHint((decompileAll ? "decompile-all" : "emit")); }
    emitall::Ctx c;
    c.module = ResolveModuleName(TrimCopy(argv[2]));
    std::string path;
    if (!FindModulePath(c.module, path, c.base)) { std::cerr << "[ERROR] couldn't find " << c.module << " on disk.\n"; return 2; }
    c.pe = WideToUtf8(path);
    typescli::g_skipUserTypes = WantNoUserTypes(argc, argv);
    bool typedTree = false;
    if (!decompileAll && !WantTypes(argc, argv) && !WantNoUserTypes(argc, argv)) {   // emit of a `decompile-all --types` folder: same types
        for (int i = 3; i + 1 < argc; ++i) if (std::string(argv[i]) == "--out" || std::string(argv[i]) == "-o") {
            std::ifstream mf(std::string(argv[i + 1]) + "/meta.json"); std::string mt((std::istreambuf_iterator<char>(mf)), {});
            typedTree = mt.find("\"types\":\"inferred") != std::string::npos;
            if (mt.find("\"types\":\"inferred-nouser\"") != std::string::npos) typescli::g_skipUserTypes = true; }   // the text was made without them
        if (typedTree) std::cerr << "[emit] the folder was decompiled with --types: using the type DB (pass --no-user-types to drop your types)\n";
    }
    if ((WantTypes(argc, argv) || typedTree) && !UseTypes(c.module, path, c.base)) return 2;
    if (!WantTypes(argc, argv) && !typedTree && !WantNoUserTypes(argc, argv)) UseUserTypes(c.module, path);
    for (int i = 3; i < argc; ++i) if (std::string(argv[i]) == "--propagate-types") {
        const rmnames::Provider& NP = rmnames::For(c.module, c.pe, c.base);
        dcbridge::NameFn fnName = [&NP](uint32_t rva) { return NP.nameOf(rva); };
        std::string prep; dcbridge::PropagateTypes(c.pe, fnName, annot::StoreRoot() + "/usertypes", annot::Sha256File(c.pe), false, prep);
        std::cerr << "[types] " << prep << "\n"; break; }
    NativeAnalyze::Report rep; std::string e;
    if (!NativeAnalyze::Analyze(c.pe, rep, e)) { std::cerr << "[ERROR] analyze failed: " << e << "\n"; return 3; }
    for (auto& f : rep.functions) c.functions.push_back({ (uint32_t)f.beginRva, (uint32_t)f.endRva });
    std::sort(c.functions.begin(), c.functions.end(), [](const emitall::FnExtent& a, const emitall::FnExtent& b) { return a.begin < b.begin; });
    c.functions.erase(std::unique(c.functions.begin(), c.functions.end(), [](const emitall::FnExtent& a, const emitall::FnExtent& b) { return a.begin == b.begin; }), c.functions.end());
    if (!decompileAll) {
        const rmnames::Provider& P = rmnames::For(c.module, c.pe, c.base);
        for (auto& kv : P.best) c.names[kv.first] = kv.second.name;
    }
    return decompileAll ? emitall::DecompileAll(c, argc, argv) : emitall::Emit(c, argc, argv);
}

// `--devirt=local|cha` (dc virtual-call resolution level, docs/release/DEVIRT.md): local = default, cha = closed-world techniques rewrite.
static bool ParseDevirtFlag(const std::string& a) {
    if (a.rfind("--devirt=", 0) != 0) return false;
    std::string v = a.substr(9);
    if (v == "local") dcbridge::SetDevirtLevel(1);
    else if (v == "cha") dcbridge::SetDevirtLevel(2);
    else { std::cerr << "[ERROR] --devirt=" << v << ": expected local or cha\n"; exit(2); }
    return true;
}
// Level cha needs the module facts (built once, cached next to the summaries): load or build them before anything is decompiled.
static void PrepareDevirt(const std::string& pe) {
    if (dcbridge::DevirtLevelNow() < 2) return;
    NativeAnalyze::Report rep; std::string e;
    if (!NativeAnalyze::Analyze(pe, rep, e)) return;
    std::vector<uint32_t> all; for (auto& f : rep.functions) all.push_back((uint32_t)f.beginRva);
    std::sort(all.begin(), all.end()); all.erase(std::unique(all.begin(), all.end()), all.end());
    std::string log; auto t0 = std::chrono::steady_clock::now();
    dcbridge::EnsureDevirtFacts(pe, all, 0, log);
    if (!log.empty()) fprintf(stderr, "[devirt] facts: %s (%.1f s)\n", log.c_str(), std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
}

static int RunCompare(int argc, char** argv) {
    std::string refSel = "both", engineSel = "dc", show, corpusFile, sizeRange;
    bool json = false, sbs = false, corpus = false, perFn = false, fetch = true, legacyNoCache = false;
    int sample = 0, worst = 0, width = 70, jobs = 1; uint64_t seed = 1; bool arityCheck = false;
    bool semantic = false; int semSeeds = 8;
    std::vector<std::string> pos;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&]() -> std::string { return i + 1 < argc ? std::string(argv[++i]) : std::string(); };
        if (a == "--ref") refSel = next();
        else if (a == "--engine") engineSel = next();
        else if (a == "--json") json = true;
        else if (a == "--side-by-side" || a == "--sbs") sbs = true;
        else if (a == "--show") show = next();
        else if (a == "--width") width = atoi(next().c_str());
        else if (a == "--corpus") { corpus = true; if (i + 1 < argc && argv[i + 1][0] != '-') corpusFile = next(); }
        else if (a == "--sample") { corpus = true; sample = atoi(next().c_str()); }
        else if (a == "--seed") seed = strtoull(next().c_str(), nullptr, 0);
        else if (a == "--size-range") sizeRange = next();
        else if (a == "--per-fn") perFn = true;
        else if (a == "--worst") worst = atoi(next().c_str());
        else if (a == "--no-fetch") fetch = false;
        else if (a == "--jobs" || a == "-j") jobs = std::max(1, atoi(next().c_str()));
        else if (a == "--arity-check") arityCheck = true;
        else if (a == "--semantic") semantic = true;                               // dc semantic gate (dc/Sem.h)
        else if (a == "--collapse-inlines") dc::SetCollapseInlines(true);
        else if (ParseDevirtFlag(a)) {}
        else if (a == "--seeds") semSeeds = atoi(next().c_str());
        else if (a == "--annotate" || a == "--verbose") g_decompAnnotate = true;
        else if (a == "--types") {}   // WantTypes: the dc engine prints with the type DB
        else pos.push_back(a);
    }
    if (pos.empty()) {
        std::cerr << "usage: reverseme compare <module>[+rva] [rva...] [--ref ida|ghidra|both] [--engine legacy|dc|both]\n"
                     "                       [--side-by-side] [--show ours|ida|ghidra|all] [--json]\n"
                     "       reverseme compare <module> --corpus [file] | --sample N [--seed S] [--size-range a-b]\n"
                     "                       [--per-fn] [--worst N] [--no-fetch] [--jobs N] [--json]\n"
                     "       reverseme compare <module> --corpus | <rva>... --semantic [--seeds N] [--jobs N]   (dc vs machine code)\n";
        return rmhelp::UsageHint("compare");
    }
    std::string moduleName; std::vector<uint32_t> targets; std::vector<std::string> targetToks;
    { std::string first = pos[0]; size_t plus = first.find('+');
      if (plus != std::string::npos) { moduleName = ResolveModuleName(TrimCopy(first.substr(0, plus))); targetToks.push_back(TrimCopy(first.substr(plus + 1))); }
      else moduleName = ResolveModuleName(first);
      for (size_t i = 1; i < pos.size(); ++i) targetToks.push_back(TrimCopy(pos[i])); }
    std::string path; uint64_t base = 0;
    if (!FindModulePath(moduleName, path, base)) { std::cerr << "[ERROR] couldn't find " << moduleName << " on disk.\n"; return 2; }
    // Targets take every form `func` takes (RVA, VA, name, sub_<VA>, name+0x10). A 0x number
    // is read directly (VA when >= the image base), so the names store is only loaded for names.
    for (auto& tok : targetToks) {
        uint64_t v = 0;
        if (tok.size() > 2 && tok[0] == '0' && (tok[1] == 'x' || tok[1] == 'X') && ParseHex64(NormaliseHex(tok), v)) {
            targets.push_back(rmnames::VaToRva(v, base)); continue; }
        uint32_t r = 0; if (!ResolveFnArg(moduleName, path, base, tok, r)) return 1;
        targets.push_back(r);
    }
    std::string pe = WideToUtf8(path);
    typescli::g_skipUserTypes = WantNoUserTypes(argc, argv);
    if (WantTypes(argc, argv) && !semantic && !UseTypes(moduleName, path, base)) return 2;
    std::string sha16 = annot::Sha256File(pe).substr(0, 16);

    std::vector<uint8_t> img; std::vector<ExSec> rawSecs; std::vector<decpp::Sec> secs;
    bool ppLoaded = LoadPeImage(path, img, rawSecs);
    if (ppLoaded) for (auto& s : rawSecs) secs.push_back({ s.va, 0u, s.rp, s.rs, s.ch });

    std::map<uint32_t, std::string> cat;
    if (corpus) {
        if (sample > 0) {
            // seeded sample over .pdata primary functions (optionally size-bounded)
            uint32_t lo = 0, hi = 0xFFFFFFFFu;
            if (!sizeRange.empty()) { size_t d = sizeRange.find('-'); lo = (uint32_t)strtoul(sizeRange.c_str(), nullptr, 0); if (d != std::string::npos) hi = (uint32_t)strtoul(sizeRange.c_str() + d + 1, nullptr, 0); }
            NativeAnalyze::Report rep; std::string e;
            std::vector<uint32_t> pool;
            if (NativeAnalyze::Analyze(pe, rep, e)) for (auto& f : rep.functions) { uint32_t sz = f.endRva - f.beginRva; if (sz >= lo && sz <= hi) pool.push_back(f.beginRva); }
            std::sort(pool.begin(), pool.end()); pool.erase(std::unique(pool.begin(), pool.end()), pool.end());
            std::mt19937_64 rng(seed); std::shuffle(pool.begin(), pool.end(), rng);
            for (int i = 0; i < sample && i < (int)pool.size(); ++i) { targets.push_back(pool[i]); cat[pool[i]] = "sample"; }
        } else {
            if (corpusFile.empty()) {
                std::string stem = moduleName; size_t dot = stem.rfind('.'); if (dot != std::string::npos) stem = stem.substr(0, dot);
                corpusFile = cmpdrv::ToolsDir() + "/corpus/" + stem + ".txt";
            }
            auto v = cmpdrv::ReadCorpus(corpusFile);
            if (v.empty()) { std::cerr << "[ERROR] empty or missing corpus " << corpusFile << "\n"; return 2; }
            for (auto& e : v) { targets.push_back(e.rva); cat[e.rva] = e.cat; }
        }
    }
    if (targets.empty()) { std::cerr << "[ERROR] no functions to compare\n"; return 1; }
    PrepareDevirt(pe);
    if (semantic) return dcbridge::SemCorpus(pe, targets, semSeeds, jobs, g_decompAnnotate);

    std::vector<std::string> tools;
    if (refSel == "ida" || refSel == "both") tools.push_back("ida");
    if (refSel == "ghidra" || refSel == "both") tools.push_back("ghidra");
    std::vector<std::string> engines;
    if (engineSel == "legacy" || engineSel == "both") engines.push_back("legacy");
    if (engineSel == "dc" || engineSel == "both") engines.push_back("dc");
    // Calibration: score one reference tool's text as if it were ours (`--engine ida` / `--engine ghidra`).
    if (engineSel == "ida" || engineSel == "ghidra") engines.push_back(engineSel);
    if (std::find(engines.begin(), engines.end(), "dc") != engines.end() && !g_dcDecompileForCompare) {
        std::cerr << "[ERROR] --engine dc: the IR engine is not linked into this build\n"; return 2; }

    std::map<std::string, std::map<uint32_t, cmpx::Ref>> refs;
    for (auto& t : tools) cmpdrv::EnsureRefs(t, pe, sha16, targets, fetch, refs[t]);

    // --arity-check (dev): how well CalleeArity's own-code parameter recovery matches the
    // reference's signature arity and its per-call-site argument counts.
    if (arityCheck) {
        ArityImage AI; AI.Init(img, secs, base);
        for (auto& t : tools) {
            int sigN = 0, sigOk = 0, siteN = 0, siteOk = 0, siteNoSum = 0, retN = 0, retOk = 0;
            for (uint32_t rva : targets) {
                auto it = refs[t].find(rva); if (it == refs[t].end() || !it->second.ok) continue;
                auto S = rmarity::Analyze(AI.view, base + rva);
                if (S.ok) { ++retN; int rk = cmpx::RetKind(it->second.retType); if (rk == S.ret) ++retOk;
                    else if (perFn) printf("ret  0x%X ours %d %s %d (%s)\n", rva, S.ret, t.c_str(), rk, it->second.retType.c_str()); }
                if (it->second.nparams >= 0) { ++sigN; if (S.nargs == it->second.nparams) ++sigOk;
                    else if (perFn) printf("sig  0x%X ours %d %s %d%s\n", rva, S.nargs, t.c_str(), it->second.nparams, S.partial ? " (partial)" : ""); }
                for (auto& c : it->second.calls) {
                    if (c.target < 0 || c.nargs < 0) continue;
                    auto C = rmarity::Analyze(AI.view, base + (uint64_t)c.target);
                    if (!C.ok) { ++siteNoSum; continue; }
                    ++siteN; if (C.nargs == c.nargs) ++siteOk;
                    else if (perFn) printf("site 0x%X -> 0x%llX ours %d %s %d\n", c.site, (unsigned long long)c.target, C.nargs, t.c_str(), c.nargs);
                }
            }
            printf("%s: signature arity %d/%d (%.1f%%), call-site arity %d/%d (%.1f%%), %d sites without a summary, return kind %d/%d (%.1f%%)\n", t.c_str(),
                   sigOk, sigN, sigN ? 100.0 * sigOk / sigN : 0.0, siteOk, siteN, siteN ? 100.0 * siteOk / siteN : 0.0, siteNoSum,
                   retOk, retN, retN ? 100.0 * retOk / retN : 0.0);
        }
        return 0;
    }

    auto decompileOurs = [&](const std::string& eng, uint32_t rva, std::string& out) -> bool {
        out.clear();
        if (eng == "dc") return g_dcDecompileForCompare(pe, rva, out);
        if (eng == "ida" || eng == "ghidra") {
            std::map<uint32_t, cmpx::Ref> r; cmpdrv::EnsureRefs(eng, pe, sha16, { rva }, false, r);
            auto it = r.find(rva); if (it == r.end()) return false; out = it->second.code; return true; }
        uint32_t owner = 0, ownerEnd = 0;
        try { bool ok = DecompileOwner(pe, base, img, secs, ppLoaded, rva, false, owner, ownerEnd, out);
              if (ok) decfin::Finish(out, g_decompAnnotate); return ok; } catch (...) { return false; }
    };

    // --jobs N: decompile the legacy side in N forked workers up front (the legacy engine keeps
    // process-global state, so processes, not threads). Each worker writes its share to a temp file
    // as <rva> <ok> <len>\n<bytes>; scoring below then reads the precomputed text.
    std::map<uint32_t, std::pair<bool, std::string>> pre;
#ifndef _WIN32
    if (jobs > 1 && targets.size() > 1 && std::find(engines.begin(), engines.end(), "legacy") != engines.end()) {
        std::vector<std::string> files; std::vector<pid_t> kids;
        char tmpl[] = "/tmp/rmcmpXXXXXX"; std::string tdir = mkdtemp(tmpl) ? tmpl : "/tmp";
        for (int j = 0; j < jobs; ++j) {
            std::string f = tdir + "/w" + std::to_string(j); files.push_back(f);
            pid_t p = fork();
            if (p == 0) {
                FILE* o = fopen(f.c_str(), "wb");
                for (size_t k = (size_t)j; k < targets.size(); k += (size_t)jobs) {
                    std::string out; bool ok = decompileOurs("legacy", targets[k], out);
                    fprintf(o, "%X %d %zu\n", targets[k], ok ? 1 : 0, out.size()); fwrite(out.data(), 1, out.size(), o);
                }
                fclose(o); fflush(nullptr); _exit(0);
            }
            if (p > 0) kids.push_back(p);
        }
        for (pid_t p : kids) { int st = 0; waitpid(p, &st, 0); }
        for (auto& f : files) {
            FILE* i = fopen(f.c_str(), "rb"); if (!i) continue;
            unsigned r; int ok; size_t n;
            while (fscanf(i, "%X %d %zu", &r, &ok, &n) == 3) {
                fgetc(i); std::string t(n, '\0'); if (n && fread(&t[0], 1, n, i) != n) break;
                pre[r] = { ok != 0, std::move(t) };
            }
            fclose(i); std::remove(f.c_str());
        }
        ::rmdir(tdir.c_str());
    }
#else
    (void)jobs;
#endif

    // dc: settle the callee summaries of the whole list first, across workers (a call-graph level at a time), instead of one callee chain at a time
    if (targets.size() >= 24 && std::find(engines.begin(), engines.end(), "dc") != engines.end() && !getenv("REVERSEME_DC_NOCACHE")) {
        unsigned hw = std::thread::hardware_concurrency();
        dcbridge::WarmSummaries(pe, std::vector<uint32_t>(targets.begin(), targets.end()), jobs > 1 ? jobs : (int)std::max(2u, std::min(12u, hw / 2)), false);
    }
    // per-engine x per-tool aggregates (overall + per category)
    std::map<std::string, cmpx::Agg> agg;                       // key engine|tool
    std::map<std::string, std::map<std::string, cmpx::Agg>> aggCat;
    rmjson::Array perFnJson;
    std::vector<std::tuple<double, uint32_t, std::string>> scored;   // composite, rva, key
    bool single = !corpus;
    size_t done = 0;
    for (uint32_t rva : targets) {
        ++done;
        if (corpus && !json && (done % 25 == 0)) { fprintf(stderr, "[compare] %zu/%zu\n", done, targets.size()); }
        std::map<std::string, std::string> ourText; std::map<std::string, double> ms;
        for (auto& eng : engines) {
            auto t0 = std::chrono::steady_clock::now();
            std::string out; bool ok;
            auto pit = eng == "legacy" ? pre.find(rva) : pre.end();
            if (pit != pre.end()) { ok = pit->second.first; out = pit->second.second; }
            else ok = decompileOurs(eng, rva, out);
            ms[eng] = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
            ourText[eng] = ok ? out : ("// decompile FAILED\n" + out);
        }
        rmjson::Object fj; char rb[16]; snprintf(rb, sizeof rb, "0x%X", rva); fj["rva"] = std::string(rb);
        if (cat.count(rva)) fj["category"] = cat[rva];
        for (auto& eng : engines) {
            for (auto& t : tools) {
                auto it = refs[t].find(rva);
                if (it == refs[t].end() || !it->second.ok) continue;
                cmpx::Features f = cmpx::ExtractFeatures(ourText[eng], it->second.names, base);
                cmpx::Score s = cmpx::ScoreAgainst(f, it->second, base);
                std::string key = eng + " vs " + t;
                agg[key].add(s); if (cat.count(rva)) aggCat[cat[rva]][key].add(s);
                scored.emplace_back(s.composite, rva, key);
                rmjson::Object sj;
                sj["composite"] = s.composite; sj["callee_recall"] = s.calleeRecall; sj["callee_precision"] = s.calleePrecision;
                sj["arg_agree"] = s.argAgree; sj["string_recall"] = s.strRecall; sj["const_recall"] = s.constRecall;
                sj["param_ok"] = s.paramOk; sj["ret_ok"] = s.retOk; sj["gotos"] = s.gotos; sj["ref_gotos"] = s.refGotos;
                sj["junk"] = s.junk; sj["comments"] = s.comments; sj["line_ratio"] = s.lineRatio; sj["ms"] = ms[eng];
                fj[key] = sj;
                if (single && !json) {
                    printf("// %s+0x%X  %-18s composite %5.1f | callees R %.2f P %.2f | args %.2f (%d) | str %.2f | const %.2f | params %s | ret %s | goto %d (ref %d) | junk %d | lines x%.2f\n",
                           moduleName.c_str(), rva, key.c_str(), s.composite, s.calleeRecall, s.calleePrecision, s.argAgree, s.nArgChecked,
                           s.strRecall, s.constRecall, s.paramOk ? "ok" : "DIFF", s.retOk ? "ok" : "DIFF", s.gotos, s.refGotos, s.junk, s.lineRatio);
                }
            }
        }
        if (single && !json) {
            std::vector<std::pair<std::string, std::string>> panes;
            auto want = [&](const std::string& w) { return show.empty() || show == "all" || show == w || (w.rfind("ours", 0) == 0 && show == "ours"); };
            for (auto& eng : engines) if (want("ours")) panes.push_back({ "ReverseMe (" + eng + ")", ourText[eng] });
            for (auto& t : tools) if (want(t)) { auto it = refs[t].find(rva); panes.push_back({ t, it == refs[t].end() ? std::string("// (no reference)") : it->second.code }); }
            if (sbs) cmpx::SideBySide(panes, width);
            else for (auto& p : panes) printf("\n===== %s =====\n%s\n", p.first.c_str(), p.second.c_str());
        }
        if (json && (single || perFn)) {
            if (single) { for (auto& eng : engines) fj["ours_" + eng] = ourText[eng];
                          for (auto& t : tools) { auto it = refs[t].find(rva); if (it != refs[t].end()) fj[t] = it->second.code; } }
            perFnJson.push_back(fj);
        }
    }
    if (json) {
        rmjson::Object root; root["module"] = moduleName; root["sha16"] = sha16;
        rmjson::Object o; for (auto& kv : agg) o[kv.first] = kv.second.json(); root["overall"] = o;
        if (corpus) { rmjson::Object c; for (auto& kv : aggCat) { rmjson::Object k; for (auto& kv2 : kv.second) k[kv2.first] = kv2.second.json(); c[kv.first] = k; } root["by_category"] = c; }
        if (!perFnJson.empty()) root["functions"] = perFnJson;
        printf("%s\n", rmjson::Dump(rmjson::Value(root)).c_str());
        return 0;
    }
    if (corpus) {
        printf("compare %s (sha %s): %zu function(s)\n\n", moduleName.c_str(), sha16.c_str(), targets.size());
        std::vector<std::pair<std::string, cmpx::Agg>> cols(agg.begin(), agg.end());
        cmpx::PrintAggTable(cols);
        printf("\ncomposite by category:\n");
        printf("%-18s", "category"); for (auto& c : cols) printf(" | %-20s", c.first.c_str()); printf("\n");
        for (auto& kv : aggCat) { printf("%-18s", kv.first.c_str());
            for (auto& c : cols) { auto it = kv.second.find(c.first); if (it == kv.second.end()) { printf(" | %-20s", "-"); continue; }
                char b[48]; snprintf(b, sizeof b, "%5.1f (n=%d)", it->second.composite / std::max(1, it->second.n), it->second.n); printf(" | %-20s", b); }
            printf("\n"); }
        if (worst > 0) {
            std::sort(scored.begin(), scored.end());
            printf("\nworst %d:\n", worst);
            for (int i = 0; i < worst && i < (int)scored.size(); ++i)
                printf("  0x%-9X %5.1f  %-18s %s\n", std::get<1>(scored[i]), std::get<0>(scored[i]), std::get<2>(scored[i]).c_str(), cat.count(std::get<1>(scored[i])) ? cat[std::get<1>(scored[i])].c_str() : "");
        }
    }
    return 0;
}

// Collect a function's callees + caller-owners (the "surrounding context" to prefetch). Bounded.
static void CollectNeighbors(const std::string& pe, uint32_t rva, uint32_t endRva,
    const std::vector<uint8_t>& img, const std::vector<decpp::Sec>& secs, std::vector<uint32_t>& out) {
    std::string err;
    std::vector<NativeAnalyze::CalleeSite> cs;
    if (NativeAnalyze::FindDirectCalleesOf(pe, rva, endRva > rva ? endRva : rva + 0x4000, cs, err))
        for (auto& c : cs) out.push_back(c.calleeRva);
    std::vector<unsigned> refs;
    if (NativeAnalyze::FindXrefsTo(pe, rva, refs, err)) {
        std::set<uint32_t> seen; size_t done = 0;
        for (unsigned r : refs) { if (done++ >= 2000) break; uint32_t s = 0, e = 0;
            if (decpp::pdataBounds(img, secs, r, s, e) && e > s && seen.insert(s).second) out.push_back(s); } }
}

// ---- native `func`: decompile a function fully in-process (NO Ghidra bridge) ----
// Resolves <module>+<rva> | <module> <addr|name>... to disk path + image base (same as explain),
// then calls the in-process NativeDecompile::Decompile with noBridge=true. Name targets are resolved
// against the analyzed function table + the project labels.
// Re-walk a printed RAW listing and assert the TILING property: consecutive
// instruction offsets plus their byte-counts must exactly cover the region, with
// no gap and no overlap. This is an INDEPENDENT check of the emitter's own inline
// `// !! GAP` markers — it parses the text the user actually sees, so a regression
// that silently drops an instruction from the listing cannot hide.
// Listing lines look like:  "  +0x0B45  75 0c                   jne 0x18055d273"
static int VerifyListingTiling(const std::string& text, const std::string& what) {
    struct Row { uint64_t off; int len; };
    std::vector<Row> rows;
    // The emitter tags gaps it believes are alignment padding. --verify re-derives the
    // tiling independently, but honours that classification so benign inter-block NOP
    // fill doesn't set a failure exit code while a real dropped instruction does.
    std::set<uint64_t> padGaps;
    std::istringstream in(text); std::string ln;
    while (std::getline(in, ln)) {
        if (ln.find("!! GAP") != std::string::npos) {
            if (ln.find("alignment padding") != std::string::npos) {
                size_t at = ln.find("at +0x");
                if (at != std::string::npos)
                    padGaps.insert(strtoull(ln.c_str() + at + 6, nullptr, 16));
            }
            continue;
        }
        size_t p = ln.find("+0x");
        if (p == std::string::npos || p > 4) continue;          // must be the leading offset column
        size_t q = p + 3, hexEnd = q;
        while (hexEnd < ln.size() && isxdigit((unsigned char)ln[hexEnd])) hexEnd++;
        if (hexEnd == q) continue;
        uint64_t off = strtoull(ln.substr(q, hexEnd - q).c_str(), nullptr, 16);
        // Byte column: space-separated hex byte pairs, ended by ".." (truncated) or the mnemonic.
        int len = 0; size_t i = hexEnd;
        while (i + 1 < ln.size()) {
            while (i < ln.size() && ln[i] == ' ') i++;
            if (i + 1 >= ln.size()) break;
            if (ln.compare(i, 2, "..") == 0) { len = -1; break; }
            if (!isxdigit((unsigned char)ln[i]) || !isxdigit((unsigned char)ln[i + 1])) break;
            if (i + 2 < ln.size() && ln[i + 2] != ' ') break;   // an operand, not a byte column entry
            len++; i += 2;
        }
        if (len == 0) continue;
        rows.push_back({ off, len });
    }
    if (rows.empty()) {
        printf("// verify %s: no byte-annotated instruction lines found (--verify implies --raw)\n", what.c_str());
        return 0;
    }
    std::sort(rows.begin(), rows.end(), [](const Row& a, const Row& b) { return a.off < b.off; });
    int problems = 0; bool truncated = false;
    for (size_t k = 0; k + 1 < rows.size(); ++k) {
        if (rows[k].len < 0) { truncated = true; continue; }    // >7-byte insn: exact length not in the text
        uint64_t end = rows[k].off + (uint64_t)rows[k].len, nxt = rows[k + 1].off;
        if (nxt > end) {
            bool pad = padGaps.count(end) > 0;
            printf("// !! VERIFY GAP     %llu byte(s) at +0x%llX (after +0x%llX, before +0x%llX)\n",
                   (unsigned long long)(nxt - end), (unsigned long long)end,
                   (unsigned long long)rows[k].off, (unsigned long long)nxt);
            if (pad) printf("//    ^ emitter classified this as alignment padding (not a dropped instruction)\n");
            else problems++;
        } else if (nxt < end) {
            printf("// !! VERIFY OVERLAP %llu byte(s) at +0x%llX (after +0x%llX, before +0x%llX)\n",
                   (unsigned long long)(end - nxt), (unsigned long long)nxt,
                   (unsigned long long)rows[k].off, (unsigned long long)nxt);
            problems++;
        }
    }
    printf("// verify %s: %zu instruction(s), +0x%llX..+0x%llX, %d tiling problem(s)%s\n",
           what.c_str(), rows.size(), (unsigned long long)rows.front().off,
           (unsigned long long)(rows.back().off + (rows.back().len > 0 ? rows.back().len : 0)),
           problems, truncated ? "  (>7-byte insns not length-checkable from text)" : "");
    return problems ? 6 : 0;
}

// against the analyzed function table + the project labels.
// `--verify` re-walks the emitted listing and reports any gap/overlap in the byte tiling.

// ---- ISSUE D: print only a sub-range of an already-decoded RAW listing ----
// The whole owning function is decoded first (so register naming, labels and
// jump-table recovery keep the function's full context); this filter then
// prints only the instruction lines inside the requested window.
// `fromOff`/`toOff` are function-relative byte offsets (inclusive).
// `interp` is a pre-rendered "what each flag was read as" block; fnRva/imgBase let the
// banner quote every bound in all three address spaces at once. Two agents mis-quoted
// addresses out of this listing because --from/--to accept an ABSOLUTE rva while the
// printed offset column is FUNCTION-RELATIVE, and nothing on screen said so.
static std::string FilterListingRange(const std::string& text,
                                      bool haveFrom, uint64_t fromOff,
                                      bool haveTo,   uint64_t toOff,
                                      bool haveAround, uint64_t aroundOff,
                                      int ctx,
                                      const std::string& interp,
                                      uint64_t fnRva, uint64_t imgBase) {
    std::vector<std::string> lines;
    { std::istringstream in(text); std::string ln;
      while (std::getline(in, ln)) { if (!ln.empty() && ln.back() == '\r') ln.pop_back(); lines.push_back(ln); } }
    size_t bodyStart = 0;
    for (size_t i = 0; i < lines.size(); i++)
        if (!lines[i].empty() && lines[i].back() == '{') { bodyStart = i + 1; break; }
    // "  +0xNNNN  <bytes>  <mnemonic>" — the leading offset column.
    auto insnOffOf = [](const std::string& ln, uint64_t& off) -> bool {
        size_t p = ln.find("+0x");
        if (p == std::string::npos || p > 4) return false;
        size_t q = p + 3, e = q;
        while (e < ln.size() && isxdigit((unsigned char)ln[e])) e++;
        if (e == q) return false;
        off = strtoull(ln.substr(q, e - q).c_str(), nullptr, 16);
        return true;
    };
    std::vector<std::pair<size_t, uint64_t>> insns;
    for (size_t i = bodyStart; i < lines.size(); i++) {
        uint64_t o = 0;
        if (insnOffOf(lines[i], o)) insns.push_back({ i, o });
    }
    if (insns.empty()) return text;
    if (haveAround) {
        size_t best = 0;
        for (size_t k = 0; k < insns.size(); k++) if (insns[k].second <= aroundOff) best = k;
        size_t lo = (best > (size_t)ctx) ? best - (size_t)ctx : 0;
        // NOTE: windows.h defines a `min` macro here, so spell the clamp out.
        size_t hi = best + (size_t)ctx;
        if (hi > insns.size() - 1) hi = insns.size() - 1;
        fromOff = insns[lo].second; haveFrom = true;
        toOff   = insns[hi].second; haveTo   = true;   // inclusive
    }
    std::ostringstream out;
    for (size_t i = 0; i < bodyStart; i++) out << lines[i] << "\n";
    auto trip = [&](uint64_t rel) {
        char b[96];
        snprintf(b, sizeof b, "+0x%llX (rva 0x%llX, VA 0x%llX)",
                 (unsigned long long)rel, (unsigned long long)(fnRva + rel),
                 (unsigned long long)(imgBase + fnRva + rel));
        return std::string(b); };
    out << "//   [sub-range listing]";
    if (haveFrom) out << " from " << trip(fromOff);
    if (haveTo)   out << " to "   << trip(toOff);
    out << "   (whole function decoded for context)\n";
    if (!interp.empty()) out << interp;
    { char b[192];
      snprintf(b, sizeof b,
               "//   NOTE: the +0x column below is FUNCTION-RELATIVE. Function base = rva 0x%llX = VA 0x%llX;\n"
               "//         add that to any +0x offset to get the rva / VA you can quote elsewhere.\n",
               (unsigned long long)fnRva, (unsigned long long)(imgBase + fnRva));
      out << b; }
    size_t shown = 0;
    for (size_t i = bodyStart; i < lines.size(); i++) {
        uint64_t o = 0;
        if (!insnOffOf(lines[i], o)) continue;      // drop out-of-range labels/decorations
        if (haveFrom && o < fromOff) continue;
        if (haveTo   && o > toOff)   continue;
        out << lines[i] << "\n"; shown++;
    }
    if (!shown) out << "//   (no instructions in the requested range)\n";
    out << "}\n";
    return out.str();
}
// `func <module> <fn>... --engine dc [--ir] [--verify] [--no-project] [--dll path]`: the IR decompiler.
static std::string ClassHeaderFor(const std::string& moduleName, const std::string& pe, uint64_t base, uint32_t rva, int mode);   // cls/Verb.h
static bool ImageIsPowerPc(const std::string& pe) {   // PE machine 0x1F2 (IMAGE_FILE_MACHINE_POWERPCBE / Xbox 360)
    std::ifstream f(std::filesystem::path(pe), std::ios::binary); uint8_t h[0x200] = {};
    if (!f.read((char*)h, sizeof h) && f.gcount() < 0x40) return false;
    uint32_t e; memcpy(&e, h + 0x3C, 4);
    return e + 6 <= sizeof h && h[0] == 'M' && h[1] == 'Z' && memcmp(h + e, "PE\0\0", 4) == 0 && (h[e + 4] | h[e + 5] << 8) == 0x1F2;
}
// Field-name synthesis for the default `func` path (no --types). Builds a throwaway types::Db that
// types param0 as a struct whose fields are the [this+off] accesses this function makes, so the C
// printer renders `a1->field_10` instead of `*(_QWORD *)(a1 + 0x10)` / `a1[2]`. Named after the
// inferred class when one owns the function. This beats IDA's "define the struct and apply it by
// hand" by doing it automatically from the inferred class model + a per-function access scan.
static std::string SanitizeIdent(const std::string& s) {
    std::string r; for (char c : s) r += (std::isalnum((unsigned char)c) || c == '_') ? c : '_';
    if (r.empty()) r = "this_struct";
    if (std::isdigit((unsigned char)r[0])) r = "c_" + r;
    return r;
}
// Returns true and fills `db` when param0 is a struct pointer with named fields; `db` must then
// outlive the decompile. clsName = owning class; when empty the struct is named `<fnDisplay>_this`
// (an anonymous per-function `this` struct). Only FIXED-offset [rcx+disp] accesses form fields --
// RecoverStructAt ignores indexed accesses, so string/array pointers never get a spurious struct.
static bool BuildThisStructDb(const std::string& pe, const std::string& moduleName, uint64_t base, uint32_t rva,
                              const std::string& clsName, const std::string& fnDisplay, types::Db& db) {
    std::vector<dcbridge::ParamShape> ps;
    if (!dcbridge::ParamShapes(pe, rva, ps) || ps.empty()) return false;
    if (ps[0].ptr == 0 || ps[0].isFloat || ps[0].size != 8) return false;   // param0 is not an 8-byte pointer
    unsigned fs = 0, fe = 0; std::string e;
    if (!NativeAnalyze::FindContainingFunction(pe, rva, fs, fe, e) || fe <= rva) return false;
    if (fs != rva) return false;   // only the function entry owns the `this` layout
    std::vector<NativeAnalyze::FieldAccess> fa;
    if (!NativeAnalyze::RecoverStructAt(pe, fs, fe, 0 /* rcx / this */, fa, e) || fa.empty()) return false;
    std::string nm = clsName;
    if (nm.empty()) { std::string fd = fnDisplay;
        if (fd.empty()) { char b[32]; snprintf(b, sizeof b, "sub_%llX", (unsigned long long)(base + rva)); fd = b; }
        nm = fd + "_this"; }
    types::Type T; T.id = 0; T.origin = "inferred"; T.seed = clsName;
    T.name = SanitizeIdent(nm);
    uint32_t end = 0;
    for (const auto& f : fa) {
        uint8_t sz = (uint8_t)f.maxSize;
        if (sz != 1 && sz != 2 && sz != 4 && sz != 8) continue;   // clean scalar widths only
        types::Field fld; fld.off = (int32_t)f.displacement; fld.size = sz; fld.kind = types::K_INT; fld.count = 1;
        fld.reads = f.readCount; fld.writes = f.writeCount;
        T.fields.push_back(fld);
        end = std::max(end, (uint32_t)f.displacement + sz);
    }
    if (T.fields.empty()) return false;
    std::sort(T.fields.begin(), T.fields.end(), [](const types::Field& a, const types::Field& b) { return a.off < b.off; });
    T.size = end;
    db.types_.push_back(std::move(T));
    db.byName_[db.types_[0].name] = 0;
    types::Signature s; s.rva = rva; s.params.resize(ps.size());   // arity MUST match dc's (EmitTypes typedParam)
    for (size_t i = 0; i < ps.size(); ++i) { types::ValType v; v.kind = ps[i].isFloat ? types::K_FLOAT : types::K_INT; v.size = ps[i].size; s.params[i] = v; }
    { types::ValType v; v.kind = types::K_PTR; v.size = 8; v.pointee = 0; v.delta = 0; s.params[0] = v; }
    db.sigs_.push_back(s); db.sigIdx_[rva] = 0;
    db.buildDecl();
    return true;
}

// Shared field-named decompile: the same synthesised this-struct `func` attaches, so `explain --full`
// and `func` render identical C (class-typed param0, `a1->field_10`). Builds the DB only when a class
// owns the function and no --types/user DB is loaded; restores the previous types DB afterward.
static bool DecompileFieldNamed(const std::string& moduleName, const std::string& pe, uint64_t base, uint32_t rva, bool classAware, std::string& out, std::string& err) {
    dcbridge::PreWarm(pe, rva);
    types::Db synthDb; bool haveSynth = false; const types::Db* saved = dcbridge::Types();
    if (classAware && !dcbridge::Types()) {
        std::string cls = ClassNameFor(moduleName, pe, base, rva);
        std::string disp = rmnames::For(moduleName, pe, base).nameOf(rva);
        if (!cls.empty() && BuildThisStructDb(pe, moduleName, base, rva, cls, disp, synthDb)) { dcbridge::SetTypes(&synthDb); haveSynth = true; }
    }
    const rmnames::Provider& names = rmnames::For(moduleName, pe, base);
    dcbridge::NameFn fnName = [&names](uint32_t r) { return names.nameOf(r); };
    bool ok = dcbridge::Decompile(pe, rva, false, fnName, fnName, out, err);
    if (haveSynth) dcbridge::SetTypes(saved);
    return ok;
}

// The FULL default-mode dc display text for one function — the template/class headers plus the
// field-named body — exactly what `RunFuncDc` prints for a plain `func <m> <fn>`. The foreground and
// the background prefetch worker both build the cached entry through this, so a cache hit reproduces
// the on-screen text byte-for-byte. Only valid for the canonical default mode (no --ir/--compilable/
// --types/user-types/--no-project, default class context); other modes are not cached.
static bool DcDecompileFullText(const std::string& moduleName, const std::string& pe, uint64_t base,
                                uint32_t rva, int clsMode, std::string& full) {
    full.clear();
    std::string body, err;
    if (!DecompileFieldNamed(moduleName, pe, base, rva, clsMode >= 0, body, err)) return false;
    const rmnames::Provider& names = rmnames::For(moduleName, pe, base);
    full += rmtempl::TemplateHeader(names, rva);
    if (clsMode >= 0) full += ClassHeaderFor(moduleName, pe, base, rva, clsMode);
    if (clsMode >= 2) full += ClassLayoutHeader(moduleName, pe, base, ClassNameFor(moduleName, pe, base, rva), 48);
    full += body; if (!full.empty() && full.back() != '\n') full += "\n";
    return true;
}

static int RunFuncDc(int argc, char** argv) {
    dc::Inspection view;
    std::string graphRows;
    bool ir = false, verify = false, noProject = false, propagate = false, linemap = false, compilable = false, symsum = false; std::string dllOverride; std::vector<std::string> pos;
    int clsMode = 1;   // class context header: DEFAULT 1 = inferred class (cached ctor/vtable scan + names); 2 = --class-context (+ siblings); -1 = --no-class to suppress. (--class is now the default and kept as a no-op; `withTypes=false` so this never triggers the minutes-long type-DB extraction.)
    int check = 0, seeds = 8; bool checkVerbose = false;   // --check [--seeds N] [--check-verbose]: semantic gate (dc/Sem.h)
    // Every option below is PER CALL. They set process-wide switches, and a long-lived process (the GUI's `repl --rpc`,
    // `script`, the MCP server) runs many `func` calls: unticking GS cookie / Collapse inlines / Types in the GUI changed
    // nothing until the process restarted. Back to the defaults first, then this call's flags.
    dcbridge::SetShowCookie(false); dcbridge::SetNameLocals(true); dcbridge::SetCompilable(false); dcbridge::SetTypes(nullptr);
    dc::SetCollapseInlines(getenv("REVERSEME_DC_COLLAPSE_INLINES") != nullptr);
    bool optCookie = false, optCollapse = false, optNoLocals = false;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--engine") { ++i; continue; }
        if (a.rfind("--engine=", 0) == 0) continue;
        if (a == "--check") { check = 1; continue; }
        if (a == "--seeds" && i + 1 < argc) { seeds = atoi(argv[++i]); continue; }
        if (a == "--check-verbose") { check = 1; checkVerbose = true; continue; }
        if (a == "--ir") ir = true;
        else if (a == "--assume" || a == "--workflow") {
            std::cerr << "expected --assume=a1=7 or --workflow=ssa,final\n"; return 2;
        }
        else if (a.rfind("--workflow=", 0) == 0) {
            std::string stages = a.substr(11);
            size_t start = 0;
            for (;;) {
                size_t end = stages.find(',', start);
                auto stage = stages.substr(start, end - start);
                if (!dc::ValidStage(stage)) { std::cerr << "invalid workflow stage\n"; return 2; }
                dcbridge::ObserveGraph(view, stage, graphRows);
                if (end == std::string::npos) break;
                start = end + 1;
            }
        }
        else if (a.rfind("--ir=", 0) == 0) {
            ir = true; view.stage = a.substr(5);
            if (!dc::ValidStage(view.stage)) { std::cerr << "unknown IR stage (ssa,calls,opt1,cookie,narrow1,signature,final)\n"; return 2; }
        }
        else if (a.rfind("--assume=", 0) == 0) {
            if (a.size() == 9 || !view.assumptions.empty()) { std::cerr << "use --assume=a1=42,a2=0xff\n"; return 2; }
            view.assumptions = a.substr(9);
        }
        else if (a == "--symsum") symsum = true;   // symbolic summary: outputs as formulas over inputs, per path (dc/SymSum.h)
        else if (a == "--verify") verify = true;
        else if (a == "--compilable") { dcbridge::SetCompilable(true); compilable = true; }
        else if (a == "--gs-cookie") { dcbridge::SetShowCookie(true); optCookie = true; }   // keep the /GS stack-cookie set-up + __security_check_cookie check visible
        else if (a == "--linemap") linemap = true;   // JSON lines: each printed line with the instructions it came from, and the reverse index
        else if (a == "--collapse-inlines") { dc::SetCollapseInlines(true); optCollapse = true; }   // inlined regions lifted as calls of their templates (dc/Inline.h)
        else if (ParseDevirtFlag(a)) {}
        else if (a == "--types") {}   // WantTypes
        else if (a == "--no-user-types") {}   // WantNoUserTypes
        else if (a == "--no-name-locals") { dcbridge::SetNameLocals(false); optNoLocals = true; }
        else if (a == "--propagate-types") propagate = true;
        else if (a == "--class") clsMode = std::max(clsMode, 1);
        else if (a == "--class-context") clsMode = 2;
        else if (a == "--no-class") clsMode = -1;
        else if (a == "--no-project") noProject = true;
        else if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i];
        else if (!a.empty() && a[0] == '-' && a.size() > 1 && a[1] == '-') { std::cerr << "[WARN] --engine dc ignores " << a << "\n"; }
        else pos.push_back(a);
    }
    if (!view.workflow.empty()) {
        if (linemap || ir || !view.assumptions.empty()) { std::cerr << "workflow requires a separate request\n"; return 2; }
        ir = true;
    }
    if (ir && view.stage.empty()) view.stage = "final";
    const auto* inspect = (!view.assumptions.empty() || ir) ? &view : nullptr;
    if (inspect && (check || verify || symsum || compilable || propagate ||
        (!view.assumptions.empty() && ir && view.stage != "final"))) {
        std::cerr << "inspection requires display mode, assumptions require C or final IR\n"; return 2;
    }
    const std::string note = view.assumptions.empty() ? "" : "// Assumed " + view.assumptions + "\n";
    if (pos.empty()) { std::cerr << "usage: reverseme func <module>+<rva> | <module> <addr|name>... --engine dc [--ir] [--verify]\n"; return rmhelp::UsageHint("func"); }
    std::string moduleName; std::vector<std::string> targets;
    { std::string first = pos[0]; size_t plus = first.find('+');
      if (plus != std::string::npos) { moduleName = ResolveModuleName(TrimCopy(first.substr(0, plus))); targets.push_back(TrimCopy(first.substr(plus + 1))); }
      else { moduleName = ResolveModuleName(first); for (size_t i = 1; i < pos.size(); ++i) targets.push_back(TrimCopy(pos[i])); } }
    std::string path; uint64_t base = 0;
    if (!dllOverride.empty()) { path = WidenUtf8(dllOverride); if (!ReadPeImageBase(path, base)) { std::cerr << "[ERROR] can't read --dll path\n"; return 2; } }
    else if (!FindModulePath(moduleName, path, base)) { std::cerr << "[ERROR] couldn't find " << moduleName << " on disk. Pass --dll <path>.\n"; return 2; }
    std::string pe = WideToUtf8(path);
    typescli::g_skipUserTypes = WantNoUserTypes(argc, argv);
    if (WantTypes(argc, argv) && !verify && !check && !UseTypes(moduleName, path, base)) return 2;
    if (!WantTypes(argc, argv) && !verify && !check && !WantNoUserTypes(argc, argv)) UseUserTypes(moduleName, path);
    const rmnames::Provider* names = noProject ? nullptr : &rmnames::For(moduleName, pe, base);
    dcbridge::NameFn fnName = [names](uint32_t rva) { return names ? names->nameOf(rva) : std::string(); };
    if (propagate && !verify && !check) { std::string rep; dcbridge::PropagateTypes(pe, fnName, annot::StoreRoot() + "/usertypes", annot::Sha256File(pe), false, rep); std::cerr << "[types] " << rep << "\n"; }
    int rc = 0;
    if (!verify) PrepareDevirt(pe);
    std::string cachePeId = DecompCache::PeId(path);   // persistent decompile cache + prefetch queue
    for (auto& t : targets) {
        uint32_t rva = 0;
        if (!ResolveFnArg(moduleName, path, base, t, rva)) { rc = 4; continue; }
        // Canonical default mode: cache the full display text and, on a fresh compute, kick the
        // background prefetch so the LLM's likely-next queries (callees / xrefs) warm while it thinks.
        // Non-default modes (--ir/--compilable/--types/user-types/--no-project/non-default class) fall
        // through to the uncached path below, because their output is not keyed by (pe, rva).
        // A depth-limited analysis must not read or populate ordinary display results.
        bool plainDc = !inspect && !getenv("REVERSEME_DC_DEPTH") && !compilable && !linemap && !verify && !check && !symsum && clsMode == 1 && names
                       && !dcbridge::Types() && !WantTypes(argc, argv) && !optCookie && !optCollapse && !optNoLocals;   // (the cache is keyed by (pe, rva) only)
        if (plainDc) {
            std::string full;
            bool fromCache = DecompCache::Get(cachePeId, rva, false, full);
            if (!fromCache) {
                if (!DcDecompileFullText(moduleName, pe, base, rva, clsMode, full)) {
                    std::cerr << "[ERROR] dc: decompile failed at " << moduleName << "+0x" << std::hex << rva << std::dec << " (retry with --engine legacy)\n"; rc = 3; continue; }
                DecompCache::Put(cachePeId, rva, false, full);
            }
            std::cout << full;
            if (!fromCache && !DecompCache::PrefetchDisabled()) {   // seed the root; the worker does the BFS
                DecompCache::Push(cachePeId, { rva }, false, /*front*/true);
                if (!DecompCache::WorkerRunning(cachePeId)) DecompCache::SpawnWorker(moduleName, path, false);
            }
            continue;
        }
        if (verify) {
            std::string rep; bool ok = dcbridge::Verify(pe, rva, rep);
            std::cout << rep << "\n"; if (!ok) rc = 6; continue;
        }
        if (check) {
            std::string rep; int v = dcbridge::SemCheck(pe, rva, seeds, checkVerbose, rep);
            std::cout << rep << "\n" << std::flush; if (v == 1) rc = 7; else if (v < 0 && rc == 0) rc = 3; continue;
        }
        if (symsum) {
            std::string txt, e2;
            if (!dcbridge::SymSummary(pe, rva, txt, e2)) { std::cerr << "[ERROR] symsum: " << e2 << "\n"; rc = 3; continue; }
            std::cout << txt << std::flush; continue;
        }
        std::string out, err;
        // Xbox 360 (PowerPC) images: branch 'ppc: dc front end' lifts these into the same dc::Ir,
        // so they fall through to the normal path below (src/ppc's changes to Image.h, Dc.cpp,
        // IrPrint.cpp, Emit.cpp, EmitExpr.cpp make it machine-aware). x64 output is unaffected:
        // ImageIsPowerPc(pe) is false for every x64 module, so this branch never runs for one.
        if (!ir) dcbridge::PreWarm(pe, rva);
        if (linemap) {
            // the GUI's view: the same output as plain `func` -- the this-struct field names and the class header too
            types::Db lmSynth; bool lmHave = false; const types::Db* lmSaved = dcbridge::Types();
            if (!ir && !compilable && clsMode >= 0 && !dcbridge::Types()) {
                std::string clsName = names ? ClassNameFor(moduleName, pe, base, rva) : std::string();
                if (BuildThisStructDb(pe, moduleName, base, rva, clsName, fnName(rva), lmSynth)) { dcbridge::SetTypes(&lmSynth); lmHave = true; }
            }
            dc::LineMap lm;
            bool okLm = dcbridge::DecompileLineMap(pe, rva, fnName, fnName, out, err, lm, inspect);
            if (lmHave) dcbridge::SetTypes(lmSaved);
            if (!okLm) { std::cerr << "[ERROR] dc: " << err << " (retry with --engine legacy)\n"; rc = 3; continue; }
            std::string hdr = names ? rmtempl::TemplateHeader(*names, rva) : std::string();
            if (names && clsMode >= 0) hdr += ClassHeaderFor(moduleName, pe, base, rva, clsMode);
            if (names && clsMode >= 2) hdr += ClassLayoutHeader(moduleName, pe, base, ClassNameFor(moduleName, pe, base, rva), 48);
            if (!out.empty() && out.back() != '\n') out += "\n";
            hdr += note;
            int nh = (int)std::count(hdr.begin(), hdr.end(), '\n');
            if (nh) lm.lines.insert(lm.lines.begin(), (size_t)nh, dc::LineMapLine());
            std::cout << dcbridge::LineMapJsonl(pe, moduleName, rva, hdr + out, nh, lm);
            continue;
        }
        // Auto field names: type param0 as its `this` struct so the C reads `a1->field_10`, not
        // `*(_QWORD *)(a1 + 0x10)`. Only the default path (no --types / user types loaded, not IR,
        // not --compilable where the struct would need a declaration, class awareness on).
        types::Db synthDb; bool haveSynth = false; const types::Db* savedTypes = dcbridge::Types();
        if (!ir && !compilable && clsMode >= 0 && !dcbridge::Types()) {
            std::string clsName = names ? ClassNameFor(moduleName, pe, base, rva) : std::string();
            std::string fnDisplay = fnName(rva);   // "" for an unnamed sub_ (helper falls back to sub_<VA>)
            // Named after the owning class when known (`ROCKALL_FRONT_END *`), else `<fn>_this`.
            if (BuildThisStructDb(pe, moduleName, base, rva, clsName, fnDisplay, synthDb)) { dcbridge::SetTypes(&synthDb); haveSynth = true; }
        }
        graphRows.clear();
        bool okDc = dcbridge::Decompile(pe, rva, ir, fnName, fnName, out, err, inspect);
        if (haveSynth) dcbridge::SetTypes(savedTypes);   // restore before the next target / verb
        if (!okDc) { std::cerr << "[ERROR] dc: " << err << " (retry with --engine legacy)\n"; rc = 3; continue; }
        if (!view.workflow.empty()) { std::cout << graphRows; graphRows.clear(); continue; }
        if (names) std::cout << rmtempl::TemplateHeader(*names, rva);       // `// also:` / template arguments, only for template-named functions
        if (names && clsMode >= 0) std::cout << ClassHeaderFor(moduleName, pe, base, rva, clsMode);   // `// class c_foo : c_base (ctor) ...`, only for functions with a class
        if (names && clsMode >= 2) std::cout << ClassLayoutHeader(moduleName, pe, base, ClassNameFor(moduleName, pe, base, rva), 48);   // --class-context: the recovered field map
        std::cout << note << out; if (!out.empty() && out.back() != '\n') std::cout << "\n";
    }
    return rc;
}
static int RunFuncNative(int argc, char** argv) {
    // dc (the IR engine) is the default; `--engine legacy` or a legacy-only flag selects the old one.
    {   bool legacy = false;
        for (int i = 2; i < argc; ++i) {
            std::string a = argv[i];
            if (a == "--engine" && i + 1 < argc) { legacy = std::string(argv[i + 1]) == "legacy"; ++i; }
            else if (a.rfind("--engine=", 0) == 0) legacy = a.substr(9) == "legacy";
            else if (a == "--raw" || a == "--asm" || a == "--disasm" || a == "--annotate" || a == "--verbose" || a == "--range") legacy = true;
        }
        if (!legacy && g_dcDecompileForCompare) return RunFuncDc(argc, argv);
    }
    bool noProject = false, raw = false, verify = false, jsonOut = false; std::string dllOverride;
    std::vector<std::string> pos;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--no-project") noProject = true;
        else if (a == "--json") jsonOut = true;   // with --raw: the instruction listing as JSON lines (DisJson.h)
        else if (a == "--raw" || a == "--asm" || a == "--disasm") raw = true;   // raw register body (skip pretty clean-up)
        else if (a == "--verify") { verify = true; raw = true; }                // tiling audit needs the byte column
        else if (a == "--annotate" || a == "--verbose") g_decompAnnotate = true;
        else if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i];
        else if (a == "--engine" && i + 1 < argc) ++i;                       // engine already chosen above
        else if (a.rfind("--engine=", 0) == 0) {}
        else pos.push_back(a);
    }
    // ISSUE C/D: explicit decode window (--bytes / --full) and sub-range
    // selection (--from / --to / --around [--ctx N]). The whole owning
    // function is still DECODED so prologue-derived register naming, labels
    // and jump-table recovery stay correct; only the PRINTED range narrows.
    uint32_t bytesWindow = 0; bool full = false;
    bool haveFrom = false, haveTo = false, haveAround = false;
    bool fromRel = false, toRel = false, aroundRel = false;
    uint64_t fromArg = 0, toArg = 0, aroundArg = 0; int ctxArg = 20;
    // --from/--to/--around accept an RVA (0x…), a full VA, or `+off` (already
    // function-relative). Normalised to a function-relative offset below.
    auto parseAddrArg = [](const std::string& s, uint64_t& v, bool& isRelative) -> bool {
        std::string t = TrimCopy(s);
        isRelative = (!t.empty() && t[0] == '+');
        if (isRelative) t = t.substr(1);
        return ParseHex64(NormaliseHex(t), v);
    };
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if      (a == "--full")  { full = true; }
        else if (a == "--bytes"  && i + 1 < argc) bytesWindow = (uint32_t)strtoul(argv[++i], nullptr, 0);
        else if (a == "--from"   && i + 1 < argc) { haveFrom   = parseAddrArg(argv[++i], fromArg,   fromRel);   raw = true; }
        else if (a == "--to"     && i + 1 < argc) { haveTo     = parseAddrArg(argv[++i], toArg,     toRel);     raw = true; }
        else if (a == "--around" && i + 1 < argc) { haveAround = parseAddrArg(argv[++i], aroundArg, aroundRel); raw = true; }
        else if (a == "--range" && i + 1 < argc) {   // LO-HI: --from LO --to HI (function-relative offsets or absolute RVAs/VAs)
            std::string r = TrimCopy(argv[++i]); size_t dash = r.find('-', 1);
            if (dash == std::string::npos || !parseAddrArg(r.substr(0, dash), fromArg, fromRel) || !parseAddrArg(r.substr(dash + 1), toArg, toRel)) {
                std::cerr << "[ERROR] --range: expected LO-HI (e.g. 0x78-0xA9), got '" << r << "'\n"; return 1; }
            haveFrom = haveTo = true; raw = true; }
        else if (a == "--ctx"    && i + 1 < argc) ctxArg = atoi(argv[++i]);
    }
    if (full) bytesWindow = 0;          // --full overrides any window
    if (ctxArg < 0) ctxArg = 20;
    // The flag VALUES above were also pushed into `pos` by the first loop
    // (which doesn't know these flags take an argument); drop them so the
    // module/target parsing below only sees real positionals.
    {
        std::vector<std::string> keep; std::set<std::string> takesArg = {
            "--bytes", "--from", "--to", "--around", "--ctx", "--range" };
        std::set<std::string> known = takesArg; known.insert("--full");
        for (int i = 2; i < argc; ++i) {
            std::string a = argv[i];
            if (known.count(a)) { if (takesArg.count(a)) ++i; continue; }
            if (a == "--json") continue;
            if (a == "--no-project" || a == "--raw" || a == "--asm" || a == "--disasm" || a == "--verify" || a == "--annotate" || a == "--verbose") continue;
            if (a == "--dll" || a == "--engine") { ++i; continue; }
            if (a.rfind("--engine=", 0) == 0) continue;
            keep.push_back(a);
        }
        pos = keep;
    }
    if (pos.empty()) { std::cerr << "usage: reverseme func <module>+<rva> | <module> <addr|name>... [--dll <path>] [--raw] [--verify] [--annotate]\n"
                                    "                        [--bytes <N> | --full] [--from <a>] [--to <a>] [--around <a> [--ctx <N>]]\n"; return rmhelp::UsageHint("func"); }

    // module + one-or-more targets (addresses or names)
    std::string moduleName; std::vector<std::string> targets;
    { std::string first = pos[0]; size_t plus = first.find('+');
      if (plus != std::string::npos) { moduleName = ResolveModuleName(TrimCopy(first.substr(0, plus))); targets.push_back(TrimCopy(first.substr(plus + 1))); }
      else { moduleName = ResolveModuleName(first); for (size_t i = 1; i < pos.size(); ++i) targets.push_back(TrimCopy(pos[i])); } }
    if (targets.empty()) { std::cerr << "[ERROR] no address or name given.\n           usage: func <module>+<rva> | <module> <addr|name>...\n"; return 1; }

    std::string path; uint64_t base = 0;
    if (!dllOverride.empty()) { path = WidenUtf8(dllOverride); if (!ReadPeImageBase(path, base)) { std::cerr << "[ERROR] can't read --dll path\n"; return 2; } NoteResolvedDll(path); }
    else if (!FindModulePath(moduleName, path, base)) { std::cerr << "[ERROR] couldn't find " << moduleName << " on disk. Pass --dll <path>.\n"; return 2; }
    std::string pe = WideToUtf8(path);

    // PE bytes for the shared reconstruction passes (rip/frame/float/jumptable/params) + data-vs-code gate.
    std::vector<uint8_t> ppImg; std::vector<ExSec> ppRaw; std::vector<decpp::Sec> ppSecs;
    bool ppLoaded = LoadPeImage(path, ppImg, ppRaw);
    if (ppLoaded) for (auto& s : ppRaw) ppSecs.push_back({ s.va, 0u, s.rp, s.rs, s.ch });
    std::string cachePeId = DecompCache::PeId(path);          // for the persistent decompile cache

    auto lower = [](std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s; };

    // Project labels (rva -> name) for this binary — applied to the decompile OUTPUT (the fn's own name
    // and every sub_<va> callee) AND used for name-based target lookup. Loaded once. `--no-project` skips.
    std::map<uint32_t, std::string> projLabels;
    if (!noProject) LoadProjectLabels(moduleName, path, base, projLabels);

    int exitCode = 0; size_t emitted = 0;
    for (auto& t : targets) {
        uint32_t rva = 0;                                   // address OR name: one resolver (Names.h)
        if (!ResolveFnArg(moduleName, path, base, t, rva)) { exitCode = 4; continue; }
        // Data-vs-code gate: refuse to "decompile" bytes that aren't in an executable section.
        if (ppLoaded && !decpp::isLikelyCode(ppSecs, rva)) {
            std::cerr << "[ERROR] " << moduleName << "+0x" << std::hex << rva << std::dec
                      << " is not in an executable section (likely data, not code).\n";
            exitCode = 5; continue; }
        // True extent: MSVC splits one function across several contiguous .pdata entries (one per
        // register-save region). The core decompiler stops at the FIRST fragment, truncating the body
        // (loop / jump table / epilogue dropped). Coalesce the primary + CHAININFO chain and pass the
        // real byte length as maxBytes so the whole function is decompiled.
        // `rva` may be a mid-function or CHAININFO continuation-chunk address (MSVC splits one function
        // across several contiguous .pdata entries). pdataBounds walks back to the owner's primary begin
        // and forward to the coalesced end, so we decompile the WHOLE owner instead of a bogus fragment
        // "function" starting mid-body. Fall back to coalescePdataExtent when there's no .pdata cover.
        uint32_t trueEnd = 0;
        if (ppLoaded) {
            uint32_t owS = 0, owE = 0;
            if (decpp::pdataBounds(ppImg, ppSecs, rva, owS, owE) && owE > owS) {
                if (owS != rva) {
                    std::cerr << "// note: " << moduleName << "+0x" << std::hex << rva
                              << " is inside function +0x" << owS << std::dec
                              << " (.pdata continuation); decompiling the whole owner.\n";
                    rva = owS;
                }
                trueEnd = owE;
            } else {
                // No .pdata covers rva (leaf function without unwind data). Cap the decode at the next
                // .pdata BeginAddress so a runaway linear sweep can't spill into the following function.
                trueEnd = decpp::coalescePdataExtent(ppImg, ppSecs, rva);
                if (!trueEnd) { uint32_t nb = decpp::nextPdataBegin(ppImg, ppSecs, rva, 0xFFFFFFFFu);
                    if (nb != 0xFFFFFFFFu && nb > rva) trueEnd = nb; }
            }
        }
        uint32_t maxBytes = (trueEnd > rva) ? (trueEnd - rva) : 0;
        // ISSUE C: an explicit --bytes narrows (or, when there is no .pdata
        // extent, sets) the decode window; --full always decodes to the
        // natural function end. A windowed decode must never be cached or
        // served from cache — the cache key is (pe, rva, raw) and a truncated
        // body would poison later full requests.
        bool windowed = false;
        if (!full && bytesWindow) {
            maxBytes = (maxBytes && maxBytes < bytesWindow) ? maxBytes : bytesWindow;
            windowed = (maxBytes == bytesWindow);
        }
        bool subRange = haveFrom || haveTo || haveAround;
        // Cache lookup first (keyed on the resolved OWNER rva + raw): a hit returns the finished decompile
        // instantly. The stored text is pre-label so project renames always apply fresh below.
        std::string out;
        bool fromCache = !windowed && DecompCache::Get(cachePeId, rva, raw, out);
        if (!fromCache) {
            // pseudo-C, clean + pretty unless --raw; withContext=false; noBridge=true (fully native).
            if (!NativeDecompile::Decompile(pe, rva, maxBytes, pe, /*pseudo*/!raw, /*clean*/!raw, /*pretty*/!raw, /*withContext*/false, /*noBridge*/true, out)) {
                std::cerr << (out.empty() ? ("[ERROR] decompile failed at " + moduleName + "+0x" + [&]{ char b[16]; snprintf(b, sizeof b, "%X", rva); return std::string(b); }()) : out) << "\n";
                exitCode = 3; continue; }
            // Shared reconstruction passes (skip on --raw): inline strings/globals, fix frame base + float
            // compares, recover params + jump-table cases. Use the coalesced extent when it's larger than
            // the single-fragment bound FindContainingFunction reports.
            if (ppLoaded && !raw) {
                unsigned fnStart = 0, fnEnd = 0; std::string e2;
                if (NativeAnalyze::FindContainingFunction(pe, rva, fnStart, fnEnd, e2) && fnEnd > fnStart) {
                    if (trueEnd > fnEnd) fnEnd = trueEnd;
                    decpp::postProcess(out, ppImg, ppSecs, base, fnStart, fnEnd, decpp::Opts{});   // all passes
                }
            }
            if (!raw) decpp::readability(out, /*maxLevel*/true);   // dewolf text passes: clean sig, fields, reindent…
            if (!windowed) DecompCache::Put(cachePeId, rva, raw, out);   // persist for instant repeats
        }
        ApplyLabelsToDecompile(out, projLabels, base);         // fn_/sub_ -> project names (self + callees)
        // TEB/TLS idiom annotation. Runs on the RAW listing (it reads the `+0xOFF  bytes  mnemonic`
        // columns) and BEFORE --from/--to/--around filtering, so a windowed view keeps its notes.
        // Never cached: the decompile cache stores the pre-annotation text.
        // Skipped under --verify: that pass re-walks the printed listing to assert byte tiling and
        // must see only real instruction lines.
        if (raw && !verify) TlsAnnotateListing(moduleName, dllOverride.empty() ? pe : dllOverride, rva, out);
        // A listing that stops early must SAY it stopped early. The decode follows
        // reachable control flow, so an unresolved computed jump ends it -- and in
        // --raw there is no jump-table pass to recover the case bodies. A 56-byte
        // function printing 6 of its 16 instructions, with the shortfall visible only
        // by comparing two extent lines in the header, reads as the whole function.
        if (!subRange) {
            auto extentOf = [&](const char* key, uint32_t& lo, uint32_t& hi) -> bool {
                size_t p = out.find(key); if (p == std::string::npos) return false;
                p = out.find("0x", p); if (p == std::string::npos) return false;
                lo = (uint32_t)strtoul(out.c_str() + p + 2, nullptr, 16);
                size_t q = out.find("0x", p + 2); if (q == std::string::npos) return false;
                hi = (uint32_t)strtoul(out.c_str() + q + 2, nullptr, 16);
                return hi > lo; };
            uint32_t dLo = 0, dHi = 0, eLo = 0, eHi = 0;
            if (!out.empty() && out.back() != '\n' && extentOf("decoded extent", dLo, dHi) && extentOf("estimated extent", eLo, eHi) && eHi > dHi) out += '\n';
            if (!raw && !g_decompAnnotate && extentOf("decoded extent", dLo, dHi) && extentOf("estimated extent", eLo, eHi) && eHi > dHi) {
                char w[160];   // one line; --annotate / --raw keep the full explanation
                snprintf(w, sizeof w, "// INCOMPLETE: decoded %u of %u bytes (stopped at an unresolved computed jump; see --raw --from 0x%X)\n",
                         dHi - dLo, eHi - eLo, dHi);
                out += w;
            } else if (extentOf("decoded extent", dLo, dHi) && extentOf("estimated extent", eLo, eHi) && eHi > dHi) {
                char w[420];
                snprintf(w, sizeof w,
                    "// *** INCOMPLETE: decoded %u of %u byte(s) (0x%X..0x%X of 0x%X..0x%X).\n"
                    "// *** The decode follows reachable control flow and stopped early - typically at an\n"
                    "// *** unresolved computed jump (a switch). Code past that point is NOT shown%s.\n"
                    "// *** Cross-check with the pretty view (no --raw), which resolves jump tables, or decode\n"
                    "// *** the remainder explicitly with --from 0x%X --to 0x%X.\n",
                    dHi - dLo, eHi - eLo, dLo, dHi, eLo, eHi,
                    raw ? " and --raw has no jump-table recovery pass" : "", dHi, eHi);
                out += w;
            }
        }
        if (!raw) decfin::Finish(out, g_decompAnnotate);       // call args into the parens; clutter off unless --annotate
        // ISSUE D: narrow the PRINTED listing to the requested sub-range. The
        // full function was decoded above, so context-derived naming survives.
        if (subRange) {
            // --from/--to/--around accept a full VA, an ABSOLUTE rva, or `+off`; the
            // listing prints FUNCTION-RELATIVE offsets. Record which reading each flag
            // got so the output states it instead of leaving the caller to guess (two
            // agents quoted wrong addresses because it did not).
            std::string interp;
            auto toFnOff = [&](const char* flag, uint64_t v, bool rel, bool have) -> uint64_t {
                if (!have) return 0;
                uint64_t r = v; const char* how;
                if (rel)             { how = "function-relative (leading '+')"; }
                else if (v >= base)  { r = v - base; how = "a full VA"; }
                else                 { how = "an absolute RVA"; }
                uint64_t off = rel ? r : ((r >= rva) ? (r - rva) : r);
                if (!rel && r < rva) how = "an absolute RVA below the function start (used as-is)";
                char b[224];
                snprintf(b, sizeof b,
                         "//   %s 0x%llX read as %s -> +0x%llX (rva 0x%llX, VA 0x%llX)\n",
                         flag, (unsigned long long)v, how, (unsigned long long)off,
                         (unsigned long long)(rva + off), (unsigned long long)(base + rva + off));
                interp += b;
                return off;
            };
            uint64_t fOff = toFnOff("--from",   fromArg,   fromRel,   haveFrom);
            uint64_t tOff = toFnOff("--to",     toArg,     toRel,     haveTo);
            uint64_t aOff = toFnOff("--around", aroundArg, aroundRel, haveAround);
            out = FilterListingRange(out, haveFrom, fOff, haveTo, tOff,
                                     haveAround, aOff, ctxArg, interp,
                                     (uint64_t)rva, base);
        }
        if (raw && jsonOut && ppLoaded) {   // `--raw --json`: the listing as JSON lines with the encoding facts (disp / imm offsets, relocations)
            std::cout << disjson::Jsonl(out, pe, rva, moduleName);
            continue;
        }
        if (emitted++) std::cout << "\n";
        std::cout << out; if (!out.empty() && out.back() != '\n') std::cout << "\n";
        // --verify: independently re-walk what we just printed and assert the byte tiling.
        if (verify) {
            char w[64]; std::snprintf(w, sizeof w, "+0x%X", rva);
            std::cout.flush();
            int vrc = VerifyListingTiling(out, w);
            if (vrc && !exitCode) exitCode = vrc;
        }
        // Background warm-up: on a fresh compute, prepend this function's callees + callers to the FRONT of
        // the prefetch queue (so a later `func` re-prioritizes by pushing its own neighbors ahead) and make
        // sure one detached worker is draining the queue into the cache while you work.
        if (!fromCache && !DecompCache::PrefetchDisabled()) {
            std::vector<uint32_t> nb;
            if (ppc::cli::IsPpcFile(pe)) ppc::cli::CollectNeighbors(pe, rva, nb, 48);   // Xbox 360 call graph
            else if (ppLoaded) CollectNeighbors(pe, rva, trueEnd, ppImg, ppSecs, nb);   // x64 PE
            if (!nb.empty()) {
                DecompCache::Push(cachePeId, nb, raw, /*front*/true);
                if (!DecompCache::WorkerRunning(cachePeId)) DecompCache::SpawnWorker(moduleName, path, raw);
            }
        }
    }
    return exitCode;
}

// __prefetch <module> --dll <path> [--raw]   (hidden background worker; spawned detached by `func`)
// Drains the decompile prefetch queue for one binary: pop the FRONT rva (re-read each iteration so fresh
// user `func` requests jump ahead), decompile+cache it if missing, enqueue ITS neighbors to the BACK,
// repeat until the queue drains or a per-lifetime budget is hit. One worker per binary (pid lock).
static int RunPrefetchWorker(int argc, char** argv) {
    bool raw = false; std::string dllOverride; std::vector<std::string> pos;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i]; else if (a == "--raw") raw = true; else pos.push_back(a); }
    if (pos.empty() || dllOverride.empty()) return 1;
    std::string path = WidenUtf8(dllOverride); uint64_t base = 0;
    if (!ReadPeImageBase(path, base)) return 2;
    std::string pe = WideToUtf8(path), peId = DecompCache::PeId(path);
    { std::error_code ec; std::filesystem::create_directories(DecompCache::Dir(peId), ec);
      std::ofstream f(DecompCache::WorkerLock(peId), std::ios::trunc); f << GetCurrentProcessId(); }
    // Collect a few dead buckets from earlier builds of this tool. Bounded so the worker never
    // stalls on it, and it runs here (detached background) rather than in a user-facing query.
    // Silent by design: this worker is detached with no console, so there is nowhere to report to —
    // `cachegc` is the verb that does the same sweep unbounded and prints what it reclaimed.
    DecompCache::GcStaleBuckets(peId, 4);
    std::string moduleName = pos[0];
    std::vector<uint8_t> img; std::vector<ExSec> rawSecs; std::vector<decpp::Sec> secs;
    bool isPpc = ppc::cli::IsPpcFile(pe);
    bool ppLoaded = LoadPeImage(path, img, rawSecs);   // xex converts to a PE too, so this also loads for PPC
    if (ppLoaded) for (auto& s : rawSecs) secs.push_back({ s.va, 0u, s.rp, s.rs, s.ch });
    const int kBudget = 400;                 // cap work per worker lifetime (backstop against runaway)
    if (!raw) {
        // Default (dc) prefetch — what `func <m> <fn>` seeds. BFS from the root over the call graph,
        // decompiling each node through the SAME full-text helper RunFuncDc uses so the cached entry
        // reproduces the on-screen text byte-for-byte, and expanding its callees / xref targets. A
        // per-lifetime `seen` set bounds the walk; front-pops let a fresh user query jump ahead.
        std::set<uint32_t> seen; int budget = kBudget; uint32_t rva = 0;
        while (budget-- > 0 && DecompCache::PopFront(peId, rva)) {
            if (!seen.insert(rva).second) continue;
            std::string full;
            if (!DecompCache::Get(peId, rva, false, full)) {
                if (!DcDecompileFullText(moduleName, pe, base, rva, 1, full)) continue;
                DecompCache::Put(peId, rva, false, full);
            }
            std::vector<uint32_t> nb;                       // expand even on a cache hit (BFS from the seed)
            if (isPpc) ppc::cli::CollectNeighbors(pe, rva, nb, 48);
            else if (ppLoaded) { uint32_t owS = rva, owE = 0; decpp::pdataBounds(img, secs, rva, owS, owE); CollectNeighbors(pe, rva, owE, img, secs, nb); }
            DecompCache::Push(peId, nb, false, /*front*/false);
        }
    } else if (isPpc) {
        // --raw (native disassembly listing) prefetch for a PowerPC module.
        int budget = kBudget; uint32_t rva = 0;
        while (budget-- > 0 && DecompCache::PopFront(peId, rva)) {
            std::string tmp; if (DecompCache::Get(peId, rva, raw, tmp)) continue;   // already cached
            std::string out;
            if (!NativeDecompile::Decompile(pe, rva, 0, pe, /*pseudo*/!raw, /*clean*/!raw, /*pretty*/!raw, /*withContext*/false, /*noBridge*/true, out)) continue;
            DecompCache::Put(peId, rva, raw, out);
            std::vector<uint32_t> nb; ppc::cli::CollectNeighbors(pe, rva, nb, 48);
            DecompCache::Push(peId, nb, raw, /*front*/false);
        }
    } else if (ppLoaded) {
        int budget = kBudget; uint32_t rva = 0;
        while (budget-- > 0 && DecompCache::PopFront(peId, rva)) {
            std::string tmp; if (DecompCache::Get(peId, rva, raw, tmp)) continue;   // already cached
            uint32_t owner = rva, ownerEnd = 0; std::string out;
            if (!DecompileOwner(pe, base, img, secs, ppLoaded, rva, raw, owner, ownerEnd, out)) continue;
            DecompCache::Put(peId, owner, raw, out);
            std::vector<uint32_t> nb; CollectNeighbors(pe, owner, ownerEnd, img, secs, nb);
            DecompCache::Push(peId, nb, raw, /*front*/false);
        }
    }
    std::error_code ec; std::filesystem::remove(DecompCache::WorkerLock(peId), ec);
    return 0;
}

// gui [file]: launch the separate reverseme-gui program (found next to this binary, then on PATH).
static int RunGui(int argc, char** argv) {
    namespace fs = std::filesystem;
    std::error_code ec;
    std::string exeName = "reverseme-gui";
#ifdef _WIN32
    exeName += ".exe";
#endif
    std::string found;
    // the portable idiom used everywhere else in this file (LiveLinux.cpp, SumCache.cpp, VtFacts.cpp, ...):
    // readlink("/proc/self/exe", ...) is a real syscall on Linux and the compat macro (rm_win_posix.h)
    // on Windows -> rmwin_readlink -> GetModuleFileNameW, with no <windows.h> needed in this TU.
    char selfbuf[4096]{}; long selfLen = (long)readlink("/proc/self/exe", selfbuf, sizeof selfbuf - 1);
    fs::path self; if (selfLen <= 0) ec = std::make_error_code(std::errc::no_such_file_or_directory); else self = fs::path(std::string(selfbuf, (size_t)selfLen));
    if (!ec && self.has_parent_path() && fs::is_regular_file(self.parent_path() / exeName, ec)) found = (self.parent_path() / exeName).string();
    if (found.empty()) {
        if (const char* path = getenv("PATH")) {
#ifdef _WIN32
            const char sep = ';';
#else
            const char sep = ':';
#endif
            std::string p(path); size_t a = 0;
            while (a <= p.size() && found.empty()) {
                size_t b = p.find(sep, a); if (b == std::string::npos) b = p.size();
                fs::path c = fs::path(p.substr(a, b - a)) / exeName;
                if (!p.substr(a, b - a).empty() && fs::is_regular_file(c, ec)) found = c.string();
                a = b + 1;
            }
        }
    }
    if (found.empty()) {
        std::fprintf(stderr, "gui: reverseme-gui was not found next to reverseme or on PATH.\n"
            "  It is a separate program (so the command line has no GUI dependency): build it with\n"
            "  gui/build.sh in the source tree and put it beside this executable. See docs/GUI.md.\n");
        return 1;
    }
    std::vector<std::string> a{found};
    for (int i = 2; i < argc; ++i) a.push_back(argv[i]);
    std::vector<char*> av; for (auto& s : a) av.push_back(s.data()); av.push_back(nullptr);
#ifdef _WIN32
    return (int)_spawnv(_P_WAIT, found.c_str(), av.data());
#else
    execv(found.c_str(), av.data());
    std::fprintf(stderr, "gui: cannot start %s: %s\n", found.c_str(), strerror(errno));
    return 1;
#endif
}

// cachegc [--dry-run]
// Reclaim decompile-cache buckets that no build of this tool can ever read again.
//
// Every bucket name ends in `_g<toolstamp>`, where the stamp identifies the ReverseMe.exe that
// produced the cached text. That is deliberate — cached decompiler output MUST NOT survive a
// decompiler rebuild — but it means each rebuild strands its predecessor's whole bucket. During
// heavy tool work that adds up fast (70,079 files measured across one day), and nothing collected it.
//
// The rule here is exact rather than heuristic: a bucket is dead iff its stamp differs from THIS
// build's stamp (or it predates stamping entirely). Such a bucket is unreachable by construction,
// because PeId() always embeds the running build's stamp.
//
// Caveat worth knowing: if you go back to an older ReverseMe.exe, its cache will have been
// reclaimed and it will re-decompile from cold. Nothing is lost that cannot be regenerated.
static int RunCacheGc(int argc, char** argv) {
    bool dry = false;
    for (int i = 2; i < argc; ++i) if (std::string(argv[i]) == "--dry-run") dry = true;

    std::filesystem::path root = DecompCache::CacheRoot();
    std::error_code ec;
    if (!std::filesystem::exists(root, ec)) { std::printf("cachegc: no cache directory (%s)\n", root.string().c_str()); return 0; }

    const std::string live = "_g" + DecompCache::SelfId();
    int keptDirs = 0, deadDirs = 0; uint64_t keptFiles = 0, deadFiles = 0;

    std::printf("cachegc: %s\n", root.string().c_str());
    std::printf("cachegc: this build's stamp = %s%s\n", live.c_str(), dry ? "   [DRY RUN - nothing will be deleted]" : "");

    std::vector<std::filesystem::path> dead;
    for (std::filesystem::directory_iterator it(root, ec), end; !ec && it != end; it.increment(ec)) {
        if (!it->is_directory(ec)) continue;
        const std::string name = it->path().filename().string();
        uint64_t n = 0; std::error_code ec2;
        for (std::filesystem::directory_iterator f(it->path(), ec2), fend; !ec2 && f != fend; f.increment(ec2)) ++n;
        const bool alive = name.size() > live.size() &&
                           name.compare(name.size() - live.size(), live.size(), live) == 0;
        if (alive) { ++keptDirs; keptFiles += n; continue; }
        ++deadDirs; deadFiles += n; dead.push_back(it->path());
        std::printf("  dead  %-72s %6llu file(s)\n", name.c_str(), (unsigned long long)n);
    }

    uint64_t removed = 0;
    if (!dry) for (const auto& d : dead) { std::error_code ec2; uint64_t g = std::filesystem::remove_all(d, ec2); if (!ec2) removed += g; }

    std::printf("cachegc: kept %d live bucket(s) / %llu file(s); %s %d dead bucket(s) / %llu file(s)\n",
                keptDirs, (unsigned long long)keptFiles,
                dry ? "would reclaim" : "reclaimed", deadDirs,
                (unsigned long long)(dry ? deadFiles : deadFiles));
    if (!dry && removed) std::printf("cachegc: %llu filesystem entr(ies) removed\n", (unsigned long long)removed);
    return 0;
}

// funcwrites <module>+<rva> | <module> <addr|name> [--dll <path>] [--no-project]
// NATIVE (no bridge, no attach): dump every memory-STORE in a function with resolved operand values
// and a one-level pointer follow-through. Purpose-built for registry/vtable-init functions whose body
// is 90+ `[base+N] = &instance` assignments — turns them into a flat store table without eyeballing
// the decompile. (The agent's "funcwrites" ask.)
static int RunFuncWrites(int argc, char** argv) {
    bool noProject = false; std::string dllOverride; std::vector<std::string> pos;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--no-project") noProject = true; else if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i]; else pos.push_back(a); }
    if (pos.empty()) { std::cerr << "usage: reverseme funcwrites <module>+<rva> | <module> <addr|name> [--dll <path>]\n"; return rmhelp::UsageHint("funcwrites"); }
    std::string moduleName, target;
    { std::string first = pos[0]; size_t plus = first.find('+');
      if (plus != std::string::npos) { moduleName = ResolveModuleName(TrimCopy(first.substr(0, plus))); target = TrimCopy(first.substr(plus + 1)); }
      else { moduleName = ResolveModuleName(first); if (pos.size() >= 2) target = TrimCopy(pos[1]); } }
    if (target.empty()) { std::cerr << "[ERROR] no address or name given.\n"; return 1; }
    std::string path; uint64_t base = 0;
    if (!dllOverride.empty()) { path = WidenUtf8(dllOverride); if (!ReadPeImageBase(path, base)) { std::cerr << "[ERROR] can't read --dll path\n"; return 2; } NoteResolvedDll(path); }
    else if (!FindModulePath(moduleName, path, base)) { std::cerr << "[ERROR] couldn't find " << moduleName << " on disk. Pass --dll <path>.\n"; return 2; }
    std::string pe = WideToUtf8(path);
    std::vector<uint8_t> img; std::vector<ExSec> raw; std::vector<decpp::Sec> secs;
    if (!LoadPeImage(path, img, raw)) { std::cerr << "[ERROR] couldn't load PE image of " << moduleName << "\n"; return 2; }
    for (auto& s : raw) secs.push_back({ s.va, 0u, s.rp, s.rs, s.ch });
    std::map<uint32_t, std::string> projLabels; if (!noProject) LoadProjectLabels(moduleName, path, base, projLabels);
    uint32_t rva = 0;
    if (!ResolveFnArg(moduleName, path, base, target, rva)) return 4;   // address OR name (Names.h)
    // Bound the function from .pdata (robust: handles split/shrink-wrapped fns and doesn't need the
    // analysis DB). If there's no .pdata entry (a straight-line "leaf" — many init fns), fall back to
    // the analyzer, then cap at the next .pdata begin and stop at the terminating ret.
    uint32_t fnStart = 0, fnEnd = 0; bool stopAtRet = false;
    if (!decpp::pdataBounds(img, secs, rva, fnStart, fnEnd) || fnEnd <= fnStart) {
        unsigned s = 0, e = 0; std::string e2;
        if (NativeAnalyze::FindContainingFunction(pe, rva, s, e, e2) && e > s) { fnStart = s; fnEnd = e; }
        else { fnStart = rva; fnEnd = decpp::nextPdataBegin(img, secs, rva, rva + 0x2000); stopAtRet = true; }
    }
    auto stores = decpp::collectStores(img, secs, base, fnStart, fnEnd, stopAtRet);
    std::string out;
    { char hb[128]; snprintf(hb, sizeof hb, "// %s+0x%X  --  %zu store(s) in [0x%X, 0x%X)  [dest <- value; -> [+0] follows a data ptr]\n",
        moduleName.c_str(), rva, stores.size(), fnStart, fnEnd); out = hb; }
    for (auto& s : stores) out += s + "\n";
    ApplyLabelsToDecompile(out, projLabels, base);   // any fn_/sub_ tokens -> project names
    std::cout << out;
    return 0;
}

// Parse one `--in <addr>` value into the containing function's [begin,end). Falls back to a small
// fixed window when no .pdata entry covers the address (leaf function without unwind data).
static bool ScopeAddIn(RvaScope& sc, const std::string& tok, uint64_t base,
                       const std::vector<uint8_t>& img, const std::vector<decpp::Sec>& dsecs,
                       const std::map<std::string, uint32_t>& byName) {
    uint32_t rva = 0;
    std::string tl = LowerCopy(TrimCopy(tok));
    if (!byName.count(tl) && IsAddress(TrimCopy(tok))) {     // a known NAME wins over all-hex spelling
        uint64_t v = 0; if (!ParseHex64(NormaliseHex(TrimCopy(tok)), v)) return false;
        rva = (v >= base) ? (uint32_t)(v - base) : (uint32_t)v;
    } else {
        std::string l = TrimCopy(tok); for (auto& c : l) c = (char)tolower((unsigned char)c);
        auto it = byName.find(l);
        if (it != byName.end()) rva = it->second;
        else {                                              // synthetic sub_/FUN_/fn_<VA> forms we print
            bool ok = false; uint64_t v = 0;
            for (const char* pre : { "sub_", "fun_", "fn_" }) { size_t n = strlen(pre);
                if (l.size() > n && l.compare(0, n, pre) == 0 && rmnames::ParseHexTok(l.substr(n), v)) { rva = rmnames::VaToRva(v, base); ok = true; break; } }
            if (!ok) return false;
        }
    }
    uint32_t s = 0, e = 0; char d[96];
    if (decpp::pdataBounds(img, dsecs, rva, s, e) && e > s) {
        sc.ranges.push_back({ s, e });
        std::snprintf(d, sizeof d, "fn +0x%X..+0x%X", s, e);
    } else {
        // No unwind data (a straight-line leaf). Don't blindly take a 4 KiB window: that swallows
        // the NEXT few functions and attributes their hits to this scope. Cap at the next .pdata
        // BeginAddress, which is a hard upper bound on where this function can end.
        uint32_t cap = decpp::nextPdataBegin(img, dsecs, rva, rva + 0x1000);
        if (cap <= rva || cap > rva + 0x1000) cap = rva + 0x1000;
        sc.ranges.push_back({ rva, cap });
        std::snprintf(d, sizeof d, "+0x%X..+0x%X (no .pdata; capped at next fn)", rva, cap);
    }
    sc.descr.push_back(d);
    return true;
}

// Parse one `--range <lo>-<hi>` value (RVAs or VAs, `-` or `..` separated).
static bool ScopeAddRange(RvaScope& sc, const std::string& tok, uint64_t base) {
    std::string t = TrimCopy(tok);
    size_t sep = t.find("..");  size_t seplen = 2;
    if (sep == std::string::npos) {
        // A leading 0x means the '-' we want is the one AFTER the first number.
        sep = t.find('-', t.rfind("0x", 2) == 0 ? 2 : 0); seplen = 1;
    }
    if (sep == std::string::npos) return false;
    uint64_t lo = 0, hi = 0;
    if (!ParseHex64(NormaliseHex(TrimCopy(t.substr(0, sep))), lo)) return false;
    if (!ParseHex64(NormaliseHex(TrimCopy(t.substr(sep + seplen))), hi)) return false;
    if (lo >= base) lo -= base;
    if (hi >= base) hi -= base;
    if (hi <= lo) return false;
    sc.ranges.push_back({ (uint32_t)lo, (uint32_t)hi });
    char d[64]; std::snprintf(d, sizeof d, "+0x%X..+0x%X", (unsigned)lo, (unsigned)hi);
    sc.descr.push_back(d);
    return true;
}

// Map a register name like "rdi" to its Capstone x86_reg, matching any width alias
// (rdi/edi/di all name the same base register at a memory operand's base slot).
static bool RegMatches(csh h, unsigned reg, const std::string& want) {
    if (!reg) return false;
    const char* n = cs_reg_name(h, reg); if (!n) return false;
    std::string a = n, b = TrimCopy(want);
    for (auto& c : a) c = (char)tolower((unsigned char)c);
    for (auto& c : b) c = (char)tolower((unsigned char)c);
    if (a == b) return true;
    // Accept width aliases: strip a leading r/e and compare the tail (rdi==edi==di).
    auto core = [](std::string s) { if (s.size() > 2 && (s[0] == 'r' || s[0] == 'e') && !isdigit((unsigned char)s[1])) s.erase(0, 1); return s; };
    return core(a) == core(b);
}

// bytesearch <module> <0xQWORD | hex bytes ...> [--dll <path>]
// NATIVE static scan: find every file offset whose bytes match a pattern. A single 0x value is
// searched as an 8-byte little-endian qword (the vtable/pointer case); explicit bytes ("A8 86 A4 80"
// or "A886A480", ?? = wildcard) are matched verbatim. Reports RVA + VA + code/data for each hit.
// (The agent's "bytesearch" ask — no bridge, no attach.)
// strsearch <module> "<text>" [--wide] [--wide-only] [--max N] [--dll <path>]
// NATIVE (no bridge/attach): find a literal string in the PE. Searches ASCII by default; --wide ALSO
// searches UTF-16LE (UE class/package names are wide, property names are ASCII); --wide-only skips ASCII.
// For each hit prints the enclosing C-string's START rva/va + section + preview — that START va is what
// code references, so pipe it straight to `ripxref <module> 0x<VA>` (code refs) or `dataxref` (reflection
// tables). This is the fast substitute for the missing Ghidra `findstr` on a --dll module (instant PE
// string scan vs a ~90s decompilegrep sweep).
static int RunStrSearch(int argc, char** argv) {
    std::string dllOverride, text; bool wide = false, ascii = true, json = false; int maxHits = 200;
    std::vector<std::string> pos;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i];
        else if (a == "--wide") wide = true;
        else if (a == "--wide-only") { wide = true; ascii = false; }
        else if (a == "--json") json = true;
        else if (a == "--max" && i + 1 < argc) maxHits = atoi(argv[++i]);
        else pos.push_back(a); }
    if (pos.size() < 2) { std::cerr << "usage: reverseme strsearch <module> \"<text>\" [--wide] [--wide-only] [--json] [--dll <path>]\n"; return rmhelp::UsageHint("strsearch"); }
    std::string moduleName = ResolveModuleName(TrimCopy(pos[0]));
    text = pos[1]; for (size_t i = 2; i < pos.size(); ++i) text += " " + pos[i];   // rejoin an unquoted phrase
    std::string path; uint64_t base = 0;
    if (!dllOverride.empty()) { path = WidenUtf8(dllOverride); if (!ReadPeImageBase(path, base)) { std::cerr << "[ERROR] can't read --dll path\n"; return 2; } NoteResolvedDll(path); }
    else if (!FindModulePath(moduleName, path, base)) { std::cerr << "[ERROR] couldn't find " << moduleName << " on disk. Pass --dll <path>.\n"; return 2; }
    std::vector<uint8_t> img; std::vector<ExSec> secs;
    if (!LoadPeImage(path, img, secs)) { std::cerr << "[ERROR] couldn't load PE image\n"; return 2; }
    auto o2sec = [&](size_t o) -> const ExSec* { for (auto& s : secs) if (o >= s.rp && o < (size_t)s.rp + s.rs) return &s; return nullptr; };
    // Encoding needle builders.
    std::vector<std::pair<std::vector<uint8_t>, const char*>> needles;
    if (ascii) { needles.push_back({ std::vector<uint8_t>(text.begin(), text.end()), "ascii" }); }
    if (wide)  { std::vector<uint8_t> w; for (char c : text) { w.push_back((uint8_t)c); w.push_back(0); } needles.push_back({ w, "utf16" }); }
    int hits = 0; bool capped = false; std::string jres;
    for (auto& nd : needles) { const auto& pat = nd.first; size_t m = pat.size(); if (!m) continue; int stride = (std::string(nd.second) == "utf16") ? 2 : 1;
        for (size_t o = 0; o + m <= img.size(); ++o) {
            if (memcmp(&img[o], pat.data(), m) != 0) continue;
            const ExSec* s = o2sec(o); if (!s || (s->ch & 0x20000000u)) continue;   // strings live in data
            // Walk back to the enclosing C-string start (past the previous terminator) — that's the xref target.
            size_t start = o; size_t lim = (size_t)s->rp;
            while (start > lim && img[start - stride] != 0) start -= stride;
            uint32_t startRva = (uint32_t)(s->va + (start - s->rp));
            // preview the string
            std::string prev; for (size_t p = start; p + (stride - 1) < img.size() && img[p] && (p - start) < 96 * (size_t)stride; p += stride) { char c = (char)img[p]; prev += (c >= 32 && c < 127) ? c : '.'; }
            if (json) { char jb[160]; snprintf(jb, sizeof jb, "%s{\"encoding\":\"%s\",\"rva\":\"0x%X\",\"va\":\"0x%llX\",\"section\":\"%s\",\"text\":\"", hits ? "," : "", nd.second, startRva, (unsigned long long)(base + startRva), s->name);
                        jres += jb; jres += JsonEsc(prev); jres += "\"}"; }
            else printf("  %-5s start RVA 0x%-7X (VA 0x%llX, %s)  \"%s\"\n", nd.second, startRva, (unsigned long long)(base + startRva), s->name, prev.c_str());
            if (++hits >= maxHits) { capped = true; if (!json) printf("  … (capped at %d)\n", maxHits); break; }
        }
    }
    if (json) { printf("{\"module\":\"%s\",\"text\":\"%s\",\"hits\":%d,\"capped\":%s,\"results\":[%s]}\n", JsonEsc(moduleName).c_str(), JsonEsc(text).c_str(), hits, capped ? "true" : "false", jres.c_str()); return 0; }
    printf("// strsearch \"%s\": %d hit(s)%s\n", text.c_str(), hits, (hits && !wide) ? "  (add --wide for UTF-16 class/package names)" : "");
    if (hits == 0) printf("//   not found as %s. Try --wide (wide class/package names), a shorter substring, or check case.\n", (ascii && wide) ? "ASCII or UTF-16" : (wide ? "UTF-16" : "ASCII"));
    else printf("//   -> code refs:  ripxref %s 0x<VA>   |   reflection-table refs:  dataxref %s 0x<VA>\n", moduleName.c_str(), moduleName.c_str());
    return 0;
}

// ---------------------------------------------------------------------------
// strings — native, offline ASCII + UTF-16LE literal scan (no bridge, no attach).
//
// WHY: `findstr` only ever went to the Ghidra bridge, so it could not answer for
// a module that is not in the project (every out-of-project `--dll` returned an
// empty result that read as "no such string"). The EXE stores its interesting
// literals as UTF-16, which a plain ASCII scan misses entirely. This is the
// correct offline backend both for a direct `strings` query and for `findstr`.
// ---------------------------------------------------------------------------
struct FoundStr { uint32_t rva; uint64_t va; const char* enc; std::string text; const char* sec; };

// Scan every section's on-disk bytes for printable runs. `includeCode` also scans
// executable sections (off by default: code bytes disassemble as garbage strings).
static bool ScanPeStrings(const std::vector<uint8_t>& img, const std::vector<ExSec>& secs, uint64_t base,
                          int minLen, bool doAscii, bool doUtf16, bool includeCode,
                          const std::string& patLower, long maxHits, std::vector<FoundStr>& out,
                          const std::string& sectionFilter = "") {
    auto printable = [](uint8_t c) { return (c >= 0x20 && c < 0x7F) || c == '\t'; };
    // Simple `a|b|c` alternation: a literal is kept if it contains ANY alternative (case-insensitive
    // substring). No pipe => single-alternative => plain substring match, exactly as before.
    std::vector<std::string> alts;
    { size_t p = 0; while (p <= patLower.size()) { size_t q = patLower.find('|', p);
        std::string a = patLower.substr(p, q == std::string::npos ? std::string::npos : q - p);
        if (!a.empty()) alts.push_back(a);
        if (q == std::string::npos) break; p = q + 1; } }
    auto matches = [&](const std::string& s) {
        if (patLower.empty() || alts.empty()) return true;
        std::string l = s; for (auto& c : l) c = (char)tolower((unsigned char)c);
        for (auto& a : alts) if (l.find(a) != std::string::npos) return true;
        return false;
    };
    for (const auto& s : secs) {
        if (!s.rs) continue;
        if (!sectionFilter.empty() && sectionFilter != s.name) continue;   // --section <name>: only this one
        if ((s.ch & 0x20000000u) && !includeCode) continue;   // skip executable unless asked
        if (!(s.ch & 0x40000000u)) continue;                  // must be readable
        size_t lo = s.rp, hi = (size_t)s.rp + s.rs;
        if (hi > img.size()) hi = img.size();
        // ASCII run scan.
        if (doAscii) {
            size_t run = 0;
            for (size_t o = lo; o <= hi; ++o) {
                bool p = (o < hi) && printable(img[o]);
                if (p) { ++run; continue; }
                if (run >= (size_t)minLen) {
                    size_t start = o - run;
                    std::string txt((const char*)&img[start], run);
                    if (matches(txt)) {
                        uint32_t rva = (uint32_t)(s.va + (start - s.rp));
                        out.push_back({ rva, base + rva, "ascii", txt, s.name });
                        if (maxHits > 0 && (long)out.size() >= maxHits) return true;
                    }
                }
                run = 0;
            }
        }
        // UTF-16LE run scan: pairs of (printable, 0x00).
        if (doUtf16) {
            size_t run = 0;
            for (size_t o = lo; o + 1 < hi; o += 2) {
                bool p = printable(img[o]) && img[o + 1] == 0;
                if (p) { ++run; continue; }
                if (run >= (size_t)minLen) {
                    size_t start = o - run * 2;
                    std::string txt; txt.reserve(run);
                    for (size_t k = 0; k < run; ++k) txt.push_back((char)img[start + k * 2]);
                    if (matches(txt)) {
                        uint32_t rva = (uint32_t)(s.va + (start - s.rp));
                        out.push_back({ rva, base + rva, "utf16", txt, s.name });
                        if (maxHits > 0 && (long)out.size() >= maxHits) return true;
                    }
                }
                run = 0;
            }
        }
    }
    return true;
}

// RunStringsCore / RunStrings are defined after LoadPeGeom (they build a PeGeom).
static long RunStringsCore(const std::string& moduleTok, const std::string& dllOverride,
                           const std::string& pattern, int minLen, bool doAscii, bool doUtf16,
                           bool includeCode, long maxHits, const std::string& sectionFilter, bool json = false);
static int RunStrings(int argc, char** argv);

static int RunByteSearch(int argc, char** argv) {
    std::string dllOverride; std::vector<std::string> pos; bool json = false;
    std::vector<std::string> rangeToks;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i];
        else if (a == "--range" && i + 1 < argc) rangeToks.push_back(argv[++i]);
        else if (a == "--json") json = true;
        else pos.push_back(a); }
    if (pos.size() < 2) { std::cerr << "usage: reverseme bytesearch <module> <0xQWORD | hex bytes ...> [--range <lo>-<hi>] [--dll <path>] [--json]\n"
                                       "       wildcards: `??` any byte, `4?` high nibble 4 / low nibble any, `?8` low nibble 8.\n"
                                       "       A single-nibble wildcard is what ModRM searches need: `mov r?x,[r?x+disp]` varies\n"
                                       "       only in the register nibbles, so `48 8B 4?` replaces 16 separate `??`-free runs\n"
                                       "       without the over-matching `??` causes.\n"; return rmhelp::UsageHint("bytesearch"); }
    std::string moduleName = ResolveModuleName(TrimCopy(pos[0]));
    // Pattern as (value, mask) per byte. mask 0xFF = exact, 0xF0 / 0x0F = one nibble fixed,
    // 0x00 = any byte. Masked-out bits are zero in `pat`, so the test is `(b & msk) == pat`.
    std::vector<int> pat, msk;
    if (pos.size() == 2 && pos[1].size() > 2 && pos[1][0] == '0' && (pos[1][1] == 'x' || pos[1][1] == 'X')
        && pos[1].find('?') == std::string::npos) {
        uint64_t v = strtoull(pos[1].c_str() + 2, nullptr, 16);
        for (int b = 0; b < 8; ++b) { pat.push_back((int)((v >> (8 * b)) & 0xFF)); msk.push_back(0xFF); } }
    else { // Robust hex: works for separate args ("48" "83"), one concatenated arg ("4883EC28"),
           // AND a single quoted arg WITH spaces ("48 83 EC 28"). Split every arg on whitespace first.
        std::vector<std::string> toks;
        for (size_t i = 1; i < pos.size(); ++i) { std::istringstream ss(pos[i]); std::string t; while (ss >> t) toks.push_back(t); }
        auto nib = [](char c) -> int {
            if (c == '?') return -1;
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -2; };
        for (auto& tk0 : toks) {
            std::string tk = tk0;
            if (tk.size() > 2 && tk[0] == '0' && (tk[1] == 'x' || tk[1] == 'X')) tk = tk.substr(2);
            if (tk == "?") { pat.push_back(0); msk.push_back(0x00); continue; }   // lone '?' = a whole wildcard byte
            // An odd nibble count used to be silently dropped, quietly shortening the pattern
            // and changing the answer. Refuse it instead.
            if (tk.empty() || (tk.size() % 2) != 0) {
                std::cerr << "[ERROR] bytesearch: '" << tk0 << "' is " << tk.size() << " nibble(s); a pattern is whole bytes.\n"
                          << "        Use `??` for a wildcard byte, `4?`/`?8` for a single-nibble wildcard.\n";
                return 1; }
            for (size_t j = 0; j + 1 < tk.size(); j += 2) {
                int hi = nib(tk[j]), lo = nib(tk[j + 1]);
                if (hi == -2 || lo == -2) {
                    std::cerr << "[ERROR] bytesearch: '" << tk0 << "' contains a character that is neither hex nor '?'.\n";
                    return 1; }
                int v = 0, mm = 0;
                if (hi >= 0) { v |= hi << 4; mm |= 0xF0; }
                if (lo >= 0) { v |= lo;      mm |= 0x0F; }
                pat.push_back(v); msk.push_back(mm);
            }
        }
    }
    if (pat.empty()) { std::cerr << "[ERROR] empty pattern\n"; return 1; }
    int wildBytes = 0, wildNibbles = 0;
    for (int mm : msk) { if (mm == 0x00) ++wildBytes; else if (mm != 0xFF) ++wildNibbles; }
    std::string path; uint64_t base = 0;
    if (!dllOverride.empty()) { path = WidenUtf8(dllOverride); if (!ReadPeImageBase(path, base)) { std::cerr << "[ERROR] can't read --dll path\n"; return 2; } NoteResolvedDll(path); }
    else if (!FindModulePath(moduleName, path, base)) { std::cerr << "[ERROR] couldn't find " << moduleName << " on disk. Pass --dll <path>.\n"; return 2; }
    std::vector<uint8_t> img; std::vector<ExSec> raw;
    if (!LoadPeImage(path, img, raw)) { std::cerr << "[ERROR] couldn't load PE image of " << moduleName << "\n"; return 2; }
    auto o2sec = [&](size_t o) -> const ExSec* { for (auto& s : raw) if (o >= s.rp && o < (size_t)s.rp + s.rs) return &s; return nullptr; };
    // --range <lo>-<hi>: restrict hits to an RVA (or VA) window. A short/common pattern otherwise
    // matches all over a big binary; this scopes it to the region under investigation.
    RvaScope scope;
    for (auto& t : rangeToks)
        if (!ScopeAddRange(scope, t, base)) { std::cerr << "[ERROR] --range: expected <lo>-<hi>, got '" << t << "'\n"; return 1; }
    size_t m = pat.size(), hits = 0; std::string out; bool bcapped = false;
    std::ostringstream jhits;
    for (size_t o = 0; o + m <= img.size(); ++o) { bool ok = true;
        for (size_t k = 0; k < m; ++k) if ((img[o + k] & (uint8_t)msk[k]) != (uint8_t)pat[k]) { ok = false; break; }
        if (!ok) continue; const ExSec* s = o2sec(o); if (!s) continue;
        uint64_t rva = (uint64_t)s->va + (o - s->rp);
        if (!scope.contains((uint32_t)rva)) continue;
        if (json) { char jb[220]; snprintf(jb, sizeof jb,
            "%s{\"rva\":\"0x%llX\",\"va\":\"0x%llX\",\"file_offset\":\"0x%llX\",\"section\":\"%s\",\"code\":%s}",
            hits ? "," : "", (unsigned long long)rva, (unsigned long long)(base + rva), (unsigned long long)o,
            s->name, (s->ch & 0x20000000) ? "true" : "false"); jhits << jb; }
        else { char b[112]; snprintf(b, sizeof b, "  rva 0x%llX   va 0x%llX   %s\n", (unsigned long long)rva, (unsigned long long)(base + rva), (s->ch & 0x20000000) ? "(code)" : "(data)"); out += b; }
        if (++hits >= 500) { bcapped = true; if (!json) out += "  … (capped at 500 hits)\n"; break; } }
    if (json) {
        printf("{\"module\":\"%s\",\"pattern_bytes\":%zu,\"hits\":%zu,\"capped\":%s,\"scope\":\"%s\",\"results\":[%s]}\n",
               JsonEsc(moduleName).c_str(), m, hits, bcapped ? "true" : "false",
               JsonEsc(scope.summary()).c_str(), jhits.str().c_str());
        return 0;
    }
    std::cout << "// bytesearch " << moduleName << ": " << hits << " hit(s) for a " << m << "-byte pattern";
    if (wildBytes || wildNibbles) std::cout << " (" << wildBytes << " wildcard byte(s), " << wildNibbles << " single-nibble wildcard(s))";
    std::cout << scope.summary() << "\n" << out;
    if (hits == 0 && m == 8) std::cout <<
        "//   0 hits for an 8-byte VA usually means the value is NOT stored on disk: it's computed at\n"
        "//   runtime (e.g. `lea rax,[rip+disp]` encodes a displacement, not the absolute) or lives in\n"
        "//   BSS (zero on disk, filled by a ctor/init). To get a subtype->instance->VTABLE table\n"
        "//   statically, use `funcwrites <the init fn>` (it follows each stored data ptr's [+0] = vtable).\n";
    return 0;
}

// readstatic <module>+<rva> [size] | <module> <addr> [size] [--dll <path>]
// NATIVE (no attach, no bridge): read bytes at a VA or RVA straight from the on-disk PE. Hex+ASCII dump
// plus a pointer-resolved qword view (each in-image qword -> its section / string). VA or RVA both work
// (>= image base treated as a VA). BSS/uninitialized regions correctly read as zero (nothing on disk).
static int RunReadStatic(int argc, char** argv) {
    std::string dllOverride; std::vector<std::string> pos;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i]; if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i]; else pos.push_back(a); }
    if (pos.empty()) { std::cerr << "usage: reverseme readstatic <module>+<rva> [size] | <module> <addr> [size] [--dll <path>]\n"; return rmhelp::UsageHint("readstatic"); }
    std::string moduleName, addrTok; uint32_t size = 64; size_t szIdx = 0;
    { std::string first = pos[0]; size_t plus = first.find('+');
      if (plus != std::string::npos) { moduleName = ResolveModuleName(TrimCopy(first.substr(0, plus))); addrTok = TrimCopy(first.substr(plus + 1)); szIdx = 1; }
      else { moduleName = ResolveModuleName(first); if (pos.size() >= 2) { addrTok = TrimCopy(pos[1]); szIdx = 2; } } }
    if (addrTok.empty()) { std::cerr << "[ERROR] no address given.\n"; return 1; }
    // Size: decimal or 0x-hex. Clamped to 1 MiB (and SAID so, rather than silently
    // falling back to the 64-byte default when an out-of-range size is asked for).
    const uint32_t kMaxRead = 0x100000;   // 1 MiB
    bool sizeClamped = false; uint64_t sizeAsked = 0;
    if (pos.size() > szIdx) {
        sizeAsked = strtoull(TrimCopy(pos[szIdx]).c_str(), nullptr, 0);
        if (sizeAsked > 0) {
            if (sizeAsked > kMaxRead) { size = kMaxRead; sizeClamped = true; }
            else size = (uint32_t)sizeAsked;
        }
    }
    std::string path; uint64_t base = 0;
    if (!dllOverride.empty()) { path = WidenUtf8(dllOverride); if (!ReadPeImageBase(path, base)) { std::cerr << "[ERROR] can't read --dll path\n"; return 2; } NoteResolvedDll(path); }
    else if (!FindModulePath(moduleName, path, base)) { std::cerr << "[ERROR] couldn't find " << moduleName << " on disk. Pass --dll <path>.\n"; return 2; }
    std::vector<uint8_t> img; std::vector<ExSec> secs;
    if (!LoadPeImage(path, img, secs)) { std::cerr << "[ERROR] couldn't load PE image of " << moduleName << "\n"; return 2; }
    uint32_t rva = 0; if (!ResolveFnArg(moduleName, path, base, addrTok, rva)) return 1;   // address OR name
    uint64_t va = base + rva;
    auto secOf = [&](uint32_t r) -> const ExSec* { for (auto& s : secs) if (r >= s.va && r < s.va + (std::max)(s.vs, s.rs)) return &s; return nullptr; };
    const ExSec* sec = secOf(rva);
    // read: real file bytes where within raw data, else 0 (BSS / uninitialized)
    std::vector<uint8_t> buf(size, 0); bool anyRaw = false;
    for (uint32_t i = 0; i < size; ++i) { uint32_t r = rva + i; const ExSec* s = secOf(r);
        if (s && (r - s->va) < s->rs && (size_t)s->rp + (r - s->va) < img.size()) { buf[i] = img[s->rp + (r - s->va)]; anyRaw = true; } }
    long long fileOff = (sec && (rva - sec->va) < sec->rs) ? (long long)sec->rp + (rva - sec->va) : -1;
    printf("// %s  read %u bytes @ va 0x%llX (rva 0x%X", moduleName.c_str(), size, (unsigned long long)va, rva);
    if (sec) printf(", %s", sec->name); else printf(", <not in any section>");
    if (fileOff >= 0) printf(", file off 0x%llX", (unsigned long long)fileOff);
    printf(")\n");
    if (sizeClamped) printf("//   (requested %llu bytes; clamped to the %u-byte readstatic maximum)\n",
                            (unsigned long long)sizeAsked, kMaxRead);
    if (!anyRaw) printf("//   (no on-disk bytes here — BSS/uninitialized: zero on disk, filled at runtime)\n");
    for (uint32_t o = 0; o < size; o += 16) {
        printf("0x%llX  ", (unsigned long long)(va + o));
        for (uint32_t k = 0; k < 16; ++k) { if (o + k < size) printf("%02X ", buf[o + k]); else printf("   "); if (k == 7) putchar(' '); }
        printf(" |");
        for (uint32_t k = 0; k < 16 && o + k < size; ++k) { uint8_t c = buf[o + k]; putchar((c >= 0x20 && c < 0x7f) ? c : '.'); }
        printf("|\n");
    }
    // 32-bit float view of 4-aligned dwords that read as an ordinary float (R15): `00 00 00 40`
    // is 2.0f, and that is usually what a constant in .rdata is.
    { std::string fl; int nf = 0;
      for (uint32_t o = 0; o + 4 <= size && nf < 32; o += 4) { uint32_t u; memcpy(&u, &buf[o], 4); if (!u) continue;
          float f; memcpy(&f, &u, 4); float a = f < 0 ? -f : f;
          if (!(a >= 1e-4f && a <= 1e7f)) continue;                        // denormal-ish / huge / NaN: not a float constant
          char b[48]; snprintf(b, sizeof b, "  +0x%02X %g", o, (double)f); fl += b; ++nf; }
      if (nf) printf("floats:%s\n", fl.c_str()); }
    std::vector<decpp::Sec> ds; for (auto& s : secs) ds.push_back({ s.va, 0u, s.rp, s.rs, s.ch });
    bool hdr = false;
    for (uint32_t o = 0; o + 8 <= size; o += 8) { uint64_t q; memcpy(&q, &buf[o], 8);
        if (q < base) continue; const ExSec* qs = secOf((uint32_t)(q - base)); if (!qs) continue;
        if (!hdr) { printf("qwords (in-image pointers resolved):\n"); hdr = true; }
        printf("  +0x%02X  0x%llX  -> %s", o, (unsigned long long)q, qs->name);
        std::string str = decpp::classifyTarget(img, ds, (uint32_t)(q - base), false); if (!str.empty()) { if (str.size() > 48) str.resize(48); printf("  \"%s\"", str.c_str()); }
        printf("\n");
    }
    return 0;
}

// ---- shared PE-geometry helper for `sections` / `addr` / static `vtable` ----
// Resolves <module> [--dll <path>] to the loaded image + section table + image base.
struct PeGeom {
    std::string moduleName;
    std::string path;
    uint64_t base = 0;
    std::vector<uint8_t> img;
    std::vector<ExSec> secs;
    const ExSec* secOf(uint32_t rva) const {
        for (auto& s : secs)
            if (rva >= s.va && rva < s.va + (std::max)(s.vs, s.rs)) return &s;
        return nullptr;
    }
    // rva -> file offset, or -1 when the rva sits past the section's raw data (BSS).
    long long fileOffOf(uint32_t rva) const {
        const ExSec* s = secOf(rva);
        if (!s || (rva - s->va) >= s->rs) return -1;
        return (long long)s->rp + (rva - s->va);
    }
    // file offset -> rva, or -1 when the offset is outside every section's raw data
    // (PE headers, or padding between sections).
    long long rvaOfFile(uint64_t fileOff) const {
        for (auto& s : secs)
            if (s.rs && fileOff >= s.rp && fileOff < (uint64_t)s.rp + s.rs)
                return (long long)s.va + (long long)(fileOff - s.rp);
        return -1;
    }
};

static bool LoadPeGeom(const std::string& moduleTok, const std::string& dllOverride, PeGeom& g) {
    g.moduleName = ResolveModuleName(moduleTok);
    if (!dllOverride.empty()) {
        g.path = WidenUtf8(dllOverride);
        if (!ReadPeImageBase(g.path, g.base)) { std::cerr << "[ERROR] can't read --dll path\n"; return false; }
        NoteResolvedDll(g.path);   // remember it so a later run auto-resolves by basename
        // The header and labels must name the file ACTUALLY parsed, not the module the caller named.
        // `iatxref A.exe --dll B.dll` otherwise prints A.exe over B.dll's data — a footgun that made
        // analysts trust the wrong module. Relabel to the real basename, and warn loudly on a mismatch.
        std::string dllBase = dllOverride; { size_t s = dllBase.find_last_of("\\/"); if (s != std::string::npos) dllBase = dllBase.substr(s + 1); }
        if (!dllBase.empty()) {
            if (!g.moduleName.empty() && LowerCopy(g.moduleName) != LowerCopy(dllBase))
                std::cerr << "[WARN] --dll parses '" << dllBase << "' but the module arg named '" << g.moduleName
                          << "'; reporting on '" << dllBase << "' (the file actually read).\n";
            g.moduleName = dllBase;
        }
    } else if (!FindModulePath(g.moduleName, g.path, g.base)) {
        std::cerr << "[ERROR] couldn't find " << g.moduleName << " on disk. Pass --dll <path>.\n"; return false;
    }
    if (!LoadPeImage(g.path, g.img, g.secs)) {
        std::cerr << "[ERROR] couldn't load PE image of " << g.moduleName << "\n"; return false;
    }
    return true;
}

// A `<module> <fn|rva>` verb should also accept the SINGLE-token combined form
// `module+0xRVA` that `func`/`explain` accept — otherwise the exact address
// string that works with `func` prints the usage block with `cases`/`reach`/…,
// which reads as "this verb is broken" rather than "wrong argument shape".
//
// PURELY ADDITIVE: it only rewrites a lone positional that contains a '+' into
// two positionals (module, rva). Anything already given as two tokens, or a
// single token with no '+', is left exactly as-is.
static void SplitCombinedModuleAddr(std::vector<std::string>& pos) {
    if (pos.size() != 1) return;
    const std::string& t = pos[0];
    size_t plus = t.find('+');
    if (plus == std::string::npos || plus == 0 || plus + 1 >= t.size()) return;
    std::string mod = TrimCopy(t.substr(0, plus));
    std::string rva = TrimCopy(t.substr(plus + 1));
    if (mod.empty() || rva.empty()) return;
    pos.clear();
    pos.push_back(mod);
    pos.push_back(rva);
}

// Shared body for `strings` and the `findstr --dll` path. Returns hit count, or -1 on load error.
static long RunStringsCore(const std::string& moduleTok, const std::string& dllOverride,
                           const std::string& pattern, int minLen, bool doAscii, bool doUtf16,
                           bool includeCode, long maxHits, const std::string& sectionFilter = "", bool json) {
    PeGeom g;
    if (!LoadPeGeom(moduleTok, dllOverride, g)) return -1;
    std::string patLower = pattern; for (auto& c : patLower) c = (char)tolower((unsigned char)c);
    std::vector<FoundStr> hits;
    ScanPeStrings(g.img, g.secs, g.base, minLen, doAscii, doUtf16, includeCode, patLower, maxHits, hits, sectionFilter);
    std::sort(hits.begin(), hits.end(), [](const FoundStr& a, const FoundStr& b) { return a.rva < b.rva; });
    if (json) {
        printf("{\"module\":\"%s\",\"pattern\":\"%s\",\"min\":%d,\"count\":%zu,\"capped\":%s,\"strings\":[", JsonEsc(g.moduleName).c_str(), JsonEsc(pattern).c_str(), minLen,
               hits.size(), (maxHits > 0 && (long)hits.size() >= maxHits) ? "true" : "false");
        for (size_t i = 0; i < hits.size(); ++i)
            printf("%s{\"encoding\":\"%s\",\"rva\":\"0x%X\",\"va\":\"0x%llX\",\"section\":\"%s\",\"text\":\"%s\"}", i ? "," : "", hits[i].enc, hits[i].rva,
                   (unsigned long long)hits[i].va, hits[i].sec, JsonEsc(hits[i].text).c_str());
        printf("]}\n");
        return (long)hits.size();
    }
    if (pattern.empty())
        printf("// strings %s : %zu literal(s) (min %d, %s)\n", g.moduleName.c_str(), hits.size(), minLen,
               doAscii && doUtf16 ? "ASCII+UTF-16" : doUtf16 ? "UTF-16" : "ASCII");
    else
        printf("// strings %s ~ \"%s\" : %zu match(es) (min %d, %s)\n", g.moduleName.c_str(), pattern.c_str(),
               hits.size(), minLen, doAscii && doUtf16 ? "ASCII+UTF-16" : doUtf16 ? "UTF-16" : "ASCII");
    for (auto& h : hits) {
        std::string prev; prev.reserve(h.text.size());
        for (char c : h.text) prev += (c == '\t') ? ' ' : c;
        printf("  %-5s RVA 0x%-7X (VA 0x%llX, %-8s)  \"%s\"\n", h.enc, h.rva,
               (unsigned long long)h.va, h.sec, prev.c_str());
    }
    if (maxHits > 0 && (long)hits.size() >= maxHits)
        printf("//   (capped at --max %ld; raise it for more)\n", maxHits);
    return (long)hits.size();
}

// strings <module> [pattern] [--dll <path>] [--min N] [--ascii] [--utf16] [--code] [--section N] [--max N]
static int RunStrings(int argc, char** argv) {
    std::string dllOverride, sectionFilter; std::vector<std::string> pos;
    int minLen = 4; bool wantAscii = false, wantUtf16 = false, includeCode = false, json = false; long maxHits = 0;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i];
        else if (a == "--json") json = true;
        else if (a == "--min" && i + 1 < argc) minLen = atoi(argv[++i]);
        else if (a == "--ascii" || a == "--ascii-only") wantAscii = true;
        else if (a == "--utf16" || a == "--unicode" || a == "--wide" || a == "--utf16-only") wantUtf16 = true;
        else if (a == "--code") includeCode = true;
        else if ((a == "--section" || a == "--sec") && i + 1 < argc) sectionFilter = argv[++i];
        else if ((a == "--max" || a == "--limit") && i + 1 < argc) maxHits = atol(argv[++i]);
        else pos.push_back(a);
    }
    if (pos.empty()) {
        std::cerr << "usage: reverseme strings <module> [pattern] [--dll <path>] [--min N]\n"
                     "                            [--ascii] [--utf16] [--code] [--section .rdata] [--max N] [--json]\n"
                     "Scan a PE's readable sections for ASCII and UTF-16LE literals (default: both).\n"
                     "With a trailing [pattern], only literals CONTAINING it (case-insensitive) are shown.\n"
                     "The pattern is a literal SUBSTRING; `a|b|c` matches any of a, b or c (no other regex).\n"
                     "--section <name> restricts the scan to one section (e.g. .rdata) to skip .data table noise.\n"
                     "This is `findstr`'s offline backend; use it directly for out-of-project modules.\n";
        return rmhelp::UsageHint("strings");
    }
    if (minLen < 1) minLen = 1;
    if (!wantAscii && !wantUtf16) { wantAscii = true; wantUtf16 = true; }   // default both
    std::string pattern;
    for (size_t i = 1; i < pos.size(); ++i) { if (!pattern.empty()) pattern += " "; pattern += pos[i]; }
    long n = RunStringsCore(pos[0], dllOverride, pattern, minLen, wantAscii, wantUtf16, includeCode, maxHits, sectionFilter, json);
    return n < 0 ? 2 : 0;
}

// ---------------------------------------------------------------------------
// Import Address Table (IAT) parsing — native, offline.
//
// WHY: with the ordinal-only exports of HNL/SNL, the only way to resolve an
// EXE->lib function edge statically is through the IAT: the import table names
// each thunk's target and pins it to a fixed slot RVA. `imports` printed neither
// the slot RVA nor a per-import call-site count, so those edges could not be
// followed. This parser is the shared backend for `imports --iat` and `iatxref`.
// ---------------------------------------------------------------------------
struct ImportEntry {
    std::string dll;
    std::string name;      // empty when imported by ordinal
    uint16_t    ordinal = 0;
    bool        byOrdinal = false;
    uint32_t    iatRva = 0;
    uint64_t    iatVa = 0;
};

static bool ParsePeImports(const PeGeom& g, std::vector<ImportEntry>& out) {
    const auto& img = g.img;
    if (img.size() < 0x40) return false;
    uint32_t e; memcpy(&e, &img[0x3C], 4);
    if ((size_t)e + 0x78 > img.size()) return false;
    if (memcmp(&img[e], "PE\0\0", 4) != 0) return false;
    uint16_t optMagic; memcpy(&optMagic, &img[e + 24], 2);   // 0x20B = PE32+
    bool is64 = (optMagic == 0x20B);
    uint32_t ddStart = e + 24 + (is64 ? 112u : 96u);          // data directories
    if ((size_t)ddStart + 16 > img.size()) return false;
    uint32_t importRva = 0; memcpy(&importRva, &img[ddStart + 1 * 8], 4);   // dir[1] = import
    if (!importRva) return false;
    auto rdAt = [&](uint32_t rva, void* dst, size_t len) -> bool {
        long long fo = g.fileOffOf(rva);
        if (fo < 0 || (size_t)fo + len > img.size()) return false;
        memcpy(dst, &img[(size_t)fo], len); return true;
    };
    auto rdCStr = [&](uint32_t rva) -> std::string {
        std::string s; for (uint32_t i = 0; i < 512; i++) { uint8_t c; if (!rdAt(rva + i, &c, 1) || !c) break; s.push_back((char)c); } return s;
    };
    for (uint32_t di = 0; di < 4096; di++) {
        uint32_t desc[5];
        if (!rdAt(importRva + di * 20, desc, 20)) break;
        uint32_t oft = desc[0], nameRva = desc[3], ft = desc[4];
        if (nameRva == 0 && ft == 0) break;
        std::string dll = nameRva ? rdCStr(nameRva) : "";
        uint32_t iltRva = oft ? oft : ft, iatRva = ft;
        if (!iltRva || !iatRva) continue;
        for (uint32_t i = 0; i < 8192; i++) {
            ImportEntry en; en.dll = dll;
            if (is64) {
                uint64_t thunk; if (!rdAt(iltRva + i * 8, &thunk, 8) || thunk == 0) break;
                en.iatRva = iatRva + i * 8; en.iatVa = g.base + en.iatRva;
                if (thunk & 0x8000000000000000ULL) { en.byOrdinal = true; en.ordinal = (uint16_t)(thunk & 0xFFFF); }
                else { uint16_t hint; rdAt((uint32_t)thunk, &hint, 2); en.name = rdCStr((uint32_t)thunk + 2); }
            } else {
                uint32_t thunk; if (!rdAt(iltRva + i * 4, &thunk, 4) || thunk == 0) break;
                en.iatRva = iatRva + i * 4; en.iatVa = g.base + en.iatRva;
                if (thunk & 0x80000000u) { en.byOrdinal = true; en.ordinal = (uint16_t)(thunk & 0xFFFF); }
                else { uint16_t hint; rdAt(thunk, &hint, 2); en.name = rdCStr(thunk + 2); }
            }
            out.push_back(en);
        }
    }
    return true;
}

// Single linear pass over EVERY executable section, bucketing each
// `FF15 [rip+d]` (call) / `FF25 [rip+d]` (jmp/tail-thunk) by the IAT slot RVA it
// targets. Landing EXACTLY on a known IAT slot is what filters coincidental
// FF15/FF25 bytes, so `validSlots` (the set of real slots) must be supplied.
// A single call site: the FF15/FF25 instruction RVA and whether it was a call (FF15) or jmp/tail-thunk (FF25).
struct IatCallSite { uint32_t insnRva; bool isJmp; };

static void ScanIatCallSites(const PeGeom& g, const std::set<uint32_t>& validSlots,
                             std::map<uint32_t, int>& countByIatRva,
                             std::map<uint32_t, std::vector<IatCallSite>>* sitesOut = nullptr) {
    for (const auto& s : g.secs) {
        if (!(s.ch & 0x20000000u) || !s.rs) continue;              // executable only
        size_t lo = s.rp, hi = (std::min)((size_t)s.rp + s.rs, g.img.size());
        for (size_t o = lo; o + 6 <= hi; o++) {
            if (g.img[o] != 0xFF) continue;
            uint8_t m = g.img[o + 1];
            if (m != 0x15 && m != 0x25) continue;                  // call/jmp [rip+disp32]
            int32_t disp; memcpy(&disp, &g.img[o + 2], 4);
            uint32_t insnRva = (uint32_t)(s.va + (o - s.rp));
            uint32_t slotRva = (uint32_t)(insnRva + 6 + (int64_t)disp);
            if (validSlots.count(slotRva)) {
                countByIatRva[slotRva]++;
                if (sitesOut) (*sitesOut)[slotRva].push_back({ insnRva, m == 0x25 });
            }
        }
    }
}

// Build a sorted [begin,end) function table from .pdata so a call-site RVA can be attributed to the
// function that CONTAINS it. .pdata RUNTIME_FUNCTION ranges are authoritative and non-overlapping, which
// is exactly what iatxref --sites needs: the enclosing function start, not a nearest-symbol guess.
static void BuildPdataFns(const PeGeom& g, std::vector<std::pair<uint32_t, uint32_t>>& fns) {
    std::vector<decpp::Sec> ds; for (auto& s : g.secs) ds.push_back({ s.va, 0u, s.rp, s.rs, s.ch });
    size_t pdOff = 0, nent = 0;
    if (decpp::pdataArray(g.img, ds, pdOff, nent))
        for (size_t i = 0; i < nent; ++i) {
            uint32_t b, e; memcpy(&b, &g.img[pdOff + i * 12], 4); memcpy(&e, &g.img[pdOff + i * 12 + 4], 4);
            if (e > b) fns.push_back({ b, e });
        }
    std::sort(fns.begin(), fns.end());
}

// Nearest preceding function that CONTAINS r; returns its begin RVA, or 0 if none contains r.
static uint32_t EnclosingFnStart(const std::vector<std::pair<uint32_t, uint32_t>>& fns, uint32_t r) {
    size_t lo = 0, hi = fns.size();
    while (lo < hi) { size_t m = (lo + hi) / 2; if (fns[m].first <= r) lo = m + 1; else hi = m; }
    if (lo > 0 && r < fns[lo - 1].second) return fns[lo - 1].first;
    return 0;
}

// imports <module> [--iat] [--xrefs] [--sites] [pattern] [--dll <path>] [--json]
static int RunImports(int argc, char** argv) {
    std::string dllOverride, pattern; std::vector<std::string> pos;
    bool json = false, wantXrefs = false, wantSites = false;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i];
        else if (a == "--json") json = true;
        else if (a == "--iat") { /* IAT columns are always shown now; kept for discoverability */ }
        else if (a == "--xrefs" || a == "--count") wantXrefs = true;
        else if (a == "--sites" || a == "--callers" || a == "--callsites") { wantSites = true; wantXrefs = true; }
        else pos.push_back(a);
    }
    if (pos.empty()) { std::cerr << "usage: reverseme imports <module> [pattern] [--xrefs] [--sites] [--dll <path>] [--json]\n"; return rmhelp::UsageHint("imports"); }
    PeGeom g;
    if (!LoadPeGeom(pos[0], dllOverride, g)) return 2;
    std::vector<ImportEntry> imps;
    ParsePeImports(g, imps);
    std::string patLower; for (size_t i = 1; i < pos.size(); ++i) { if (!patLower.empty()) patLower += " "; patLower += pos[i]; }
    for (auto& c : patLower) c = (char)tolower((unsigned char)c);
    std::map<uint32_t, int> xrefCount;
    std::map<uint32_t, std::vector<IatCallSite>> siteMap;
    std::vector<std::pair<uint32_t, uint32_t>> fns;
    if (wantXrefs) {
        std::set<uint32_t> slots; for (auto& en : imps) slots.insert(en.iatRva);
        ScanIatCallSites(g, slots, xrefCount, wantSites ? &siteMap : nullptr);
        if (wantSites) BuildPdataFns(g, fns);
    }
    auto printSites = [&](uint32_t iatRva) {
        auto sit = siteMap.find(iatRva); if (sit == siteMap.end()) return;
        std::sort(sit->second.begin(), sit->second.end(), [](const IatCallSite& a, const IatCallSite& b){ return a.insnRva < b.insnRva; });
        for (auto& s : sit->second) {
            uint32_t fb = EnclosingFnStart(fns, s.insnRva);
            std::string t = "(no .pdata function)";
            if (fb) { char o[24]; std::snprintf(o, sizeof o, "+0x%X", s.insnRva - fb); t = rmnames::For(g.moduleName, g.path, g.base).display(fb) + o; }
            printf("            %-4s +0x%-7X  in %s\n", s.isJmp ? "jmp" : "call", s.insnRva, t.c_str());
        }
    };
    auto keep = [&](const ImportEntry& en) {
        if (patLower.empty()) return true;
        std::string hay = en.name.empty() ? (en.dll + " #" + std::to_string(en.ordinal)) : (en.dll + " " + en.name);
        for (auto& c : hay) c = (char)tolower((unsigned char)c);
        return hay.find(patLower) != std::string::npos;
    };
    if (json) {
        printf("{\"module\":\"%s\",\"imports\":[", JsonEsc(g.moduleName).c_str());
        bool first = true;
        for (auto& en : imps) {
            if (!keep(en)) continue;
            printf("%s{\"dll\":\"%s\",%s\"iat_rva\":\"0x%X\",\"iat_va\":\"0x%llX\"%s",
                   first ? "" : ",", JsonEsc(en.dll).c_str(),
                   en.byOrdinal ? "" : (std::string("\"name\":\"") + JsonEsc(en.name) + "\",").c_str(),
                   en.iatRva, (unsigned long long)en.iatVa,
                   wantXrefs ? (std::string(",\"xrefs\":") + std::to_string(xrefCount.count(en.iatRva) ? xrefCount[en.iatRva] : 0)).c_str()
                             : (en.byOrdinal ? (std::string(",\"ordinal\":") + std::to_string(en.ordinal)).c_str() : ""));
            if (wantSites) {
                printf(",\"sites\":[");
                auto sit = siteMap.find(en.iatRva); bool sf = true;
                if (sit != siteMap.end())
                    for (auto& s : sit->second) {
                        uint32_t fb = EnclosingFnStart(fns, s.insnRva);
                        printf("%s{\"at\":\"0x%X\",\"kind\":\"%s\",\"fn\":\"0x%X\",\"in_fn_off\":\"0x%X\"}",
                               sf ? "" : ",", s.insnRva, s.isJmp ? "jmp" : "call", fb, fb ? s.insnRva - fb : 0);
                        sf = false;
                    }
                printf("]");
            }
            printf("}");
            first = false;
        }
        printf("]}\n");
        return 0;
    }
    // Group by DLL, preserving first-seen order.
    std::vector<std::string> dllOrder; std::map<std::string, std::vector<const ImportEntry*>> byDll;
    for (auto& en : imps) { if (!keep(en)) continue; if (!byDll.count(en.dll)) dllOrder.push_back(en.dll); byDll[en.dll].push_back(&en); }
    size_t total = 0;
    for (auto& dll : dllOrder) {
        printf("\n%s  (%zu import%s)\n", dll.c_str(), byDll[dll].size(), byDll[dll].size() == 1 ? "" : "s");
        for (auto* en : byDll[dll]) {
            ++total;
            char nm[288];
            if (en->byOrdinal) std::snprintf(nm, sizeof nm, "#%u (ordinal)", en->ordinal);
            else               std::snprintf(nm, sizeof nm, "%s", en->name.c_str());
            if (wantXrefs) {
                printf("  IAT +0x%-7X (VA 0x%llX)  %4d xref  %s\n", en->iatRva, (unsigned long long)en->iatVa,
                       xrefCount.count(en->iatRva) ? xrefCount[en->iatRva] : 0, nm);
                if (wantSites) printSites(en->iatRva);
            } else
                printf("  IAT +0x%-7X (VA 0x%llX)  %s\n", en->iatRva, (unsigned long long)en->iatVa, nm);
        }
    }
    printf("\n// %zu import(s) across %zu librar(ies)%s%s\n", total, dllOrder.size(),
           patLower.empty() ? "" : " matching pattern",
           wantXrefs ? "; xref = direct FF15/FF25 call sites to that slot" : "");
    if (!wantXrefs) printf("//   add --xrefs for the per-import call-site count, or --sites for each caller RVA + function.\n");
    else if (!wantSites) printf("//   add --sites for each caller RVA and its enclosing .pdata function.\n");
    return 0;
}

// iatxref <module> [pattern] [--sites] [--dll <path>] [--json]
// The dual of `imports --xrefs`, sorted by call-site count: ONE exec-section scan
// buckets every FF15/FF25 by IAT target, so a whole ordinal-export DLL's call
// graph edges are recovered in a single pass instead of one ~15s ripxref each.
// --sites (aka --callers) additionally prints each caller RVA and the function that
// contains it, so a 7-slot import loop no longer needs one whole-module ripxref per slot.
static int RunIatXref(int argc, char** argv) {
    std::string dllOverride, pattern; std::vector<std::string> pos; bool json = false, sites = false;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i];
        else if (a == "--json") json = true;
        else if (a == "--sites" || a == "--callers" || a == "--callsites") sites = true;
        else pos.push_back(a);
    }
    if (pos.empty()) { std::cerr << "usage: reverseme iatxref <module> [pattern] [--sites] [--dll <path>] [--json]\n"; return rmhelp::UsageHint("iatxref"); }
    PeGeom g;
    if (!LoadPeGeom(pos[0], dllOverride, g)) return 2;
    std::vector<ImportEntry> imps; ParsePeImports(g, imps);
    std::map<uint32_t, const ImportEntry*> byRva; std::set<uint32_t> slots;
    for (auto& en : imps) { byRva[en.iatRva] = &en; slots.insert(en.iatRva); }
    std::map<uint32_t, int> cnt;
    std::map<uint32_t, std::vector<IatCallSite>> siteMap;
    ScanIatCallSites(g, slots, cnt, sites ? &siteMap : nullptr);
    // Enclosing-function attribution (from .pdata) only when --sites is asked for.
    std::vector<std::pair<uint32_t, uint32_t>> fns;
    if (sites) BuildPdataFns(g, fns);
    std::string patLower; for (size_t i = 1; i < pos.size(); ++i) { if (!patLower.empty()) patLower += " "; patLower += pos[i]; }
    for (auto& c : patLower) c = (char)tolower((unsigned char)c);
    std::vector<std::pair<uint32_t, int>> rows(cnt.begin(), cnt.end());
    std::sort(rows.begin(), rows.end(), [](auto& a, auto& b) { return a.second > b.second; });
    auto label = [&](uint32_t rva) -> std::string {
        auto it = byRva.find(rva); if (it == byRva.end()) return "?";
        const ImportEntry* en = it->second;
        return en->byOrdinal ? (en->dll + " #" + std::to_string(en->ordinal)) : (en->dll + " " + en->name);
    };
    auto fnLabel = [&](uint32_t callerRva) -> std::string {
        uint32_t fb = EnclosingFnStart(fns, callerRva);
        if (!fb) return std::string("(no .pdata function)");
        char o[24]; std::snprintf(o, sizeof o, "+0x%X", callerRva - fb);
        return rmnames::For(g.moduleName, g.path, g.base).display(fb) + o;   // provider name (Names.h)
    };
    if (json) {
        printf("{\"module\":\"%s\",\"targets\":[", JsonEsc(g.moduleName).c_str());
        bool first = true;
        for (auto& r : rows) { std::string l = label(r.first); std::string ll = l; for (auto& c : ll) c = (char)tolower((unsigned char)c);
            if (!patLower.empty() && ll.find(patLower) == std::string::npos) continue;
            printf("%s{\"iat_rva\":\"0x%X\",\"import\":\"%s\",\"xrefs\":%d", first ? "" : ",", r.first, JsonEsc(l).c_str(), r.second);
            if (sites) {
                printf(",\"sites\":[");
                auto sit = siteMap.find(r.first); bool sf = true;
                if (sit != siteMap.end())
                    for (auto& s : sit->second) {
                        uint32_t fb = EnclosingFnStart(fns, s.insnRva);
                        printf("%s{\"at\":\"0x%X\",\"kind\":\"%s\",\"fn\":\"0x%X\",\"in_fn_off\":\"0x%X\"}",
                               sf ? "" : ",", s.insnRva, s.isJmp ? "jmp" : "call", fb, fb ? s.insnRva - fb : 0);
                        sf = false;
                    }
                printf("]");
            }
            printf("}");
            first = false; }
        printf("]}\n"); return 0;
    }
    printf("// iatxref %s: %zu IAT slot(s) with >=1 direct call site (of %zu imports), one exec scan\n",
           g.moduleName.c_str(), rows.size(), imps.size());
    if (sites) printf("//   --sites: each caller RVA -> enclosing .pdata function (sub_<VA>). Verify one with `ripxref %s 0x<iat VA>`.\n", g.moduleName.c_str());
    size_t shown = 0;
    for (auto& r : rows) {
        std::string l = label(r.first); std::string ll = l; for (auto& c : ll) c = (char)tolower((unsigned char)c);
        if (!patLower.empty() && ll.find(patLower) == std::string::npos) continue;
        printf("  %5d  IAT +0x%-7X  %s\n", r.second, r.first, l.c_str());
        if (sites) {
            auto sit = siteMap.find(r.first);
            if (sit != siteMap.end()) {
                std::sort(sit->second.begin(), sit->second.end(), [](const IatCallSite& a, const IatCallSite& b){ return a.insnRva < b.insnRva; });
                for (auto& s : sit->second)
                    printf("            %-4s +0x%-7X  in %s\n", s.isJmp ? "jmp" : "call", s.insnRva, fnLabel(s.insnRva).c_str());
            }
        }
        ++shown;
    }
    if (!shown) printf("//   (no matching IAT call sites)\n");
    return 0;
}

// Characteristics -> "R/W/X" style flag string (IMAGE_SCN_MEM_*).
static std::string SecFlags(uint32_t ch) {
    std::string f;
    f += (ch & 0x40000000u) ? 'R' : '-';   // MEM_READ
    f += (ch & 0x80000000u) ? 'W' : '-';   // MEM_WRITE
    f += (ch & 0x20000000u) ? 'X' : '-';   // MEM_EXECUTE
    if (ch & 0x00000080u) f += " bss";     // CNT_UNINITIALIZED_DATA
    if (ch & 0x02000000u) f += " disc";    // MEM_DISCARDABLE
    return f;
}

// sections <module> [--dll <path>]
// Print the PE section table with the ONE number hand-RE work keeps needing and PE viewers bury:
// the per-section rva->file delta (VirtualAddress - PointerToRawData). Guessing it (e.g. assuming
// 0x1000 for .rdata when it's actually 0xE00) silently reads the wrong bytes.
static int RunSections(int argc, char** argv) {
    std::string dllOverride; std::vector<std::string> pos; bool json = false;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i]; if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i]; else if (a == "--json") json = true; else pos.push_back(a); }
    if (pos.empty()) { std::cerr << "usage: reverseme sections <module> [--dll <path>] [--json]\n"; return rmhelp::UsageHint("sections"); }
    PeGeom g; if (!LoadPeGeom(pos[0], dllOverride, g)) return 2;
    if (json) {
        // Stable machine-readable form of the section table so callers stop regexing the columns.
        std::ostringstream o;
        char hb[32]; std::snprintf(hb, sizeof hb, "0x%llX", (unsigned long long)g.base);
        o << "{\"module\":\"" << JsonEsc(g.moduleName) << "\",\"image_base\":\"" << hb << "\",\"sections\":[";
        for (size_t i = 0; i < g.secs.size(); ++i) {
            const ExSec& sc = g.secs[i];
            std::string delta = "null";
            if (sc.rs) { char d[24]; std::snprintf(d, sizeof d, "\"-0x%X\"", (unsigned)(sc.va - sc.rp)); delta = d; }
            char b[420]; std::snprintf(b, sizeof b,
                "%s{\"name\":\"%s\",\"virtual_address\":\"0x%X\",\"virtual_size\":\"0x%X\",\"raw_size\":\"0x%X\","
                "\"ptr_to_raw\":\"0x%X\",\"rva_to_file_delta\":%s,\"flags\":\"%s\",\"read\":%s,\"write\":%s,\"execute\":%s}",
                i ? "," : "", sc.name, sc.va, sc.vs, sc.rs, sc.rp, delta.c_str(), SecFlags(sc.ch).c_str(),
                (sc.ch & 0x40000000u) ? "true" : "false", (sc.ch & 0x80000000u) ? "true" : "false",
                (sc.ch & 0x20000000u) ? "true" : "false");
            o << b;
        }
        o << "]}";
        printf("%s\n", o.str().c_str());
        return 0;
    }
    printf("// sections %s  (image base 0x%llX, %zu section(s))\n",
           g.moduleName.c_str(), (unsigned long long)g.base, g.secs.size());
    printf("// rva->file delta = VirtualAddress - PointerToRawData; subtract it from an RVA to get a file offset.\n");
    printf("%-9s %-10s %-10s %-10s %-12s %-12s %s\n",
           "name", "VirtAddr", "VirtSize", "RawSize", "PtrToRaw", "rva->file", "flags");
    for (auto& s : g.secs) {
        char delta[16];
        // A section with no raw data (pure BSS) has no meaningful delta.
        if (s.rs) std::snprintf(delta, sizeof delta, "-0x%X", (unsigned)(s.va - s.rp));
        else      std::snprintf(delta, sizeof delta, "(no raw)");
        printf("%-9s 0x%-8X 0x%-8X 0x%-8X 0x%-10X %-12s %s\n",
               s.name, s.va, s.vs, s.rs, s.rp, delta, SecFlags(s.ch).c_str());
    }
    printf("// convert a specific address:  addr %s 0x<rva|va>   |   addr %s file:0x<off>\n",
           g.moduleName.c_str(), g.moduleName.c_str());
    return 0;
}

// addr <module> <rva|va|file:0xNNN> [--dll <path>]
// Convert freely between RVA, VA and file offset, printing all three plus the containing section.
// A bare 0x value is a VA when it's >= the image base, otherwise an RVA; `file:0x...` forces the
// file-offset interpretation.
static int RunAddrConvert(int argc, char** argv) {
    std::string dllOverride; std::vector<std::string> pos; bool json = false;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i]; if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i]; else if (a == "--json") json = true; else pos.push_back(a); }
    if (pos.size() < 2) { std::cerr << "usage: reverseme addr <module> <rva|va|file:0xNNN> [--dll <path>] [--json]\n"; return rmhelp::UsageHint("addr"); }
    PeGeom g; if (!LoadPeGeom(pos[0], dllOverride, g)) return 2;

    std::string tok = TrimCopy(pos[1]);
    bool asFile = false;
    { std::string l = tok; for (auto& c : l) c = (char)tolower((unsigned char)c);
      if (l.rfind("file:", 0) == 0) { asFile = true; tok = tok.substr(5); }
      else if (l.rfind("off:", 0) == 0) { asFile = true; tok = tok.substr(4); }
      else if (l.rfind("raw:", 0) == 0) { asFile = true; tok = tok.substr(4); } }
    uint64_t v = 0; bool byName = false;
    bool prefixedHex = tok.size() > 2 && tok[0] == '0' && (tok[1] == 'x' || tok[1] == 'X');
    if (!ParseHex64(NormaliseHex(TrimCopy(tok)), v) || (!asFile && !prefixedHex)) {   // bare tokens: names first
        uint32_t nr = 0;                                    // a name (Names.h): treat as its RVA
        if (asFile || !ResolveFnArg(g.moduleName, g.path, g.base, tok, nr)) { if (asFile) std::cerr << "[ERROR] can't parse address '" << pos[1] << "'\n"; return 1; }
        v = nr; byName = true; }

    uint32_t rva = 0; long long fileOff = -1; const char* how = "";
    if (asFile) {
        long long r = g.rvaOfFile(v);
        if (r < 0) {
            if (json) printf("{\"module\":\"%s\",\"ok\":false,\"error\":\"file offset not inside any section raw data\"}\n",
                             JsonEsc(g.moduleName).c_str());
            else printf("// addr %s  file off 0x%llX -> not inside any section's raw data (PE headers or inter-section padding)\n",
                        g.moduleName.c_str(), (unsigned long long)v);
            return 3;
        }
        rva = (uint32_t)r; fileOff = (long long)v; how = "file offset";
    } else if (v >= g.base && v < g.base + 0x100000000ULL) {
        rva = (uint32_t)(v - g.base); fileOff = g.fileOffOf(rva); how = "VA (>= image base)";
    } else {
        rva = (uint32_t)v; fileOff = g.fileOffOf(rva); how = byName ? "name (resolved to its RVA)" : "RVA (< image base)";
    }
    const ExSec* s = g.secOf(rva);
    if (json) {
        std::ostringstream o;
        char rb[24]; std::snprintf(rb, sizeof rb, "0x%X", rva);
        char vb[32]; std::snprintf(vb, sizeof vb, "0x%llX", (unsigned long long)(g.base + rva));
        char ib[32]; std::snprintf(ib, sizeof ib, "0x%llX", (unsigned long long)v);
        char bb[32]; std::snprintf(bb, sizeof bb, "0x%llX", (unsigned long long)g.base);
        o << "{\"module\":\"" << JsonEsc(g.moduleName) << "\",\"ok\":true,\"input\":\"" << ib
          << "\",\"interpreted_as\":\"" << JsonEsc(how) << "\",\"image_base\":\"" << bb
          << "\",\"rva\":\"" << rb << "\",\"va\":\"" << vb << "\",\"file_offset\":";
        if (fileOff >= 0) { char fb[32]; std::snprintf(fb, sizeof fb, "\"0x%llX\"", (unsigned long long)fileOff); o << fb; }
        else o << "null";
        if (s) {
            char sb[256]; std::snprintf(sb, sizeof sb,
                ",\"section\":{\"name\":\"%s\",\"virtual_address\":\"0x%X\",\"virtual_size\":\"0x%X\","
                "\"raw_size\":\"0x%X\",\"ptr_to_raw\":\"0x%X\",\"flags\":\"%s\"},\"offset_in_section\":\"0x%X\"",
                s->name, s->va, s->vs, s->rs, s->rp, SecFlags(s->ch).c_str(), rva - s->va);
            o << sb;
        } else o << ",\"section\":null,\"offset_in_section\":null";
        o << "}";
        printf("%s\n", o.str().c_str());
        return 0;
    }
    if (byName) printf("// addr %s  input %s resolved to RVA 0x%X\n", g.moduleName.c_str(), tok.c_str(), rva);
    else printf("// addr %s  input 0x%llX interpreted as %s\n", g.moduleName.c_str(), (unsigned long long)v, how);
    printf("  RVA          0x%X\n", rva);
    printf("  VA           0x%llX\n", (unsigned long long)(g.base + rva));
    if (fileOff >= 0) printf("  file offset  0x%llX\n", (unsigned long long)fileOff);
    else              printf("  file offset  <none — past this section's raw data (BSS: zero on disk)>\n");
    if (s) {
        printf("  section      %s  (va 0x%X, vsize 0x%X, rawsize 0x%X, ptr 0x%X, %s)\n",
               s->name, s->va, s->vs, s->rs, s->rp, SecFlags(s->ch).c_str());
        if (s->rs) printf("  rva->file    -0x%X   (section delta)\n", (unsigned)(s->va - s->rp));
        printf("  offset in    %s+0x%X\n", s->name, rva - s->va);
    } else {
        printf("  section      <not in any section>\n");
    }
    printf("// read it:  readstatic %s 0x%llX 64\n", g.moduleName.c_str(), (unsigned long long)(g.base + rva));
    return 0;
}

// vtable <module> <rva|va> [count] [--dll <path>]      (STATIC form — no attach)
// Read N qwords from the on-disk PE and render them as vtable slots: slot index, slot offset,
// raw qword, resolved module+rva, and the function name when known. Stops early on an obviously
// invalid pointer run so you don't scroll past the end of the table into unrelated .rdata.
static int RunVtableStatic(int argc, char** argv) {
    std::string dllOverride; std::vector<std::string> pos; bool json = false;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i]; if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i]; else if (a == "--json") json = true; else pos.push_back(a); }
    if (pos.size() < 2) { std::cerr << "usage: reverseme vtable <module> <rva|va> [count] [--dll <path>] [--json]\n"; return rmhelp::UsageHint("vtable"); }
    PeGeom g; if (!LoadPeGeom(pos[0], dllOverride, g)) return 2;
    uint32_t vtRva = 0; if (!ResolveFnArg(g.moduleName, g.path, g.base, pos[1], vtRva)) return 1;   // address OR name
    uint32_t count = 24;
    if (pos.size() >= 3) { uint64_t c = strtoull(TrimCopy(pos[2]).c_str(), nullptr, 0); if (c) count = (uint32_t)(std::min<uint64_t>)(c, 4096); }

    auto rdU64 = [&](uint32_t rva, uint64_t& q) -> bool {
        long long fo = g.fileOffOf(rva);
        if (fo < 0 || (size_t)fo + 8 > g.img.size()) return false;
        memcpy(&q, &g.img[(size_t)fo], 8); return true;
    };
    // Function names: .pdata/analysis table + any project labels for this binary.
    std::string pe = WideToUtf8(g.path);
    std::map<uint32_t, std::string> nameOf;
    { NativeAnalyze::Report rep; std::string e;
      if (NativeAnalyze::Analyze(pe, rep, e))
          for (auto& fe : rep.functions) if (!fe.name.empty()) nameOf[fe.beginRva] = fe.name; }
    { std::map<uint32_t, std::string> proj;
      LoadProjectLabels(g.moduleName, g.path, g.base, proj);
      for (auto& kv : proj) nameOf[kv.first] = kv.second; }         // project labels win

    const ExSec* vtSec = g.secOf(vtRva);
    std::ostringstream js; std::string stopReason;
    if (json) {
        char vb[32]; std::snprintf(vb, sizeof vb, "0x%llX", (unsigned long long)(g.base + vtRva));
        char rb[24]; std::snprintf(rb, sizeof rb, "0x%X", vtRva);
        js << "{\"module\":\"" << JsonEsc(g.moduleName) << "\",\"rva\":\"" << rb << "\",\"va\":\"" << vb
           << "\",\"section\":" << (vtSec ? "\"" + JsonEsc(vtSec->name) + "\"" : "null") << ",\"slots\":[";
    } else {
        printf("// vtable %s +0x%X (va 0x%llX%s%s) — %u slot(s) from the on-disk PE\n",
               g.moduleName.c_str(), vtRva, (unsigned long long)(g.base + vtRva),
               vtSec ? ", " : "", vtSec ? vtSec->name : "", count);
        printf("%-5s %-8s %-20s %-28s %s\n", "slot", "off", "qword", "target", "name");
    }
    uint32_t shown = 0;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t slotRva = vtRva + i * 8;
        uint64_t q = 0;
        if (!rdU64(slotRva, q)) {
            char sr[96]; std::snprintf(sr, sizeof sr, "slot %u (+0x%X) has no on-disk bytes", i, slotRva);
            stopReason = sr;
            if (!json) printf("// stop at slot %u: +0x%X has no on-disk bytes\n", i, slotRva);
            break; }
        // Stop condition: a slot that isn't an in-image pointer into an executable section is
        // (almost always) past the end of the table. Slot 0 must be valid or this isn't a vtable.
        bool inImage = (q >= g.base && q < g.base + 0x100000000ULL);
        uint32_t tRva = inImage ? (uint32_t)(q - g.base) : 0;
        const ExSec* ts = inImage ? g.secOf(tRva) : nullptr;
        bool code = ts && (ts->ch & 0x20000000u);
        if (!code) {
            char sr[128]; std::snprintf(sr, sizeof sr, "slot %u (+0x%02X): 0x%llX is not a code pointer - end of table",
                                        i, i * 8, (unsigned long long)q);
            stopReason = sr;
            if (!json) printf("// stop at slot %u (+0x%02X): 0x%llX is not a code pointer — end of table.\n",
                              i, i * 8, (unsigned long long)q);
            break;
        }
        auto it = nameOf.find(tRva);
        if (json) {
            char b[320]; std::snprintf(b, sizeof b,
                "%s{\"slot\":%u,\"off\":\"0x%X\",\"qword\":\"0x%llX\",\"target_rva\":\"0x%X\",\"name\":\"%s\"}",
                shown ? "," : "", i, i * 8, (unsigned long long)q, tRva,
                it != nameOf.end() ? JsonEsc(it->second).c_str() : "");
            js << b;
        } else {
            char tgt[64]; std::snprintf(tgt, sizeof tgt, "%s+0x%X", g.moduleName.c_str(), tRva);
            printf("  %-3u +0x%-5X 0x%-18llX %-28s %s\n",
                   i, i * 8, (unsigned long long)q, tgt,
                   it != nameOf.end() ? it->second.c_str() : "");
        }
        shown++;
    }
    if (json) {
        js << "],\"valid_slots\":" << shown << ",\"stopped_because\":"
           << (stopReason.empty() ? std::string("null") : "\"" + JsonEsc(stopReason) + "\"") << "}";
        printf("%s\n", js.str().c_str());
        return shown ? 0 : 3;
    }
    printf("// %u valid slot(s). Decompile one:  func %s+0x<rva>\n", shown, g.moduleName.c_str());
    return shown ? 0 : 3;
}

// ---- static TLS / thread-local resolution (tls, tlsslot, ptrchain + `func`/`explain` hooks) ----
// Included here because it builds on PeGeom/LoadPeGeom/LoadProjectLabels defined above.
#include "TlsAnalysis.h"

// ---- reach / diffreach: honest reachability (direct + address-taken + thunk evidence) ----
// Also builds on PeGeom/LoadPeGeom/LoadProjectLabels/JsonEsc defined above.
#include "ReachAnalysis.h"

// ---- guards / whynot: dominating call-site preconditions + silent no-op paths ----
// Answers "it ran but did nothing". Reuses reachpp::Ctx so call-site enumeration is
// identical to what `reach` reports; users pivot between the two constantly.
#include <functional>
#include "GuardAnalysis.h"

// ---- whyreached / callsites: the per-INSTRUCTION dual of `guards`, and call sites
// ---- with their recovered ARGUMENT VALUES. Both reuse guardpp's raw-byte CFG +
// ---- dominators and reachpp's call-site index, so no two verbs can disagree.
#include "PathAnalysis.h"

// ---- cases: a dispatcher's case -> arm -> callee map, with the MSVC index bias
// ---- recovered and the jump table read by two independent readers.
#include "SwitchCases.h"

// ---- ueclasses / uestructs / ueenums: STATIC recovery of the UnrealHeaderTool
// ---- reflection tables out of .rdata/.data — class/struct layouts WITH property
// ---- offsets, which a .usmap and a UE4SS header dump do not carry.
#if !RM_NO_UNREAL
#include "UnrealReflect.h"
#endif

// vcalls <module>+<rva> [--dll <path>]
// NATIVE (no bridge): resolve VIRTUAL / indirect calls in a function to their concrete targets.
// The decompiler annotates `vt[N]` slots but can't name the target because the object's vtable
// isn't known at the call site. This tracks the MSVC singleton pattern
//   mov reg,[rip+G] ; mov reg2,[reg] ; call [reg2+disp]
// by resolving G's constructor -> the vtable it installs -> vtable[disp] = the concrete method,
// and also plain `lea reg,[vtable]; call [reg+disp]` and `call [rip+fptr]`. RTTI class names shown.
static int RunVCalls(int argc, char** argv) {
    std::string dllOverride; std::vector<std::string> pos; bool dbg = false;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i]; if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i]; else if (a == "--debug" || a == "-v") dbg = true; else pos.push_back(a); }
    if (pos.empty()) { std::cerr << "usage: reverseme vcalls <module>+<rva> | <module> <addr> [--dll <path>] [--debug]\n"; return rmhelp::UsageHint("vcalls"); }
    std::string moduleName, addrTok;
    { std::string first = pos[0]; size_t plus = first.find('+');
      if (plus != std::string::npos) { moduleName = ResolveModuleName(TrimCopy(first.substr(0, plus))); addrTok = TrimCopy(first.substr(plus + 1)); }
      else { moduleName = ResolveModuleName(first); if (pos.size() >= 2) addrTok = TrimCopy(pos[1]); } }
    std::string path; uint64_t base = 0;
    if (!dllOverride.empty()) { path = WidenUtf8(dllOverride); if (!ReadPeImageBase(path, base)) { std::cerr << "[ERROR] can't read --dll path\n"; return 2; } NoteResolvedDll(path); }
    else if (!FindModulePath(moduleName, path, base)) { std::cerr << "[ERROR] couldn't find " << moduleName << " on disk. Pass --dll <path>.\n"; return 2; }
    uint32_t rva = 0; if (!ResolveFnArg(moduleName, path, base, addrTok, rva)) return 1;   // address OR name
    std::string pe = WideToUtf8(path);
    std::vector<uint8_t> img; std::vector<ExSec> secs;
    if (!LoadPeImage(path, img, secs)) { std::cerr << "[ERROR] couldn't load PE image\n"; return 2; }
    auto secOf = [&](uint32_t r) -> const ExSec* { for (auto& s : secs) if (r >= s.va && r < s.va + (std::max)(s.vs, s.rs)) return &s; return nullptr; };
    auto rdByte = [&](uint32_t r, uint8_t& b) -> bool { const ExSec* s = secOf(r); if (!s || (r - s->va) >= s->rs) return false; size_t o = (size_t)s->rp + (r - s->va); if (o >= img.size()) return false; b = img[o]; return true; };
    auto rdQword = [&](uint32_t r, uint64_t& q) -> bool { q = 0; for (int i = 0; i < 8; ++i) { uint8_t b; if (!rdByte(r + i, b)) return false; q |= (uint64_t)b << (8 * i); } return true; };
    std::string err; NativeAnalyze::Report rep;
    if (!NativeAnalyze::Analyze(pe, rep, err)) { std::cerr << "[ERROR] analyze failed: " << err << "\n"; return 3; }
    unsigned fnStart = 0, fnEnd = 0;
    if (!NativeAnalyze::FindContainingFunction(pe, rva, fnStart, fnEnd, err) || fnEnd <= fnStart) { std::cerr << "[ERROR] no function contains 0x" << std::hex << rva << "\n"; return 3; }
    std::map<uint32_t, std::string> fnNames; for (auto& fe : rep.functions) if (!fe.name.empty()) fnNames[fe.beginRva] = fe.name;
    { std::map<uint32_t, std::string> proj; LoadProjectLabels(moduleName, path, base, proj); for (auto& kv : proj) fnNames[kv.first] = kv.second; }
    auto nameOf = [&](uint32_t r) -> std::string { auto it = fnNames.find(r); if (it != fnNames.end() && !it->second.empty()) return it->second; char b[24]; snprintf(b, sizeof b, "sub_%llX", (unsigned long long)(base + r)); return b; };
    // vtable set + RTTI names
    std::vector<NativeAnalyze::VtableHit> vts; NativeAnalyze::FindVtables(pe, 2, vts, err);
    std::map<uint32_t, const NativeAnalyze::VtableHit*> vtByRva; for (auto& v : vts) vtByRva[v.rva] = &v;
    auto isVtable = [&](uint32_t r) { return vtByRva.count(r) != 0; };
    // Structural vtable check independent of FindVtables/RTTI: target sits in a non-executable data
    // section and slot0 is a code pointer. FindVtables misses some real vtables (atypical/absent RTTI),
    // so a `lea` into [obj+0] is treated as a vtable install if it looks like one structurally.
    auto secExec = [&](uint32_t r) { const ExSec* s = secOf(r); return s && (s->ch & 0x20000000u) != 0; };
    auto isVtableLike = [&](uint32_t t) -> bool { const ExSec* s = secOf(t); if (!s || (s->ch & 0x20000000u)) return false; uint64_t q; if (!rdQword(t, q) || q < base) return false; return secExec((uint32_t)(q - base)); };
    auto vtName = [&](uint32_t vt) -> std::string { auto it = vtByRva.find(vt); if (it != vtByRva.end() && !it->second->typeName.empty()) return it->second->typeName; char b[32]; snprintf(b, sizeof b, "vtbl_%llX", (unsigned long long)(base + vt)); return b; };
    // capstone
    csh h = 0; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) { std::cerr << "[ERROR] capstone init\n"; return 4; }
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    auto ripTgt = [&](const cs_insn& in, const cs_x86_op& op) -> uint32_t { return (uint32_t)((in.address + in.size + op.mem.disp) - base); };
    // Constructor index: sweep every .pdata function once, and for each `mov [rip+G], reg` WRITE
    // record the vtable of the NEAREST PRECEDING `lea reg,[vtable]` in that function. That maps a
    // singleton global -> the vtable installed on the object stored into it (robust even for big init
    // functions that build many subsystems). FindDataXrefs misses these writes, so we scan ourselves.
    std::map<uint32_t, uint32_t> vtOfGlobalIdx;   // G -> PRIMARY vtable (installed at [obj+0] of the object stored to G)
    std::map<uint32_t, uint32_t> vtFallbackIdx;   // G -> nearest-preceding-lea vtable (weaker heuristic)
    std::set<uint32_t> allVtables;                // every vtable RVA seen (lea targets + FindVtables)
    std::map<uint32_t, std::pair<uint32_t,uint32_t>> funcToVtable;   // methodRva -> {vtableRva, slotByte}  (reverse lookup, for `this`)
    auto gpI = [](x86_reg r) -> int { switch (r) { case X86_REG_RAX:return 0; case X86_REG_RCX:return 1; case X86_REG_RDX:return 2; case X86_REG_RBX:return 3; case X86_REG_RSP:return 4; case X86_REG_RBP:return 5; case X86_REG_RSI:return 6; case X86_REG_RDI:return 7; case X86_REG_R8:return 8; case X86_REG_R9:return 9; case X86_REG_R10:return 10; case X86_REG_R11:return 11; case X86_REG_R12:return 12; case X86_REG_R13:return 13; case X86_REG_R14:return 14; case X86_REG_R15:return 15; default:return -1; } };
    bool indexed = false;
    auto buildIndex = [&]() {
        if (indexed) return; indexed = true;
        for (auto& fe : rep.functions) {
            if (fe.endRva <= fe.beginRva) continue; uint32_t len = fe.endRva - fe.beginRva; if (len > 0x30000) len = 0x30000;
            std::vector<uint8_t> cb(len); for (uint32_t k = 0; k < len; ++k) { uint8_t b; cb[k] = rdByte(fe.beginRva + k, b) ? b : 0; }
            cs_insn* g = nullptr; size_t m = cs_disasm(h, cb.data(), cb.size(), base + fe.beginRva, 0, &g); if (!m) continue;
            int64_t lastVt = -1;         // most recent vtable lea (weak fallback)
            int64_t lastPrimaryVt = -1;  // vtable from most recent `mov [reg+0], vtreg` (primary install at obj+0)
            int64_t regVt[16]; for (int r = 0; r < 16; ++r) regVt[r] = -1;
            for (size_t j = 0; j < m; ++j) { auto& dd = g[j].detail->x86;
                if (g[j].id == X86_INS_LEA && dd.op_count >= 2 && dd.operands[0].type == X86_OP_REG && dd.operands[1].type == X86_OP_MEM && dd.operands[1].mem.base == X86_REG_RIP && dd.operands[1].mem.index == X86_REG_INVALID) {
                    uint32_t t = ripTgt(g[j], dd.operands[1]); bool vt = isVtableLike(t); int di = gpI(dd.operands[0].reg); if (di >= 0) regVt[di] = vt ? (int64_t)t : -1; if (vt) { lastVt = t; allVtables.insert(t); }
                } else if (g[j].id == X86_INS_MOV && dd.op_count >= 2) {
                    cs_x86_op& o0 = dd.operands[0]; cs_x86_op& o1 = dd.operands[1];
                    if (o0.type == X86_OP_MEM && o0.mem.index == X86_REG_INVALID && o1.type == X86_OP_REG) {
                        int si = gpI(o1.reg);
                        if (o0.mem.base == X86_REG_RIP) { uint32_t t = ripTgt(g[j], o0);   // store obj -> global G
                            if (lastPrimaryVt >= 0) vtOfGlobalIdx[t] = (uint32_t)lastPrimaryVt;
                            if (lastVt >= 0 && !vtFallbackIdx.count(t)) vtFallbackIdx[t] = (uint32_t)lastVt;
                        } else if (o0.mem.disp == 0 && si >= 0 && regVt[si] >= 0) { lastPrimaryVt = regVt[si]; }   // primary vtable installed at [obj+0]
                    } else if (o0.type == X86_OP_REG) { int di = gpI(o0.reg); if (di >= 0) { if (o1.type == X86_OP_REG) { int sj = gpI(o1.reg); regVt[di] = (sj >= 0) ? regVt[sj] : -1; } else regVt[di] = -1; } }
                } else if (g[j].id == X86_INS_CALL) { for (int k : {0,1,2,8,9,10,11}) regVt[k] = -1; }
                else { for (int k = 0; k < dd.op_count; ++k) if (dd.operands[k].type == X86_OP_REG && (dd.operands[k].access & CS_AC_WRITE)) { int wi = gpI(dd.operands[k].reg); if (wi >= 0) regVt[wi] = -1; } }
            }
            cs_free(g, m);
        }
        // Reverse map methodRva -> {vtable, slot}: read each vtable's slots until a non-code qword.
        // Lets `this`-relative virtual calls resolve when the analyzed function is itself a vtable method.
        for (auto& v : vts) allVtables.insert(v.rva);
        for (uint32_t vt : allVtables) { for (uint32_t s = 0; s < 0x600; s += 8) { uint64_t q; if (!rdQword(vt + s, q) || q < base) break; uint32_t f = (uint32_t)(q - base); if (!secExec(f)) break; if (!funcToVtable.count(f)) funcToVtable[f] = { vt, s }; } }
        if (dbg) fprintf(stderr, "[dbg] ctor index: %zu precise + %zu fallback singleton maps; %zu vtables, %zu method->vtable\n", vtOfGlobalIdx.size(), vtFallbackIdx.size(), allVtables.size(), funcToVtable.size());
    };
    auto vtOfGlobal = [&](uint32_t G) -> int64_t {
        buildIndex(); auto it = vtOfGlobalIdx.find(G); int64_t res = -1;
        if (it != vtOfGlobalIdx.end()) res = (int64_t)it->second; else { auto f = vtFallbackIdx.find(G); if (f != vtFallbackIdx.end()) res = (int64_t)f->second; }
        if (dbg) fprintf(stderr, "[dbg] vtOfGlobal(0x%X) = %lld%s\n", G, (long long)res, (it != vtOfGlobalIdx.end()) ? " (precise)" : " (fallback)"); return res; };
    // main pass over the target function
    std::vector<uint8_t> code; for (uint32_t r = fnStart; r < fnEnd; ++r) { uint8_t b; code.push_back(rdByte(r, b) ? b : 0); }
    // pass 1: branch targets (to reset reg state at block boundaries)
    std::set<uint64_t> blockStarts;
    { cs_insn* ins = nullptr; size_t n = cs_disasm(h, code.data(), code.size(), base + fnStart, 0, &ins);
      for (size_t i = 0; i < n; ++i) { auto& d = ins[i].detail->x86; if ((ins[i].id >= X86_INS_JAE && ins[i].id <= X86_INS_JS) || ins[i].id == X86_INS_JMP) if (d.op_count >= 1 && d.operands[0].type == X86_OP_IMM) blockStarts.insert((uint64_t)d.operands[0].imm); }
      if (n) cs_free(ins, n); }
    // kind: 0 none, 1 vtable(val=vtRva), 2 globalObj(val=Grva holding an object ptr), 3 funcptr(val=target rva; vt/slot=origin slot), 4 typedObj(val=vtableRva of the object)
    struct RS { int kind = 0; uint32_t val = 0; uint32_t vt = 0; uint32_t slot = 0; };
    auto gpIdx = [](x86_reg r) -> int { switch (r) { case X86_REG_RAX:return 0; case X86_REG_RCX:return 1; case X86_REG_RDX:return 2; case X86_REG_RBX:return 3; case X86_REG_RSP:return 4; case X86_REG_RBP:return 5; case X86_REG_RSI:return 6; case X86_REG_RDI:return 7; case X86_REG_R8:return 8; case X86_REG_R9:return 9; case X86_REG_R10:return 10; case X86_REG_R11:return 11; case X86_REG_R12:return 12; case X86_REG_R13:return 13; case X86_REG_R14:return 14; case X86_REG_R15:return 15; default:return -1; } };
    // A trivial singleton getter `mov rax,[rip+G]; ret` returns the object ptr at G. Recognize it so a
    // `call getter` sets rax = globalObj(G) (the subsystem-accessor pattern the chat code uses).
    std::map<uint32_t, int64_t> getterCache;
    auto getterGlobal = [&](uint32_t callee0) -> int64_t {
        auto c = getterCache.find(callee0); if (c != getterCache.end()) return c->second;
        int64_t res = -1; uint32_t callee = callee0;
        for (int hop = 0; hop < 4; ++hop) {   // follow leading `jmp` thunks to the real getter
            uint8_t bb[24]; for (int k = 0; k < 24; ++k) { uint8_t b; bb[k] = rdByte(callee + k, b) ? b : 0; }
            cs_insn* g = nullptr; size_t m = cs_disasm(h, bb, 24, base + callee, 3, &g); if (!m) break;
            auto& d0 = g[0].detail->x86;
            if (g[0].id == X86_INS_JMP && d0.op_count >= 1 && d0.operands[0].type == X86_OP_IMM) { callee = (uint32_t)(d0.operands[0].imm - base); cs_free(g, m); continue; }
            if (g[0].id == X86_INS_MOV && d0.op_count >= 2 && d0.operands[0].type == X86_OP_REG && d0.operands[0].reg == X86_REG_RAX && d0.operands[1].type == X86_OP_MEM && d0.operands[1].mem.base == X86_REG_RIP && d0.operands[1].mem.index == X86_REG_INVALID) {
                if (m >= 2 && (g[1].id == X86_INS_RET || g[1].id == X86_INS_JMP)) res = (int64_t)((g[0].address + g[0].size + d0.operands[1].mem.disp) - base); }
            cs_free(g, m); break;
        }
        getterCache[callee0] = res; return res; };
    RS reg[16];
    buildIndex();   // build ctor-index + reverse method->vtable map before the pass
    // `this` (rcx) type: if the analyzed function is itself a vtable method, its `this` has that vtable.
    { auto it = funcToVtable.find(fnStart); if (it != funcToVtable.end()) { reg[1] = RS{ 4, it->second.first }; if (dbg) fprintf(stderr, "[dbg] entry rcx = typedObj vtable 0x%X (this is %s vt[%u])\n", it->second.first, vtName(it->second.first).c_str(), it->second.second / 8); } }
    // The index's dataflow resolver (IndirectFlow.h): vtables stored to a stack/heap object in this
    // function, and this-typed candidate sets. Consulted for every site the scan below can't track.
    std::map<uint32_t, std::vector<bincache::IndRec>> flowAt; iedge::Module flowMod;
    { std::vector<std::pair<uint32_t, uint32_t>> ranges; for (auto& fe : rep.functions) ranges.push_back({ fe.beginRva, fe.endRva });
      iedge::FnResult fr; if (iedge::AnalyzeOne(img, secs, base, ranges, fnStart, fnEnd, fr, &flowMod))
          for (auto& r : fr.recs) if (r.kind == iedge::K_VCALL || r.kind == iedge::K_VCAND) flowAt[r.site].push_back(r); }
    auto flowLine = [&](const cs_insn& in) -> bool {
        auto it = flowAt.find((uint32_t)(in.address - base)); if (it == flowAt.end()) return false;
        auto cls = [&](uint32_t vt) { auto c = flowMod.vtClass.find(vt); return c == flowMod.vtClass.end() ? std::string() : c->second; };
        const auto& v = it->second;
        if (v.size() == 1 && v[0].kind == iedge::K_VCALL)
            printf("  0x%llX  %s %s  = %s -> %s   [vtable stored in this function]\n", (unsigned long long)in.address, in.mnemonic, in.op_str,
                   iedge::Label(v[0], base, cls).c_str(), nameOf(v[0].dst).c_str());
        else { printf("  0x%llX  %s %s -> %zu candidate(s) (this-typed):\n", (unsigned long long)in.address, in.mnemonic, in.op_str, v.size());
            for (auto& r : v) printf("        %s  %s\n", nameOf(r.dst).c_str(), iedge::Label(r, base, cls).c_str()); }
        return true; };
    printf("// vcalls %s+0x%X  (%s)\n", moduleName.c_str(), rva, nameOf(fnStart).c_str());
    int resolved = 0, unresolved = 0;
    cs_insn* ins = nullptr; size_t n = cs_disasm(h, code.data(), code.size(), base + fnStart, 0, &ins);
    for (size_t i = 0; i < n; ++i) {
        cs_insn& in = ins[i]; auto& d = in.detail->x86;
        (void)blockStarts;   // (block-boundary reset removed: it wiped callee-saved regs that survive branches)
        // CALL resolution first (before clobber). An indirect JMP whose operand is a register or a
        // memory dereference is a TAIL-CALL dispatch (the optimiser turned `call x; ret` into `jmp x`),
        // so it is resolved exactly like a call; `jmp imm` (a plain branch) and `jmp [rip+idx*8]` (a
        // jump table, which carries an index register) fall through and are not counted.
        bool indJmp = (in.id == X86_INS_JMP && d.op_count >= 1 &&
                       (d.operands[0].type == X86_OP_REG ||
                        (d.operands[0].type == X86_OP_MEM && d.operands[0].mem.base != X86_REG_INVALID)));
        if ((in.id == X86_INS_CALL || indJmp) && d.op_count >= 1) {
            const char* K = (in.id == X86_INS_CALL) ? "call" : "tailcall";
            cs_x86_op& op = d.operands[0];
            if (op.type == X86_OP_MEM && op.mem.base == X86_REG_RIP && op.mem.index == X86_REG_INVALID) {
                uint32_t g = ripTgt(in, op); uint64_t q;   // call [rip+fptr]
                if (rdQword(g, q) && q >= base) { uint32_t t = (uint32_t)(q - base); printf("  0x%llX  %s [rip+0x%X] -> %s\n", (unsigned long long)in.address, K, g, nameOf(t).c_str()); resolved++; }
                else { printf("  0x%llX  %s [rip+0x%X]  (import/unresolved)\n", (unsigned long long)in.address, K, g); unresolved++; }
            } else if (op.type == X86_OP_MEM && op.mem.base != X86_REG_INVALID && op.mem.index == X86_REG_INVALID && op.mem.disp >= 0) {
                int bi = gpIdx(op.mem.base); uint32_t disp = (uint32_t)op.mem.disp;
                if (bi >= 0 && reg[bi].kind == 1) { uint32_t vt = reg[bi].val; uint64_t q;
                    if (rdQword(vt + disp, q) && q >= base) { uint32_t t = (uint32_t)(q - base);
                        printf("  0x%llX  %s vt[%u] (+0x%X) of %s -> %s\n", (unsigned long long)in.address, K, disp / 8, disp, vtName(vt).c_str(), nameOf(t).c_str()); resolved++; }
                    else { printf("  0x%llX  %s vt slot +0x%X of %s (slot unreadable)\n", (unsigned long long)in.address, K, disp, vtName(vt).c_str()); unresolved++; }
                } else if (flowLine(in)) resolved++;
                else { const char* thisNote = (op.mem.base == X86_REG_RCX) ? "  (this-relative — vtable not tracked)" : "  (dynamic — vtable not tracked)"; printf("  0x%llX  %s [%s+0x%X]%s\n", (unsigned long long)in.address, K, cs_reg_name(h, op.mem.base), disp, thisNote); unresolved++; }
            } else if (op.type == X86_OP_REG) {
                int bi = gpIdx(op.reg);
                if (bi >= 0 && reg[bi].kind == 3) { RS& r = reg[bi];
                    if (r.vt) printf("  0x%llX  %s %s = vt[%u] (+0x%X) of %s -> %s\n", (unsigned long long)in.address, K, cs_reg_name(h, op.reg), r.slot / 8, r.slot, vtName(r.vt).c_str(), nameOf(r.val).c_str());
                    else printf("  0x%llX  %s %s -> %s\n", (unsigned long long)in.address, K, cs_reg_name(h, op.reg), nameOf(r.val).c_str());
                    resolved++;
                } else if (flowLine(in)) resolved++;
                else { printf("  0x%llX  %s %s  (dynamic — not tracked)\n", (unsigned long long)in.address, K, cs_reg_name(h, op.reg)); unresolved++; }
            }
        }
        // update reg state
        if (in.id == X86_INS_LEA && d.op_count >= 2 && d.operands[0].type == X86_OP_REG && d.operands[1].type == X86_OP_MEM && d.operands[1].mem.base == X86_REG_RIP) {
            int di = gpIdx(d.operands[0].reg); if (di >= 0) { uint32_t t = ripTgt(in, d.operands[1]); reg[di] = isVtableLike(t) ? RS{ 1, t } : RS{}; }
        } else if (in.id == X86_INS_MOV && d.op_count >= 2) {
            cs_x86_op& o0 = d.operands[0]; cs_x86_op& s = d.operands[1];
            if (o0.type == X86_OP_MEM && o0.mem.index == X86_REG_INVALID && o0.mem.base != X86_REG_RIP && o0.mem.disp == 0 && s.type == X86_OP_REG) {
                int bi = gpIdx(o0.mem.base); int si = gpIdx(s.reg);   // local heap install: mov [obj+0], vtreg -> obj is typed
                if (bi >= 0 && si >= 0 && reg[si].kind == 1) reg[bi] = RS{ 4, reg[si].val };
            } else if (o0.type == X86_OP_REG) {
                int di = gpIdx(o0.reg);
                if (di >= 0) {
                    if (s.type == X86_OP_MEM && s.mem.index == X86_REG_INVALID) {
                        if (s.mem.base == X86_REG_RIP) { uint32_t t = ripTgt(in, s); reg[di] = isVtableLike(t) ? RS{ 1, t } : RS{ 2, t }; }
                        else { int si = gpIdx(s.mem.base); uint32_t dsp = (uint32_t)s.mem.disp;
                            if (si >= 0 && reg[si].kind == 2 && dsp == 0) { int64_t vt = vtOfGlobal(reg[si].val); reg[di] = (vt >= 0) ? RS{ 1, (uint32_t)vt } : RS{}; }
                            else if (si >= 0 && reg[si].kind == 4 && dsp == 0) { reg[di] = RS{ 1, reg[si].val }; }   // typedObj -> its vtable
                            else if (si >= 0 && reg[si].kind == 1) { uint64_t q; uint32_t vt = reg[si].val; if (rdQword(vt + dsp, q) && q >= base) { RS r; r.kind = 3; r.val = (uint32_t)(q - base); r.vt = vt; r.slot = dsp; reg[di] = r; } else reg[di] = {}; }
                            else reg[di] = {}; }
                    }
                    else if (s.type == X86_OP_REG) { int si = gpIdx(s.reg); reg[di] = (si >= 0) ? reg[si] : RS{}; }
                    else reg[di] = {};
                }
            }
        } else if (in.id == X86_INS_CALL) {
            for (int k : {0,1,2,8,9,10,11}) reg[k] = {};   // volatile regs clobbered
            if (d.op_count >= 1 && d.operands[0].type == X86_OP_IMM) { int64_t g = getterGlobal((uint32_t)(d.operands[0].imm - base)); if (g >= 0) reg[0] = RS{ 2, (uint32_t)g }; }   // rax = getter's *(G)
        }
        else { for (int k = 0; k < d.op_count; ++k) if (d.operands[k].type == X86_OP_REG && (d.operands[k].access & CS_AC_WRITE)) { int wi = gpIdx(d.operands[k].reg); if (wi >= 0) reg[wi] = {}; } }
    }
    if (n) cs_free(ins, n);
    cs_close(&h);
    printf("// %d resolved, %d unresolved indirect call(s)\n", resolved, unresolved);
    return 0;
}

// ---- decompile-grep + callchain (native pseudo-C text search) ----
// Decompile one function, guarded against a decompiler access-violation (SEH is per-thread, so a bad
// function can't abort a whole-binary grep). No C++ unwinding objects live in the __try scope.
// SEH-only wrapper around the raw decompile (no C++ unwinding objects in the __try scope).
static bool SafeDecompileRaw(const std::string& pe, uint32_t rva, uint32_t maxBytes, std::string& out) {
    bool ok = false;
    // Linux: the platform_compat SEH macros can't be used here — libstdc++'s
    // <bits/exception_defines.h> (pulled in by <iostream> etc.) redefines
    // __try to `try` while leaving __except mapped to `else`, which won't
    // compile. Use C++ try/catch (same behavior change as NativeDecompile.cpp:
    // a genuine hardware fault is no longer isolated to this call).
    try { ok = NativeDecompile::Decompile(pe, rva, maxBytes, pe, /*pseudo*/true, /*clean*/true, /*pretty*/true, /*withContext*/false, /*noBridge*/true, out); }
    catch (...) { ok = false; }
    return ok;
}
// Decompile + the SAME reconstruction passes `func` runs — critically decpp::postProcess, which
// INLINES string/global references. Without it, grep never sees string literals (they stay as raw
// [g_XXXX] refs), so any string-pattern search silently returns 0. img/secs are the shared read-only
// PE image (loaded once by the caller); postProcess/readability only read them + mutate `out`, so
// they're safe to run in the parallel workers.
// The post-passes index into the PE image at offsets computed from decoded operands. A malformed
// jump table / truncated section makes that an out-of-range read, which is an ACCESS VIOLATION, not
// a C++ exception — the old `catch (...)` here never saw it and the whole sweep died. SEH-only
// wrapper: no C++ objects requiring unwinding may live in the __try scope, so `opt` is a parameter.
static void SafePostPasses(std::string& out, const std::vector<uint8_t>& img,
                           const std::vector<decpp::Sec>& secs, uint64_t base,
                           uint32_t rva, uint32_t fnEnd, const decpp::Opts& opt) {
    // C++ try/catch, not the platform_compat SEH macros (see SafeDecompileRaw).
    try {
        decpp::postProcess(out, img, secs, base, rva, fnEnd, opt);  // inline strings/globals, fields, jump tables…
        decpp::readability(out, /*maxLevel*/true);
        decfin::Finish(out, g_decompAnnotate);
    } catch (...) { }
}
static bool SafeDecompile(const std::string& pe, uint32_t rva,
                          const std::vector<uint8_t>& img, const std::vector<decpp::Sec>& secs,
                          uint64_t base, std::string& out) {
    uint32_t trueEnd = img.empty() ? 0 : decpp::coalescePdataExtent(img, secs, rva);
    uint32_t maxBytes = (trueEnd > rva) ? (trueEnd - rva) : 0;
    if (!SafeDecompileRaw(pe, rva, maxBytes, out) || out.empty()) return false;
    if (!img.empty()) {
        uint32_t fnEnd = (trueEnd > rva) ? trueEnd : rva;
        decpp::Opts opt{};
        try { SafePostPasses(out, img, secs, base, rva, fnEnd, opt); } catch (...) {}
    }
    return true;
}
struct GrepHit { uint32_t rva; std::string name; std::vector<std::string> lines; };
// Honest accounting for a sweep. `attempted` is what the workers actually got to, `total` is what was
// asked for; `undecodable` counts functions the decompiler could not produce text for. A sweep that
// stops early (--max cap, or a worker that died) MUST be reportable as such — an answer that looks
// complete but covered 2/3 of the binary is the exact failure mode this tool refuses to have.
struct GrepStats { size_t total = 0, attempted = 0, undecodable = 0; bool capped = false; double seconds = 0.0; };
// decompile `rva`, collect lines matching `pat` (literal) or `re` (regex), with `ctx` context lines.
// Returns false when the function could not be decompiled at all (caller counts it as undecodable).
static bool GrepOneFn(const std::string& pe, uint32_t rva, const std::string& name,
                      const std::vector<uint8_t>& img, const std::vector<decpp::Sec>& secs, uint64_t base,
                      const std::string& pat, const std::regex* re, int ctx, std::vector<GrepHit>& out) {
    std::string txt; if (!SafeDecompile(pe, rva, img, secs, base, txt) || txt.empty()) return false;
    std::vector<std::string> lines; size_t p = 0;
    while (p <= txt.size()) { size_t nl = txt.find('\n', p); std::string ln = txt.substr(p, nl == std::string::npos ? std::string::npos : nl - p);
        if (!ln.empty() && ln.back() == '\r') ln.pop_back(); lines.push_back(ln); if (nl == std::string::npos) break; p = nl + 1; }
    GrepHit hit; hit.rva = rva; hit.name = name; std::set<int> shown;
    for (int i = 0; i < (int)lines.size(); ++i) {
        bool m = false; try { m = re ? std::regex_search(lines[i], *re) : (lines[i].find(pat) != std::string::npos); } catch (...) {}
        if (!m) continue;
        int lo = (std::max)(0, i - ctx), hi = (std::min)((int)lines.size() - 1, i + ctx);
        for (int k = lo; k <= hi; ++k) { if (!shown.insert(k).second) continue; hit.lines.push_back((k == i ? "  > " : "    ") + lines[k]); }
    }
    if (!hit.lines.empty()) out.push_back(std::move(hit));
    return true;
}
// Parallel grep over a set of function rvas. Warms the process-wide PE cache single-threaded first,
// then fans out. Stops accepting new work once `maxHits` matching functions are found (0 = unlimited).
static std::vector<GrepHit> GrepDecompileSet(const std::string& pe, uint64_t base,
        const std::vector<uint8_t>& img, const std::vector<decpp::Sec>& secs,
        const std::vector<uint32_t>& rvas, const std::map<uint32_t, std::string>& names,
        const std::string& pat, bool useRegex, int ctx, int maxHits, int jobs, bool progress,
        GrepStats* stats = nullptr) {
    auto nameOf = [&](uint32_t r) -> std::string { auto it = names.find(r); if (it != names.end() && !it->second.empty()) return it->second;
        char b[24]; snprintf(b, sizeof b, "sub_%llX", (unsigned long long)(base + r)); return b; };
    std::regex re; const std::regex* rep = nullptr;
    if (useRegex) { try { re = std::regex(pat, std::regex::ECMAScript | std::regex::optimize); rep = &re; } catch (...) { fprintf(stderr, "[warn] bad regex; falling back to literal match\n"); } }
    std::vector<GrepHit> hits; std::mutex mx; std::atomic<size_t> next{ 1 }; std::atomic<int> found{ 0 }; std::atomic<size_t> done{ 0 };
    std::atomic<size_t> bad{ 0 };
    // A long sweep with no ETA is indistinguishable from a hung one — `--jobs 1` was reported
    // as "did not finish in 10 minutes" when it was simply ~16x slower than the default and
    // said nothing about it. Project from the measured rate instead of leaving it to guesswork.
    const auto t0 = std::chrono::steady_clock::now();
    if (stats) { stats->total = rvas.size(); stats->attempted = 0; stats->undecodable = 0; stats->capped = false; }
    if (rvas.empty()) return hits;
    { std::vector<GrepHit> w; if (!GrepOneFn(pe, rvas[0], nameOf(rvas[0]), img, secs, base, pat, rep, ctx, w)) ++bad; done = 1;   // warm PE cache single-threaded
      for (auto& h : w) hits.push_back(std::move(h)); found = (int)hits.size(); }
    auto worker = [&]() {
        for (;;) { if (maxHits > 0 && found.load() >= maxHits) return; size_t i = next.fetch_add(1); if (i >= rvas.size()) return;
            std::vector<GrepHit> w; if (!GrepOneFn(pe, rvas[i], nameOf(rvas[i]), img, secs, base, pat, rep, ctx, w)) ++bad;
            size_t d = ++done;
            if (progress && (d % 500 == 0)) {
                const double el = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
                const double eta = (d && el > 0.5) ? el * ((double)rvas.size() - (double)d) / (double)d : 0.0;
                fprintf(stderr, "  scanned %zu/%zu  (%.0fs elapsed, ~%.0fs remaining)      \r", d, rvas.size(), el, eta);
            }
            if (!w.empty()) { std::lock_guard<std::mutex> lk(mx); for (auto& h : w) { hits.push_back(std::move(h)); ++found; } } }
    };
    int J = jobs < 1 ? 1 : jobs;
    if (J == 1) worker();
    else { std::vector<std::thread> ts; for (int t = 0; t < J; ++t) ts.emplace_back(worker); for (auto& t : ts) t.join(); }
    if (progress) fprintf(stderr, "%70s\r", "");
    std::sort(hits.begin(), hits.end(), [](const GrepHit& a, const GrepHit& b) { return a.rva < b.rva; });
    if (maxHits > 0 && (int)hits.size() > maxHits) hits.resize(maxHits);
    if (stats) { stats->attempted = done.load(); stats->undecodable = bad.load();
                 stats->capped = (maxHits > 0 && found.load() >= maxHits);
                 stats->seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count(); }
    return hits;
}
static void ParseGrepFlags(std::vector<std::string>& pos, int argc, char** argv, int start,
        bool& useRegex, bool& noProject, std::string& dllOverride, std::string& nameFilter,
        int& maxHits, int& ctx, int& jobs, std::string& grepPat) {
    for (int i = start; i < argc; ++i) { std::string a = argv[i];
        if (a == "--regex") useRegex = true; else if (a == "--no-project") noProject = true;
        else if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i];
        else if (a == "--name" && i + 1 < argc) nameFilter = argv[++i];
        else if (a == "--grep" && i + 1 < argc) grepPat = argv[++i];
        else if ((a == "--max" || a == "--max-matches") && i + 1 < argc) maxHits = atoi(argv[++i]);
        else if ((a == "--context" || a == "-C") && i + 1 < argc) ctx = atoi(argv[++i]);
        else if (a == "--jobs" && i + 1 < argc) jobs = atoi(argv[++i]);
        else pos.push_back(a); }
}
static int DefaultJobs(int jobs) { if (jobs > 0) return jobs > 32 ? 32 : jobs;
    // REVERSEME_JOBS env caps worker threads globally (throttle without --jobs).
    { const char* b = getenv("REVERSEME_JOBS");
      if (b && *b) { int e = atoi(b); if (e > 0) return e > 32 ? 32 : e; } }
    // Conservative default: use at most HALF the cores, capped at 8, so a big sweep
    // never pegs the whole PC. (Override up with --jobs or REVERSEME_JOBS when idle.)
    unsigned hw = std::thread::hardware_concurrency(); int j = hw > 3 ? (int)(hw / 2) : 1; return j > 8 ? 8 : j; }

// decompilegrep <module> "<pattern>" [--regex] [--name <substr>] [--max N] [--context K] [--jobs J] [--dll <path>]
// NATIVE: decompile every function (in-process, parallel) and grep the pseudo-C for <pattern>. Literal
// substring by default (so "|= 0x20" just works); --regex for ECMAScript. Reports each matching fn + lines.
static int RunDecompileGrep(int argc, char** argv) {
    bool useRegex = false, noProject = false; std::string dllOverride, nameFilter, grepUnused; int maxHits = 0, ctx = 0, jobs = 0;
    std::vector<std::string> pos; ParseGrepFlags(pos, argc, argv, 2, useRegex, noProject, dllOverride, nameFilter, maxHits, ctx, jobs, grepUnused);
    if (pos.size() < 2) { std::cerr << "usage: reverseme decompilegrep <module> \"<pattern>\" [--regex] [--name <substr>] [--max N] [--context K] [--jobs J] [--dll <path>]\n"; return rmhelp::UsageHint("decompilegrep"); }
    std::string moduleName = ResolveModuleName(TrimCopy(pos[0]));
    // an option the parser did not take would otherwise be glued into the pattern (`"return 0 --json"`) and match nothing
    for (size_t i = 1; i < pos.size(); ++i)
        if (pos[i].size() > 2 && pos[i].compare(0, 2, "--") == 0 && pos[i] != "--all-huge") {
            std::cerr << "[ERROR] decompilegrep: unknown option " << pos[i] << " (quote a pattern that starts with --)\n";
            return rmhelp::UsageHint("decompilegrep");
        }
    std::string pattern; for (size_t i = 1; i < pos.size(); ++i) { if (pos[i] == "--all-huge") continue; if (!pattern.empty()) pattern += " "; pattern += pos[i]; }
    std::string path; uint64_t base = 0;
    if (!dllOverride.empty()) { path = WidenUtf8(dllOverride); if (!ReadPeImageBase(path, base)) { std::cerr << "[ERROR] can't read --dll path\n"; return 2; } NoteResolvedDll(path); }
    else if (!FindModulePath(moduleName, path, base)) { std::cerr << "[ERROR] couldn't find " << moduleName << " on disk. Pass --dll <path>.\n"; return 2; }
    std::string pe = WideToUtf8(path); std::string err;
    NativeAnalyze::Report rep; if (!NativeAnalyze::Analyze(pe, rep, err)) { std::cerr << "[ERROR] analyze failed: " << err << "\n"; return 3; }
    std::map<uint32_t, std::string> names; for (auto& fe : rep.functions) if (!fe.name.empty()) names[fe.beginRva] = fe.name;
    if (!noProject) { std::map<uint32_t, std::string> proj; LoadProjectLabels(moduleName, path, base, proj); for (auto& kv : proj) names[kv.first] = kv.second; }
    auto lower = [](std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s; }; std::string nf = lower(nameFilter);
    std::vector<uint32_t> rvas;
    for (auto& fe : rep.functions) { if (!nf.empty()) { auto it = names.find(fe.beginRva); std::string nm = it != names.end() ? lower(it->second) : ""; if (nm.find(nf) == std::string::npos) continue; } rvas.push_back(fe.beginRva); }
    // RUNAWAY GUARD: an UNSCOPED decompilegrep over a HUGE binary (e.g. the ~100k-fn
    // MCC exe) decompiles every function across all worker threads for many minutes
    // and lags the whole PC. Refuse it unless the caller scopes it (--name to filter
    // functions, --max to bound matches) or explicitly opts in with --all-huge.
    {
        const size_t kHugeSweep = 25000;
        bool hasAllHuge = false; for (int i = 2; i < argc; ++i) if (std::string(argv[i]) == "--all-huge") hasAllHuge = true;
        if (rvas.size() > kHugeSweep && nf.empty() && maxHits <= 0 && !hasAllHuge) {
            std::cerr << "[ERROR] decompilegrep would decompile " << rvas.size()
                      << " functions (huge binary) — an unscoped whole-binary sweep pins the CPU for a long time and lags the PC.\n"
                         "        Scope it first: --name <substr> to filter functions, and/or --max <N> to bound matches (also try a smaller --jobs).\n"
                         "        Override with --all-huge only if you truly intend to sweep the entire binary.\n";
            return 5;
        }
    }
    jobs = DefaultJobs(jobs);
    std::vector<uint8_t> gImg; std::vector<ExSec> gRaw; std::vector<decpp::Sec> gSecs;   // load once for string/global inlining
    if (LoadPeImage(path, gImg, gRaw)) for (auto& s : gRaw) gSecs.push_back({ s.va, 0u, s.rp, s.rs, s.ch });
    fprintf(stderr, "// decompilegrep %s: scanning %zu functions for \"%s\" (%d jobs)…\n", moduleName.c_str(), rvas.size(), pattern.c_str(), jobs);
    GrepStats st;
    auto hits = GrepDecompileSet(pe, base, gImg, gSecs, rvas, names, pattern, useRegex, ctx, maxHits, jobs, true, &st);
    // COVERAGE FIRST. "12 matching functions" means nothing without "…out of 14674 scanned"; a sweep
    // that only got through part of the binary and reports a bare count is a confidently-wrong answer.
    const bool partial = (st.attempted < st.total) && !st.capped;
    printf("// decompilegrep %s \"%s\": %zu matching function(s)%s\n", moduleName.c_str(), pattern.c_str(), hits.size(), st.capped ? " (capped by --max)" : "");
    printf("// coverage: %zu/%zu function(s) scanned in %.0fs with %d job(s)%s", st.attempted, st.total, st.seconds, jobs,
           st.capped ? " (stopped early: --max reached)" : "");
    if (st.undecodable) printf(", %zu could not be decompiled (counted as NO-ANSWER, not as no-match)", st.undecodable);
    printf("\n");
    if (partial)
        printf("// !! INCOMPLETE: %zu function(s) were never scanned. This result is a LOWER BOUND, not the answer.\n",
               st.total - st.attempted);
    for (auto& h : hits) { printf("\n%s  (%s+0x%X)\n", h.name.c_str(), moduleName.c_str(), h.rva); for (auto& l : h.lines) printf("%s\n", l.c_str()); }
    if (partial) {
        fprintf(stderr, "[ERROR] decompilegrep covered only %zu/%zu functions — reporting a partial sweep as a failure.\n",
                st.attempted, st.total);
        return 4;
    }
    return 0;
}

// ripxref <module> <addr> [--in <fn|rva>] [--range <lo>-<hi>] [--dll <path>] [--max N]
// NATIVE code-xref: find every instruction that REFERENCES the target address — RIP-relative operand
// (lea/mov [rip+disp], the way code touches globals/strings/vtables) or a direct call/jmp — and the
// function containing it. Fills the gap Ghidra `xref` leaves on out-of-project --dll binaries, where
// bytesearch can't help (all code refs are RIP-relative, not absolute pointers).
static int RunRipXref(int argc, char** argv) {
    std::string dllOverride; std::vector<std::string> pos; int maxHits = 0; bool json = false;
    int printLimit = 200; bool printAll = false;    // text output: sites PRINTED (all still counted)
    std::vector<std::string> inToks, rangeToks;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i];
        else if (a == "--in" && i + 1 < argc) inToks.push_back(argv[++i]);
        else if (a == "--range" && i + 1 < argc) rangeToks.push_back(argv[++i]);
        else if (a == "--json") json = true;
        else if ((a == "--max" || a == "--max-matches") && i + 1 < argc) maxHits = atoi(argv[++i]);
        else if (a == "--limit" && i + 1 < argc) printLimit = atoi(argv[++i]);
        else if (a == "--all") printAll = true;
        else pos.push_back(a); }
    // Accept the single-token combined form `module+0xRVA` that func/cases accept, so the exact
    // address string that works with `func` is not rejected here as "wrong argument shape".
    SplitCombinedModuleAddr(pos);
    if (pos.size() < 2) { std::cerr << "usage: reverseme ripxref <module> <addr|rva> [--in <fn|rva>] [--range <lo>-<hi>] [--dll <path>] [--max N] [--json]\n"; return rmhelp::UsageHint("ripxref"); }
    std::string moduleName = ResolveModuleName(TrimCopy(pos[0]));
    std::string path; uint64_t base = 0;
    if (!dllOverride.empty()) { path = WidenUtf8(dllOverride); if (!ReadPeImageBase(path, base)) { std::cerr << "[ERROR] can't read --dll path\n"; return 2; } NoteResolvedDll(path); }
    else if (!FindModulePath(moduleName, path, base)) { std::cerr << "[ERROR] couldn't find " << moduleName << " on disk. Pass --dll <path>.\n"; return 2; }
    uint64_t tv = 0;
    if (!ResolveAddrArg(moduleName, path, base, pos[1], tv)) return 1;
    bool rebased = false; uint32_t wantRva = ResolveModuleRva(tv, base, rebased);
    if (rebased && !json) printf("// note: 0x%llX is >4GB above the preferred base 0x%llX (relocated load VA); using low 32 bits as RVA -> +0x%X (preferred VA 0x%llX)\n",
        (unsigned long long)tv, (unsigned long long)base, wantRva, (unsigned long long)(base + wantRva));
    std::vector<uint8_t> img; std::vector<ExSec> secs;
    if (!LoadPeImage(path, img, secs)) { std::cerr << "[ERROR] couldn't load PE image\n"; return 2; }
    std::string pe = WideToUtf8(path); std::string err;
    NativeAnalyze::Report rep; NativeAnalyze::Analyze(pe, rep, err);   // best-effort; used only to name the containing fn
    std::map<uint32_t, std::string> names; for (auto& fe : rep.functions) if (!fe.name.empty()) names[fe.beginRva] = fe.name;
    { std::map<uint32_t, std::string> proj; LoadProjectLabels(moduleName, path, base, proj); for (auto& kv : proj) names[kv.first] = kv.second; }
    std::vector<std::pair<uint32_t, uint32_t>> fns; for (auto& fe : rep.functions) fns.push_back({ fe.beginRva, fe.endRva });
    std::sort(fns.begin(), fns.end());
    // Scope (--in / --range): only report referencing sites inside the named function or RVA range.
    RvaScope scope;
    if (!inToks.empty() || !rangeToks.empty()) {
        std::vector<decpp::Sec> dsecs; for (auto& s : secs) dsecs.push_back({ s.va, 0u, s.rp, s.rs, s.ch });
        std::map<std::string, uint32_t> byName;
        for (auto& kv : names) { std::string l = rmnames::Bare(kv.second); for (auto& c : l) c = (char)tolower((unsigned char)c); byName[l] = kv.first; }
        for (auto& t : inToks)
            if (!ScopeAddIn(scope, t, base, img, dsecs, byName)) { std::cerr << "[ERROR] --in: can't resolve '" << t << "'\n"; return 1; }
        for (auto& t : rangeToks)
            if (!ScopeAddRange(scope, t, base)) { std::cerr << "[ERROR] --range: expected <lo>-<hi>, got '" << t << "'\n"; return 1; }
    }
    // P0.2: attribute each referencing site to its owning function even when the analyzer
    // never indexed it. `call sub_18051C4D0  in (no function)+0x0` forced a manual
    // back-mapping of the single caller that mattered.
    std::vector<decpp::Sec> odsecs; for (auto& s2 : secs) odsecs.push_back({ s2.va, 0u, s2.rp, s2.rs, s2.ch });
    auto containing = [&](uint32_t r) -> fieldpp::Owner {
        return fieldpp::resolveOwner(img, odsecs, fns, scope, r, /*allowNearest=*/true); };
    auto nameOf = [&](uint32_t b) -> std::string { auto it = names.find(b); if (it != names.end() && !it->second.empty()) return it->second;
        char t[24]; snprintf(t, sizeof t, "sub_%llX", (unsigned long long)(base + b)); return t; };
    auto secOf = [&](uint32_t r) -> const ExSec* { for (auto& s : secs) if (r >= s.va && r < s.va + (std::max)(s.vs, s.rs)) return &s; return nullptr; };
    csh h = 0; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) { std::cerr << "[ERROR] capstone init\n"; return 4; }
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    int hitCount = 0; bool capped = false; std::string jsites;
    // Authoritative code coverage: iterate EVERY .pdata RUNTIME_FUNCTION range, unioned with rep.functions
    // (for code lacking unwind data). Analyze()'s function list alone misses functions, so references that
    // live inside those functions (e.g. a `mov rax,[rip+d]` global read) were invisible → false "0 sites".
    // Merge contiguous/overlapping ranges so a split (chained-.pdata) function is disassembled once.
    std::vector<std::pair<uint32_t, uint32_t>> ranges;
    { std::vector<decpp::Sec> ds; for (auto& s : secs) ds.push_back({ s.va, 0u, s.rp, s.rs, s.ch });
      size_t pdOff = 0, nent = 0;
      if (decpp::pdataArray(img, ds, pdOff, nent))
          for (size_t i = 0; i < nent; ++i) { uint32_t b, e; memcpy(&b, &img[pdOff + i * 12], 4); memcpy(&e, &img[pdOff + i * 12 + 4], 4); if (e > b) ranges.push_back({ b, e }); }
      for (auto& fe : rep.functions) if (fe.endRva > fe.beginRva) ranges.push_back({ fe.beginRva, fe.endRva }); }
    // SCAN EXECUTABLE SECTIONS, NOT JUST KNOWN FUNCTIONS. .pdata + rep.functions leaves real code
    // unscanned - switch/jump-table continuations and hand-written stubs frequently have NO unwind
    // entry. Reproduced on MCC-Win64-Shipping.exe: the `lea rcx,[rip+..]` at +0x1E4C4C that references
    // the title-DLL path strings lives in such a gap, so every one of those strings reported
    // "0 referencing site(s)" - read as proof of absence when the scan had simply never looked.
    // .pdata is still used for ATTRIBUTION (containing()/ownerSuffix); it is just no longer the
    // gate on WHAT gets disassembled. Garbage decoded out of embedded data cannot create a false
    // positive here because a hit requires the operand to resolve to exactly the requested RVA.
    for (auto& s : secs)
        if ((s.ch & 0x20000000u) && s.rs)                      // IMAGE_SCN_MEM_EXECUTE
            ranges.push_back({ s.va, s.va + (std::min)(s.vs ? s.vs : s.rs, s.rs) });
    std::sort(ranges.begin(), ranges.end());
    std::vector<std::pair<uint32_t, uint32_t>> merged;
    for (auto& r : ranges) { if (!merged.empty() && r.first <= merged.back().second) { if (r.second > merged.back().second) merged.back().second = r.second; } else merged.push_back(r); }
    // CHUNK, DO NOT TRUNCATE. This used to be `if (e - b > 0x40000) e = b + 0x40000;` - but the ranges
    // above are MERGED first, so a densely-packed .text collapses into ONE multi-megabyte range and the
    // clamp then discarded everything past its first 256 KB. Result: silent false "0 referencing site(s)"
    // for any reference living further in - reproduced on MCC-Win64-Shipping.exe, where all seven
    // title-DLL path strings referenced from +0x1E4C28 reported zero. A zero from this verb is read as
    // proof of absence, so a truncation here is a correctness bug, not a performance knob.
    // Now: walk the whole range in windows, overlapping by 16 bytes so an instruction straddling a
    // window edge is still decoded (duplicate hits at the seam are suppressed by seenHit).
    std::set<uint32_t> seenHit;
    // COVERAGE ACCOUNTING. A "0 referencing site(s)" answer is routinely read as proof of absence, so
    // this verb must be able to say whether it actually LOOKED. Track the bytes really disassembled
    // inside the active scope; if that is zero we report NOT-SCANNED instead of a bare zero.
    // ...and count what was ACTUALLY DECODED, not what we intended to decode. `scannedBytes += clen`
    // credited the full window even when cs_disasm bailed on byte 3 of 262144, so the banner
    // ("scanned 7921388 bytes across 31 windows") was itself fabricated evidence — the exact sin
    // this accounting was added to prevent. decodedBytes is advanced only by instructions capstone
    // really produced; resyncs counts how often it choked.
    uint64_t scannedBytes = 0, decodedBytes = 0; size_t scannedWindows = 0, resyncs = 0;
    for (auto& fe : merged) {
        if (capped) break;
        uint32_t rb = fe.first, re_ = fe.second; if (re_ <= rb) continue;
        if (!scope.overlaps(rb, re_)) continue;                                          // outside --in/--range
      for (uint32_t b = rb; b < re_ && !capped; ) {
        uint32_t e = ((re_ - b) > 0x40000u) ? (b + 0x40000u) : re_;
        const ExSec* s = secOf(b);
        if (!s || !(s->ch & 0x20000000u)) { b = e; continue; }
        uint32_t off = b - s->va; if (off >= s->rs) { b = e; continue; }
        size_t fo = (size_t)s->rp + off; size_t clen = (std::min)((size_t)(e - b), (size_t)(s->rs - off));
        if (fo + clen > img.size()) clen = img.size() - fo;
        uint32_t nextB = (e >= re_) ? re_ : (e - 16u);      // 16-byte overlap at window seams
        scannedBytes += clen; ++scannedWindows;
        // RESYNC ON UNDECODABLE BYTES. cs_disasm STOPS at the first byte it cannot decode and returns
        // only the instructions before it — it does not skip and continue. With one call per 256 KB
        // window, a single bad byte therefore discarded the rest of that window in silence. Measured
        // on HaloSimulation_tag_release.dll: `ripxref 0xDF10` reported 4 sites where `reach` finds 86
        // real call sites — a 95% false-negative rate on a verb whose zero is read as proof of absence,
        // and the found 4 clustered near window starts rather than forming a prefix. Now: decode, and
        // on a short return step over the offending byte and re-anchor until the window is consumed.
        for (size_t pos = 0; pos < clen && !capped; ) {
        cs_insn* ins = nullptr; size_t n = cs_disasm(h, img.data() + fo + pos, clen - pos, base + b + pos, 0, &ins);
        for (size_t i = 0; i < n && !capped; ++i) { cs_insn& in = ins[i]; if (!in.detail) continue; cs_x86& d = in.detail->x86;
            bool hit = false; const char* kind = "rip";
            for (int k = 0; k < d.op_count; ++k) { cs_x86_op& op = d.operands[k];
                if (op.type == X86_OP_MEM && op.mem.base == X86_REG_RIP && op.mem.index == X86_REG_INVALID) {
                    if ((uint32_t)((in.address + in.size + op.mem.disp) - base) == wantRva) { hit = true;
                        // Distinguish HOW the global is touched so the WRITER of a selector/global can be
                        // found without eyeballing every "reference". lea = address taken; call/jmp =
                        // indirect branch THROUGH the slot (e.g. `call [rip+iat]`); otherwise the matched
                        // mem operand's access bits say read vs write.
                        if (in.id == X86_INS_LEA) kind = "lea";
                        else if (in.id == X86_INS_CALL) kind = "call";
                        else if (in.id == X86_INS_JMP) kind = "jmp";
                        else if (op.access & CS_AC_WRITE) kind = "write";
                        else if (op.access & CS_AC_READ) kind = "read";
                        break; } }
                // Image-base-relative form: `mov rax,[rcx + rdx*8 + 0x174FAA0]`, where the
                // base register holds the module image base. This is how MSVC reaches large
                // static tables, and matching only the RIP form reported a heavily-referenced
                // global as having "0 referencing site(s)" — a false negative that reads as
                // proof of absence. The base register holding the image base is an ASSUMPTION,
                // so these hits are labelled `base?` rather than silently mixed in with rip refs.
                if (op.type == X86_OP_MEM && op.mem.base != X86_REG_RIP && op.mem.base != X86_REG_INVALID
                    && op.mem.disp > 0x1000 && (uint64_t)op.mem.disp < 0x10000000ull
                    && (uint32_t)op.mem.disp == wantRva) { hit = true; kind = "base?"; break; } }
            if (!hit && (in.id == X86_INS_CALL || in.id == X86_INS_JMP) && d.op_count >= 1 && d.operands[0].type == X86_OP_IMM)
                if ((uint32_t)(d.operands[0].imm - base) == wantRva) { hit = true; kind = (in.id == X86_INS_CALL) ? "call" : "jmp"; }
            if (hit) { uint32_t rva = (uint32_t)(in.address - base); auto f = containing(rva);
                if (!scope.contains(rva)) continue;                                      // --in / --range
                if (!seenHit.insert(rva).second) continue;                                // window-overlap dupe
                // A "nearest preceding start" owner is a GUESS, not a containing-function fact. Using the
                // nearest *named* symbol for it mislabels a hit as `SomeNamedFn+0x210` when the hit is really
                // inside a different, unindexed function that merely follows that symbol. For the nearest case
                // emit the synthetic `sub_<VA>` form so a wrong named symbol is never asserted; the analyzer /
                // .pdata cases (which DO contain the address) keep their real names.
                std::string fn;
                if (!f.begin) fn = "(no function)";
                else if (f.how && f.how[0] == 'n' && f.how[1] == 'e') { char t[24]; snprintf(t, sizeof t, "sub_%llX", (unsigned long long)(base + f.begin)); fn = t; }
                else fn = nameOf(f.begin);
                uint32_t off = f.begin ? rva - f.begin : 0;
                if (json) { char jb[520]; std::string txt = std::string(in.mnemonic) + " " + in.op_str;
                    snprintf(jb, sizeof jb, "%s{\"at\":\"0x%X\",\"kind\":\"%s\",\"in\":\"%s\",\"in_rva\":\"0x%X\",\"in_off\":\"0x%X\",\"text\":\"%s\"}",
                        hitCount ? "," : "", rva, kind, JsonEsc(fn).c_str(), f.begin, off, JsonEsc(txt).c_str());
                    jsites += jb; }
                else if (printAll || printLimit <= 0 || hitCount < printLimit) printf("%s+0x%-7X %-5s in %s+0x%-5X%s   %s %s\n", moduleName.c_str(), rva, kind, fn.c_str(), off,
                            fieldpp::ownerSuffix(f.how), in.mnemonic, in.op_str);
                if (maxHits > 0 && ++hitCount >= maxHits) { capped = true; } else if (maxHits <= 0) ++hitCount; }
        }
        // Advance by what capstone REALLY produced (end of its last instruction), not by clen.
        size_t adv = n ? (size_t)((ins[n - 1].address + ins[n - 1].size) - (base + b + pos)) : 0;
        if (n) cs_free(ins, n);
        decodedBytes += adv; pos += adv;
        if (pos < clen) { ++pos; ++resyncs; }              // step over the byte capstone choked on
        }
        b = nextB;
      }
    }
    cs_close(&h);
    // INDEPENDENT CROSS-CHECK. The decoder-based scan above is the component most likely to be wrong
    // — it just was, silently, for every reference past the first undecodable byte in each window — so
    // verify it against a method too dumb to share its failure mode: read EVERY 4-byte window in
    // executable memory as a disp32/rel32 and see whether it resolves to the requested RVA. This
    // decodes nothing, so it cannot distinguish a real displacement from coincidental bytes and is
    // useless as an ANSWER. But brute force finding candidates where the decoder found NOTHING is
    // proof the decoder is broken, and that is precisely how the 4-of-86 regression stayed invisible.
    std::set<uint32_t> bruteAt;
    if (!scope.active() && !capped && hitCount == 0) {
        for (auto& s : secs) {
            if (!(s.ch & 0x20000000u) || !s.rs) continue;
            size_t lim = (size_t)s.rp + s.rs; if (lim > img.size()) lim = img.size();
            for (size_t o = (size_t)s.rp; o + 4 <= lim; ++o) {
                int32_t disp; memcpy(&disp, &img[o], 4);
                uint32_t at = s.va + (uint32_t)(o - s.rp);
                // tail = bytes of the instruction that FOLLOW the disp32 field (immediate size):
                // 0 for `call rel32`/`lea r,[rip+d]`, 1/2/4 for the mov-immediate-to-memory forms.
                for (int tail = 0; tail <= 4; tail = (tail == 2) ? 4 : tail + 1)
                    if ((uint32_t)(at + 4u + (uint32_t)tail + (uint32_t)disp) == wantRva) { bruteAt.insert(at); break; }
            }
        }
    }
    // VERIFY the brute-force candidates by actually decoding an instruction at
    // each. A disp32 scan cannot tell a real displacement from coincidental bytes,
    // so the old banner cried "SELF-TEST FAILED … not trustworthy" for what were
    // almost always four random byte coincidences — noise that trained readers to
    // ignore the one time it mattered. Now: for each candidate, try every plausible
    // instruction start ending at that disp field; if a single decoded instruction
    // genuinely references wantRva, it is a REAL site the linear scan missed (fire
    // the alarm, with the instruction). If NONE decode to a real reference, the
    // candidates were coincidental and NO alarm is raised.
    std::vector<std::pair<uint32_t, std::string>> verified;   // insn rva -> text
    if (!json && hitCount == 0 && !bruteAt.empty()) {
        csh vh = 0;
        if (cs_open(CS_ARCH_X86, CS_MODE_64, &vh) == CS_ERR_OK) {
            cs_option(vh, CS_OPT_DETAIL, CS_OPT_ON);
            std::set<uint32_t> seenV;
            for (uint32_t fieldRva : bruteAt) {
                const ExSec* s = secOf(fieldRva);
                if (!s) continue;
                for (int k = 1; k <= 15; ++k) {
                    if (fieldRva < (uint32_t)k) break;
                    uint32_t startRva = fieldRva - k;
                    if (startRva < s->va || (startRva - s->va) >= s->rs) continue;
                    size_t fo = (size_t)s->rp + (startRva - s->va);
                    if (fo + 16 > img.size()) continue;
                    cs_insn* vi = nullptr;
                    size_t vn = cs_disasm(vh, img.data() + fo, (std::min)((size_t)16, img.size() - fo), base + startRva, 1, &vi);
                    if (!vn) continue;
                    cs_insn& in = vi[0];
                    // The decoded instruction must actually COVER the disp field, else
                    // this start is a different instruction that merely happens to decode.
                    bool covers = (base + fieldRva) >= in.address && (base + fieldRva) < in.address + in.size;
                    bool ref = false;
                    if (covers && in.detail) {
                        cs_x86& d = in.detail->x86;
                        for (int oi = 0; oi < d.op_count; ++oi) {
                            cs_x86_op& op = d.operands[oi];
                            if (op.type == X86_OP_MEM && op.mem.base == X86_REG_RIP && op.mem.index == X86_REG_INVALID
                                && (uint32_t)((in.address + in.size + op.mem.disp) - base) == wantRva) { ref = true; break; }
                        }
                        if (!ref && (in.id == X86_INS_CALL || in.id == X86_INS_JMP) && d.op_count >= 1
                            && d.operands[0].type == X86_OP_IMM && (uint32_t)(d.operands[0].imm - base) == wantRva) ref = true;
                    }
                    if (ref && seenV.insert(startRva).second)
                        verified.push_back({ startRva, std::string(in.mnemonic) + " " + in.op_str });
                    if (covers) { if (vn) cs_free(vi, vn); break; }   // this start owned the field; stop probing
                    if (vn) cs_free(vi, vn);
                }
            }
            cs_close(&vh);
        }
    }
    if (!json && hitCount == 0 && !verified.empty()) {
        printf("// *** SELF-TEST FAILED *** the linear decoder found 0 sites, but re-decoding proves %zu REAL\n"
               "//   reference(s) to +0x%X that the scan missed (an undecodable byte earlier in the window\n"
               "//   desynchronised it). These are VERIFIED, not guesses — treat the zero above as a tool bug:\n",
               verified.size(), wantRva);
        size_t shown = 0;
        for (auto& v : verified) { if (shown++ == 12) { printf("//   ... and %zu more\n", verified.size() - 12); break; }
            auto f = containing(v.first);
            printf("//   +0x%-7X in %s   %s\n", v.first, f.begin ? nameOf(f.begin).c_str() : "(no function)", v.second.c_str()); }
    }
    else if (!json && hitCount == 0 && !bruteAt.empty()) {
        // Candidates existed but none decoded to a real reference: they were byte
        // coincidences. Report it as a clean negative, not a scary failure.
        printf("// (self-test: %zu disp32 byte-coincidence(s) examined and rejected — none is a real instruction\n"
               "//   referencing +0x%X, so the 0-site result is trustworthy.)\n", bruteAt.size(), wantRva);
    }
    if (!json && hitCount == 0 && decodedBytes == 0 && scannedBytes > 0)
        printf("// *** DECODED NOTHING *** %llu bytes were in scope but the disassembler produced 0\n"
               "//   instructions (%zu resync attempt(s)). Treat this as a tool failure, not as absence.\n",
               (unsigned long long)scannedBytes, resyncs);
    if (!json && hitCount == 0 && scannedBytes == 0)
        printf("// *** NOT SCANNED *** ripxref disassembled 0 bytes in scope (%zu code ranges known).\n"
               "//   This is NOT \"no references\" - the scan never looked here. Usually means\n"
               "//   .pdata / function discovery produced no range covering the scope. Cross-check with\n"
               "//   bytesearch on the encoded operand before concluding anything.\n", merged.size());
    else if (!json && hitCount == 0)
        printf("// (decoded %llu of %llu in-scope bytes across %zu windows, %zu resync(s), %zu code ranges)\n",
               (unsigned long long)decodedBytes, (unsigned long long)scannedBytes, scannedWindows, resyncs, merged.size());
    if (json) {
        // NOTE for consumers: 0 sites here means "no DIRECT/rip reference", NOT "dead".
        // `reach` is the verb that decides reachability honestly (it also checks tables).
        printf("{\"module\":\"%s\",\"rva\":\"0x%X\",\"va\":\"0x%llX\",\"count\":%d,\"capped\":%s,\"scope\":\"%s\","
               "\"sites\":[%s],\"caveat\":\"zero sites means no direct/rip reference, NOT unreachable - use `reach` for a verdict\"}\n",
               JsonEsc(moduleName).c_str(), wantRva, (unsigned long long)(base + wantRva), hitCount,
               capped ? "true" : "false", JsonEsc(scope.summary()).c_str(), jsites.c_str());
        return 0;
    }
    if (!printAll && printLimit > 0 && hitCount > printLimit)
        printf("// ... %d more site(s) not printed (first %d shown; --limit N, --all, or --json)\n", hitCount - printLimit, printLimit);
    printf("// ripxref %s -> +0x%X: %d referencing site(s)%s%s\n", moduleName.c_str(), wantRva, hitCount,
           capped ? " (capped by --max)" : "", scope.summary().c_str());
    // Decode coverage is part of the ANSWER, not a debug statistic: a result drawn from 60% of the
    // code is a different claim from one drawn from all of it, and the caller cannot tell them apart
    // unless we say so. Only surfaced when it is imperfect, so clean runs stay quiet.
    // Report the UNDECODED BYTE COUNT, not a percentage: 3716 skipped bytes out of 7.9 MB rounds to
    // "100.0%", which reads as complete coverage when it is not. The absolute number is the honest
    // form - it is small enough to be reassuring when it should be and alarming when it should be.
    if (!capped && scannedBytes && decodedBytes < scannedBytes)
        printf("//   coverage: %llu of %llu in-scope byte(s) could NOT be decoded (%zu resync(s));\n"
               "//   they are skipped padding/data in the common case, but could hide a reference.\n",
               (unsigned long long)(scannedBytes - decodedBytes), (unsigned long long)scannedBytes, resyncs);
    if (hitCount == 0 && !scope.active())
        printf("//   0 direct/rip sites is NOT proof this is dead code: it can still be dispatched through a\n"
               "//   vtable/jump table or a thunk. Decide it honestly:  reach %s 0x%llX\n",
               moduleName.c_str(), (unsigned long long)(base + wantRva));
    return 0;
}

// dataxref <module> <addr> [--dll <path>] [--window N] [--max N]
// Resolve COMPUTED dispatch STATICALLY. ripxref/direct-call scans miss functions reached only via
// dispatch/jump/vtable/handler tables (they report "0 referencing sites"). dataxref finds the target's
// address stored in DATA — both an absolute 8-byte VA pointer AND a 4-byte RVA table entry — then finds
// the CODE that loads each table region (the dispatcher) via a RIP-relative lea/mov within +-window.
// Chains: target -> table entry (data) -> dispatcher (code, with containing fn) -> [ripxref that dispatcher
// for its direct callers]. This is what turns a "needs a live trace" indirect-dispatch dead-end into a
// static walk. Example: dataxref HaloSimulation_tag_release.dll 0x3A0EE4 --dll <path>
static int RunDataXref(int argc, char** argv) {
    std::string dllOverride; std::vector<std::string> pos; int maxHits = 0; uint32_t window = 0x800; bool json = false, nearMode = false;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i];
        else if (a == "--json") json = true;
        else if (a == "--window" && i + 1 < argc) { window = (uint32_t)strtoul(argv[++i], nullptr, 0); nearMode = true; }
        else if (a == "--near") nearMode = true;
        else if ((a == "--max" || a == "--max-matches") && i + 1 < argc) maxHits = atoi(argv[++i]);
        else pos.push_back(a); }
    if (pos.size() < 2) { std::cerr << "usage: reverseme dataxref <module> <addr|rva> [--dll <path>] [--near [--window N]] [--max N]\n"
                                       "   code that loads each referencing slot (or the record that holds it); --near adds the fuzzy\n"
                                       "   +-window 'dispatcher' list (every RIP load near the table)\n"; return rmhelp::UsageHint("dataxref"); }
    std::string moduleName = ResolveModuleName(TrimCopy(pos[0]));
    std::string path; uint64_t base = 0;
    if (!dllOverride.empty()) { path = WidenUtf8(dllOverride); if (!ReadPeImageBase(path, base)) { std::cerr << "[ERROR] can't read --dll path\n"; return 2; } NoteResolvedDll(path); }
    else if (!FindModulePath(moduleName, path, base)) { std::cerr << "[ERROR] couldn't find " << moduleName << " on disk. Pass --dll <path>.\n"; return 2; }
    uint64_t tv = 0;
    if (!ResolveAddrArg(moduleName, path, base, pos[1], tv)) return 1;
    bool rebased = false; uint32_t wantRva = ResolveModuleRva(tv, base, rebased);
    uint64_t wantVA = base + wantRva;
    if (rebased && !json) printf("// note: 0x%llX is >4GB above the preferred base 0x%llX (relocated load VA); using low 32 bits as RVA -> +0x%X (preferred VA 0x%llX)\n",
        (unsigned long long)tv, (unsigned long long)base, wantRva, (unsigned long long)wantVA);
    std::vector<uint8_t> img; std::vector<ExSec> secs;
    if (!LoadPeImage(path, img, secs)) { std::cerr << "[ERROR] couldn't load PE image\n"; return 2; }
    std::string pe = WideToUtf8(path); std::string err;
    NativeAnalyze::Report rep; NativeAnalyze::Analyze(pe, rep, err);
    std::map<uint32_t, std::string> names; for (auto& fe : rep.functions) if (!fe.name.empty()) names[fe.beginRva] = fe.name;
    { std::map<uint32_t, std::string> proj; LoadProjectLabels(moduleName, path, base, proj); for (auto& kv : proj) names[kv.first] = kv.second; }
    std::vector<std::pair<uint32_t, uint32_t>> fns; for (auto& fe : rep.functions) fns.push_back({ fe.beginRva, fe.endRva });
    std::sort(fns.begin(), fns.end());
    auto containing = [&](uint32_t r) -> std::pair<uint32_t, uint32_t> {
        size_t lo = 0, hi = fns.size(); while (lo < hi) { size_t m = (lo + hi) / 2; if (fns[m].first <= r) lo = m + 1; else hi = m; }
        if (lo == 0) return { 0,0 }; auto& f = fns[lo - 1]; return (r < f.second) ? f : std::pair<uint32_t, uint32_t>{ 0,0 }; };
    auto nameOf = [&](uint32_t b) -> std::string { auto it = names.find(b); if (it != names.end() && !it->second.empty()) return it->second;
        char t[24]; snprintf(t, sizeof t, "sub_%llX", (unsigned long long)(base + b)); return t; };
    auto secOf = [&](uint32_t r) -> const ExSec* { for (auto& s : secs) if (r >= s.va && r < s.va + (std::max)(s.vs, s.rs)) return &s; return nullptr; };

    // ---- Part A: scan non-executable sections for the target address in data ----
    std::vector<std::pair<uint32_t, int>> dataHits;   // (rva, kind: 0=abs-qword, 1=rva-dword)
    for (auto& s : secs) {
        if (s.ch & 0x20000000u) continue;             // executable -> handled by the code scan; data only here
        if (s.rp >= img.size()) continue;
        size_t start = s.rp, end = s.rp + (std::min)((size_t)s.rs, img.size() - s.rp);
        for (size_t o = start; o + 4 <= end; ++o) {
            uint32_t dw; memcpy(&dw, &img[o], 4);
            if (dw == wantRva && wantRva != 0) dataHits.push_back({ (uint32_t)(s.va + (o - s.rp)), 1 });
            if (o + 8 <= end) { uint64_t qw; memcpy(&qw, &img[o], 8); if (qw == wantVA) dataHits.push_back({ (uint32_t)(s.va + (o - s.rp)), 0 }); }
        }
    }
    // Filter out UNWIND metadata: chained RUNTIME_FUNCTIONs (in .pdata) and their unwind-info blobs
    // (.xdata, usually merged into .rdata) embed .text RVAs that look like dispatch entries but aren't.
    // Build unwind-info ranges from the exception directory and drop hits inside them or in .pdata.
    std::vector<std::pair<uint32_t, uint32_t>> unwindRanges; int unwindExcluded = 0;
    {
        auto rva2off = [&](uint32_t r) -> long { const ExSec* s = secOf(r); if (!s) return -1; uint32_t o = r - s->va; if (o >= s->rs) return -1; return (long)(s->rp + o); };
        uint32_t e_lfanew = 0; if (img.size() > 0x40) memcpy(&e_lfanew, &img[0x3C], 4);
        if (e_lfanew && (size_t)e_lfanew + 0x18 + 2 <= img.size()) {
            uint16_t magic = 0; memcpy(&magic, &img[e_lfanew + 0x18], 2);
            uint32_t dirOff = e_lfanew + 0x18 + (magic == 0x20B ? 112 : 96);
            uint32_t excRva = 0, excSz = 0;
            if ((size_t)dirOff + 3 * 8 + 8 <= img.size()) { memcpy(&excRva, &img[dirOff + 3 * 8], 4); memcpy(&excSz, &img[dirOff + 3 * 8 + 4], 4); }
            long po = excRva ? rva2off(excRva) : -1;
            if (po >= 0) { uint32_t n = excSz / 12;
                for (uint32_t i = 0; i < n && (size_t)po + (size_t)i * 12 + 12 <= img.size(); ++i) {
                    uint32_t uw = 0; memcpy(&uw, &img[po + (size_t)i * 12 + 8], 4);
                    if (uw) unwindRanges.push_back({ uw, uw + 0x40 }); } }
        }
    }
    auto inUnwind = [&](uint32_t r) -> bool { for (auto& pr : unwindRanges) if (r >= pr.first && r < pr.second) return true; return false; };
    { std::vector<std::pair<uint32_t, int>> keep; int excluded = 0;
      for (auto& h : dataHits) { const ExSec* s = secOf(h.first);
          bool isUnwind = (s && (strstr(s->name, "pdata") || strstr(s->name, "xdata"))) || inUnwind(h.first);
          if (isUnwind) { ++excluded; continue; } keep.push_back(h); }
      if (excluded && !json) printf("// (filtered %d unwind/.pdata reference(s))\n", excluded);
      unwindExcluded = excluded;
      dataHits.swap(keep); }

    if (!json) {
        printf("// dataxref %s -> +0x%X (VA 0x%llX): %zu genuine data reference(s)\n", moduleName.c_str(), wantRva, (unsigned long long)wantVA, dataHits.size());
        for (auto& hpair : dataHits) { const ExSec* s = secOf(hpair.first);
            printf("  %-6s @ RVA 0x%-7X (%s)\n", hpair.second == 0 ? "qword" : "rva32", hpair.first, s ? s->name : "?"); }
    }
    if (dataHits.empty()) {
        if (json) printf("{\"module\":\"%s\",\"rva\":\"0x%X\",\"va\":\"0x%llX\",\"unwind_filtered\":%d,"
                         "\"entries\":[],\"dispatchers\":[],\"capped\":false}\n",
                         JsonEsc(moduleName).c_str(), wantRva, (unsigned long long)wantVA, unwindExcluded);
        else printf("// no genuine dispatch/vtable references (target has no static function-pointer entry; likely register-indirect from a struct field).\n");
        return 0; }

    // Cap the region set used for the (heavier) dispatcher scan.
    size_t regionCap = dataHits.size() > 64 ? 64 : dataHits.size();

    // ---- Part B: find code that loads a table region (the dispatcher) via RIP-relative lea/mov ----
    csh h = 0; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) { std::cerr << "[ERROR] capstone init\n"; return 4; }
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    std::set<std::string> printed; int shown = 0; bool capped = false; std::string jdisp;
    // Default: EXACT -- code that loads the slot itself or the record holding it (slot - 0/8/16).
    // The +-window list buried a 2-reference answer under 95 neighbours (R12); it is --near now.
    if (!json) { if (nearMode) printf("// dispatchers loading these table region(s) (RIP-relative within +-0x%X):\n", window);
                 else printf("// code loading each referencing slot, or the record that holds it (exact; --near for the +-0x%X neighbourhood):\n", window); }
    for (auto& fe : rep.functions) {
        if (capped) break;
        uint32_t b = fe.beginRva, e = fe.endRva; if (e <= b || e - b > 0x40000) e = b + 0x40000;
        const ExSec* s = secOf(b); if (!s || !(s->ch & 0x20000000u)) continue;
        uint32_t off = b - s->va; if (off >= s->rs) continue;
        size_t fo = (size_t)s->rp + off, clen = (std::min)((size_t)(e - b), (size_t)(s->rs - off));
        if (fo + clen > img.size()) clen = img.size() - fo;
        cs_insn* ins = nullptr; size_t n = cs_disasm(h, img.data() + fo, clen, base + b, 0, &ins);
        for (size_t i = 0; i < n && !capped; ++i) { cs_insn& in = ins[i]; if (!in.detail) continue; cs_x86& d = in.detail->x86;
            for (int k = 0; k < d.op_count; ++k) { cs_x86_op& op = d.operands[k];
                if (op.type == X86_OP_MEM && op.mem.base == X86_REG_RIP && op.mem.index == X86_REG_INVALID) {
                    uint32_t ref = (uint32_t)((in.address + in.size + op.mem.disp) - base);
                    for (size_t r = 0; r < regionCap; ++r) { uint32_t t = dataHits[r].first;
                        if (nearMode ? (ref + window >= t && ref <= t + window) : (ref <= t && t - ref <= 16)) {
                            uint32_t rva = (uint32_t)(in.address - base); auto f = containing(rva);
                            std::string fn = f.first ? nameOf(f.first) : "(no function)"; uint32_t fo2 = f.first ? rva - f.first : 0;
                            char how[64]; if (nearMode) snprintf(how, sizeof how, "near table entry 0x%X", t);
                            else if (ref == t) snprintf(how, sizeof how, "loads entry 0x%X", t);
                            else snprintf(how, sizeof how, "record 0x%X, entry at field +0x%X", ref, t - ref);
                            char line[360]; snprintf(line, sizeof line, "  %s+0x%-7X in %s+0x%-5X  %s %s  (%s)",
                                moduleName.c_str(), rva, fn.c_str(), fo2, in.mnemonic, in.op_str, how);
                            if (printed.insert(line).second) {
                                if (json) { char jb[560]; std::string txt = std::string(in.mnemonic) + " " + in.op_str;
                                    snprintf(jb, sizeof jb, "%s{\"at\":\"0x%X\",\"in\":\"%s\",\"in_rva\":\"0x%X\",\"in_off\":\"0x%X\",\"near_entry\":\"0x%X\",\"text\":\"%s\"}",
                                        jdisp.empty() ? "" : ",", rva, JsonEsc(fn).c_str(), f.first, fo2, t, JsonEsc(txt).c_str());
                                    jdisp += jb; }
                                else printf("%s\n", line);
                                if (maxHits > 0 && ++shown >= maxHits) capped = true; }
                            break; } }
                } }
        }
        if (n) cs_free(ins, n);
    }
    cs_close(&h);
    if (json) {
        std::string jent;
        for (size_t i = 0; i < dataHits.size(); ++i) { const ExSec* s = secOf(dataHits[i].first);
            char b[200]; snprintf(b, sizeof b, "%s{\"at\":\"0x%X\",\"entry\":\"%s\",\"section\":\"%s\"}",
                i ? "," : "", dataHits[i].first, dataHits[i].second == 0 ? "qword" : "rva32", s ? s->name : "?");
            jent += b; }
        printf("{\"module\":\"%s\",\"rva\":\"0x%X\",\"va\":\"0x%llX\",\"unwind_filtered\":%d,\"window\":\"0x%X\","
               "\"entries\":[%s],\"dispatchers\":[%s],\"capped\":%s}\n",
               JsonEsc(moduleName).c_str(), wantRva, (unsigned long long)wantVA, unwindExcluded, window,
               jent.c_str(), jdisp.c_str(), capped ? "true" : "false");
        return 0;
    }
    printf("// dataxref: %zu table entr(y/ies), %d %s site(s)%s. Next: ripxref each site's function for its direct callers%s.\n",
        dataHits.size(), (int)printed.size(), nearMode ? "dispatcher" : "exact loader", capped ? " (capped)" : "",
        nearMode ? "" : "; --near for code loading NEARBY table slots");
    return 0;
}

// rtti <module> <vtableVA> [--dll <path>]
// Recover the class name behind a vtable via MSVC RTTI. vtable[-1] points to a CompleteObjectLocator
// (COL); COL+0xC = TypeDescriptor RVA (x64), COL+0x14 = self RVA (validates it IS a COL). The
// TypeDescriptor's decorated name (`.?AVClass@@`) demangles to the class. Reports "RTTI stripped" when
// vtable[-1] is not a well-formed COL (common in shipped UE — the crash-class case). Example:
//   rtti HaloCampaignEvolved.exe 0x14BBCF768 --dll <exe>
static int RunRtti(int argc, char** argv) {
    std::string dllOverride; std::vector<std::string> pos;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i]; else pos.push_back(a); }
    if (pos.size() < 2) { std::cerr << "usage: reverseme rtti <module> <vtableVA> [--dll <path>]\n"; return rmhelp::UsageHint("rtti"); }
    std::string moduleName = ResolveModuleName(TrimCopy(pos[0]));
    std::string path; uint64_t base = 0;
    if (!dllOverride.empty()) { path = WidenUtf8(dllOverride); if (!ReadPeImageBase(path, base)) { std::cerr << "[ERROR] can't read --dll path\n"; return 2; } NoteResolvedDll(path); }
    else if (!FindModulePath(moduleName, path, base)) { std::cerr << "[ERROR] couldn't find " << moduleName << " on disk. Pass --dll <path>.\n"; return 2; }
    uint32_t vtRva = 0; if (!ResolveFnArg(moduleName, path, base, pos[1], vtRva)) return 1;   // address OR name
    std::vector<uint8_t> img; std::vector<ExSec> secs;
    if (!LoadPeImage(path, img, secs)) { std::cerr << "[ERROR] couldn't load PE image\n"; return 2; }
    auto secOf = [&](uint32_t r) -> const ExSec* { for (auto& s : secs) if (r >= s.va && r < s.va + (std::max)(s.vs, s.rs)) return &s; return nullptr; };
    auto rdAt = [&](uint32_t r, void* dst, size_t n) -> bool { const ExSec* s = secOf(r); if (!s) return false; uint32_t o = r - s->va; if (o + n > s->rs) return false; size_t fo = (size_t)s->rp + o; if (fo + n > img.size()) return false; memcpy(dst, &img[fo], n); return true; };
    auto rdU32 = [&](uint32_t r, uint32_t& v) { return rdAt(r, &v, 4); };
    auto rdU64 = [&](uint32_t r, uint64_t& v) { return rdAt(r, &v, 8); };

    printf("// rtti %s vtable VA 0x%llX (RVA 0x%X)\n", moduleName.c_str(), (unsigned long long)(base + vtRva), vtRva);
    auto stripped = [&](const char* why) { printf("RTTI stripped: %s. Class name not recoverable from this vtable.\n", why); return 0; };
    uint64_t colVA = 0; if (!rdU64(vtRva - 8, colVA)) return stripped("vtable[-1] not readable (not a .rdata vtable?)");
    if (colVA < base) return stripped("vtable[-1] is not an image pointer");
    uint32_t colRva = (uint32_t)(colVA - base);
    const ExSec* colSec = secOf(colRva);
    if (!colSec || (colSec->ch & 0x20000000u)) return stripped("vtable[-1] points into code/.text, not a .rdata COL");
    uint32_t sig = 0, tdRva = 0, self = 0;
    if (!rdU32(colRva + 0x0, sig) || !rdU32(colRva + 0xC, tdRva) || !rdU32(colRva + 0x14, self))
        return stripped("COL fields unreadable");
    if (sig != 1) { char b[64]; snprintf(b, sizeof b, "COL signature=%u (expected 1 for x64)", sig); return stripped(b); }
    if (self != colRva) { char b[96]; snprintf(b, sizeof b, "COL self-RVA 0x%X != 0x%X (not a self-referential COL)", self, colRva); return stripped(b); }
    // TypeDescriptor: +0x10 = decorated name (C string, e.g. ".?AVUBlamWorldComponent@@")
    const ExSec* tds = secOf(tdRva); if (!tds) return stripped("TypeDescriptor RVA out of range");
    uint32_t nmRva = tdRva + 0x10; std::string dec;
    { const ExSec* s = secOf(nmRva); if (!s) return stripped("TypeDescriptor name out of range");
      size_t fo = (size_t)s->rp + (nmRva - s->va);
      for (size_t p = fo; p < img.size() && img[p] && (p - fo) < 512; ++p) dec.push_back((char)img[p]); }
    if (dec.empty()) return stripped("empty type name");
    // Minimal MSVC demangle of a bare type name: strip ".?AV"/".?AU"/".?AW" prefix + trailing "@@",
    // split namespace on '@', reverse, join with "::".
    std::string kind = "class", name = dec;
    if (name.rfind(".?A", 0) == 0 && name.size() > 4) { char t = name[3]; kind = (t == 'U') ? "struct" : (t == 'W') ? "enum" : "class"; name = name.substr(4); }
    if (name.size() >= 2 && name.substr(name.size() - 2) == "@@") name = name.substr(0, name.size() - 2);
    std::vector<std::string> parts; { size_t p = 0; for (;;) { size_t at = name.find('@', p); parts.push_back(name.substr(p, at == std::string::npos ? std::string::npos : at - p)); if (at == std::string::npos) break; p = at + 1; } }
    std::string full; for (size_t i = parts.size(); i-- > 0;) { if (parts[i].empty()) continue; if (!full.empty()) full += "::"; full += parts[i]; }
    printf("class:      %s %s\n", kind.c_str(), full.empty() ? dec.c_str() : full.c_str());
    printf("decorated:  %s\n", dec.c_str());
    printf("COL:        RVA 0x%X (%s)   TypeDescriptor: RVA 0x%X\n", colRva, colSec->name, tdRva);
    return 0;
}

#include <functional>
#include "FieldIo.h"   // shared field-access engine (needs ExSec, RvaScope, RegMatches, decpp, capstone)

// ---------------------------------------------------------------------------
// fieldwrite read-modify-write support (P0.1)
// ---------------------------------------------------------------------------
// A bitmask field is almost never written by a plain `mov`. It is set with
// bts/or, cleared with btr/and, toggled with btc/xor -- either directly against
// memory, or through a register in a load/modify/store triple. Reporting only
// `mov` answered "who writes this field" with a confidently incomplete list.

static std::string ToHexStr(uint32_t v) { char b[16]; snprintf(b, sizeof b, "%X", v); return b; }

// Semantic label for an instruction that updates a field in place. Only opcodes
// whose effect is unambiguous get a label; everything else gets "" rather than a
// guess.
static std::string FwOpNote(unsigned int id) {
    switch (id) {
        case X86_INS_BTS: return "single-bit SET -> field is a BITMASK";
        case X86_INS_BTR: return "single-bit CLEAR -> field is a BITMASK";
        case X86_INS_BTC: return "single-bit TOGGLE -> field is a BITMASK";
        case X86_INS_OR:  return "bit(s) SET via mask";
        case X86_INS_AND: return "bit(s) CLEAR via mask";
        case X86_INS_XOR: return "bit(s) TOGGLE via mask";
        case X86_INS_ADD: case X86_INS_INC: return "arithmetic increase";
        case X86_INS_SUB: case X86_INS_DEC: return "arithmetic decrease";
        case X86_INS_SHL: case X86_INS_SHR: case X86_INS_SAR:
        case X86_INS_ROL: case X86_INS_ROR: return "shift/rotate";
        default: return "";
    }
}

struct FwMod { uint32_t rva = 0; std::string text, note; };
struct FwRmwChain {
    bool found = false;              // the stored register provably came from THIS field
    uint32_t loadRva = 0;
    std::string loadText;
    std::vector<FwMod> mods;         // newest-first; printed oldest-first
};

// Walk BACKWARDS from a `mov [base+disp], reg` store to decide whether `reg`
// holds a modified copy of the same field. Deliberately conservative -- it gives
// up rather than guess:
//   * stops at a call (a volatile register may have been clobbered)
//   * stops at ret/int3/unconditional jmp: the preceding instruction is then not
//     a fall-through predecessor, so the listing order proves nothing
//   * stops the moment the tracked register is written by something that does NOT
//     derive from the register (e.g. `mov eax, 5`, `xor eax, eax`) -- the stored
//     value is then unrelated to the field
// A conditional branch is walked through: the instruction before it does fall
// through to us. Another predecessor may also jump in, so the chain is evidence,
// not proof, and is printed as the instructions themselves rather than a verdict.
static FwRmwChain FwTraceRmw(csh h, cs_insn* ins, size_t n, size_t storeIdx,
                             unsigned int srcReg, const cs_x86_op& dstMem, int64_t wantDisp, uint64_t base) {
    FwRmwChain out;
    int cur = fieldpp::gpIndex(srcReg);
    if (cur < 0) return out;
    const size_t kBack = 32;
    size_t start = storeIdx > kBack ? storeIdx - kBack : 0;
    for (size_t j = storeIdx; j-- > start; ) {
        cs_insn& p = ins[j]; if (!p.detail) return out; cs_x86& px = p.detail->x86;
        if (p.id == X86_INS_CALL) return out;
        if (p.id == X86_INS_RET || p.id == X86_INS_INT3 || p.id == X86_INS_JMP) return out;
        // Does this instruction write the register we are tracking?
        int wrote = -1;
        for (int k = 0; k < px.op_count; ++k)
            if (px.operands[k].type == X86_OP_REG && (px.operands[k].access & CS_AC_WRITE)
                && fieldpp::gpIndex(px.operands[k].reg) == cur) { wrote = k; break; }
        if (wrote < 0) continue;
        bool isMovFamily = (p.id == X86_INS_MOV || p.id == X86_INS_MOVZX || p.id == X86_INS_MOVSX || p.id == X86_INS_MOVSXD);
        // Case 1: loaded from the SAME field -> the chain is closed.
        if (isMovFamily && px.op_count >= 2 && px.operands[1].type == X86_OP_MEM
            && (int64_t)px.operands[1].mem.disp == wantDisp
            && px.operands[1].mem.base == dstMem.mem.base
            && px.operands[1].mem.index == dstMem.mem.index) {
            out.found = true; out.loadRva = (uint32_t)(p.address - base); out.loadText = std::string(p.mnemonic) + " " + p.op_str;
            return out;
        }
        // Case 2: a register-to-register copy -> keep walking, now tracking the source.
        if (isMovFamily && px.op_count >= 2 && px.operands[1].type == X86_OP_REG) {
            int nx = fieldpp::gpIndex(px.operands[1].reg);
            if (nx < 0) return out;
            FwMod m; m.rva = (uint32_t)(p.address - base); m.text = std::string(p.mnemonic) + " " + p.op_str; m.note = "(copy)";
            out.mods.push_back(m); cur = nx; continue;
        }
        // Case 3: an in-place update of the tracked register (btr/or/and/add/...).
        // It must also READ the register, or the old value plays no part.
        bool alsoReads = (px.operands[wrote].access & CS_AC_READ) != 0;
        std::string note = FwOpNote(p.id);
        if (alsoReads) { FwMod m; m.rva = (uint32_t)(p.address - base); m.text = std::string(p.mnemonic) + " " + p.op_str; m.note = note.empty() ? "" : ("(" + note + ")"); out.mods.push_back(m); continue; }
        return out;   // value overwritten from an unrelated source
    }
    return out;
}

// fieldwrite <module> <disp> [--val N] [--size 1|2|4|8] [--in <fn|rva>] [--range <lo>-<hi>]
//                            [--base-reg <reg>] [--dll <path>] [--max N]
// Find every instruction that WRITES to [reg + disp] — i.e. a struct-FIELD write. Answers "who sets
// object+0xOFF" — the query ripxref (RIP-relative only) and dataxref (data tables) cannot: register-based
// field writes like the game-engine-type byte O+0x11. Optionally filter to writes of an immediate value
// (--val, e.g. the enum value 2) and operand size (--size, bytes). This is what turns a "register-indirect,
// can't-pin-statically" field-writer into a static hit. Example: fieldwrite HaloSimulation_tag_release.dll
// 0x11 --val 2 --size 1  ->  the instruction(s) that stamp engine_type = megalo.
static int RunFieldWrite(int argc, char** argv) {
    std::string dllOverride; std::vector<std::string> pos; int maxHits = 0; long long wantVal = 0; bool haveVal = false; int wantSize = 0;
    std::vector<std::string> inToks, rangeToks; std::string baseReg; bool json = false;
    int printLimit = 300; bool printAll = false;    // text output: sites PRINTED (all are still counted)
    // --also / --rebased: the SAME storage is routinely addressed at more than one
    // displacement -- a sub-object handed out as `lea rcx,[obj+K]` is then written
    // as [rcx+DISP-K], and a table with a header is indexed both from the table
    // base and from the first element. A displacement-keyed search sees only half
    // the writers and reports the other half as absent, which is exactly how a
    // "this value can only arrive over the network" conclusion got made about a
    // field that two local functions write.
    std::vector<int64_t> alsoDisps; std::vector<int64_t> rebaseBy; bool autoAlias = false;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i];
        else if (a == "--json") json = true;
        else if (a == "--also" && i + 1 < argc) { uint64_t v = 0; if (ParseHex64(NormaliseHex(argv[++i]), v)) alsoDisps.push_back((int64_t)v); }
        else if ((a == "--rebased" || a == "--also-rebased") && i + 1 < argc) { uint64_t v = 0; if (ParseHex64(NormaliseHex(argv[++i]), v)) rebaseBy.push_back((int64_t)v); }
        else if (a == "--auto-alias" || a == "--autoalias") autoAlias = true;
        else if (a == "--val" && i + 1 < argc) { wantVal = strtoll(argv[++i], nullptr, 0); haveVal = true; }
        else if (a == "--size" && i + 1 < argc) wantSize = atoi(argv[++i]);
        else if (a == "--in" && i + 1 < argc) inToks.push_back(argv[++i]);
        else if (a == "--range" && i + 1 < argc) rangeToks.push_back(argv[++i]);
        else if ((a == "--base-reg" || a == "--basereg" || a == "--reg") && i + 1 < argc) baseReg = argv[++i];
        else if ((a == "--max" || a == "--max-matches") && i + 1 < argc) maxHits = atoi(argv[++i]);
        else if (a == "--limit" && i + 1 < argc) printLimit = atoi(argv[++i]);
        else if (a == "--all") printAll = true;
        else pos.push_back(a); }
    if (pos.size() < 2) { std::cerr << "usage: reverseme fieldwrite <module> <disp> [--val N] [--size 1|2|4|8]"
                                       " [--in <fn|rva>] [--range <lo>-<hi>] [--base-reg <reg>] [--dll <path>] [--max N]\n"
                                       "       [--rebased <DELTA>]  DELTA is the SUB-OBJECT OFFSET, not the other displacement:\n"
                                       "                            if code does `lea rcx,[session+0x30]` and then writes [rcx+D],\n"
                                       "                            the same field is <disp> here and <disp>-0x30 there, so pass\n"
                                       "                            --rebased 0x30. Passing the other displacement will not work.\n"
                                       "       [--also <disp>]      search an additional displacement outright (use when you\n"
                                       "                            already know both, e.g. --also 0x3DE0)\n"
                                       "       [--materialised]     ALSO match writes whose offset arrives in a REGISTER\n"
                                       "                            (`mov eax,0x30 ; mov [rdi+rax],rbx` -- displacement is\n"
                                       "                            literally 0, so no displacement search can ever match it).\n"
                                       "                            Those hits are INFERRED and tagged [materialised].\n"; return rmhelp::UsageHint("fieldwrite"); }
    std::string moduleName = ResolveModuleName(TrimCopy(pos[0]));
    std::string path; uint64_t base = 0;
    if (!dllOverride.empty()) { path = WidenUtf8(dllOverride); if (!ReadPeImageBase(path, base)) { std::cerr << "[ERROR] can't read --dll path\n"; return 2; } NoteResolvedDll(path); }
    else if (!FindModulePath(moduleName, path, base)) { std::cerr << "[ERROR] couldn't find " << moduleName << " on disk. Pass --dll <path>.\n"; return 2; }
    uint64_t dv = 0; if (!ParseHex64(NormaliseHex(TrimCopy(pos[1])), dv)) { std::cerr << "[ERROR] bad disp '" << pos[1] << "'\n"; return 1; }
    int64_t wantDisp = (int64_t)dv;
    // The full set of displacements that name this storage (see --also/--rebased).
    std::vector<int64_t> wantDisps; wantDisps.push_back(wantDisp);
    for (int64_t d : alsoDisps)  wantDisps.push_back(d);
    for (int64_t k : rebaseBy) { wantDisps.push_back(wantDisp - k); wantDisps.push_back(wantDisp + k); }
    std::sort(wantDisps.begin(), wantDisps.end());
    wantDisps.erase(std::unique(wantDisps.begin(), wantDisps.end()), wantDisps.end());
    auto wantsDisp = [&](int64_t d) { for (int64_t w : wantDisps) if (w == d) return true; return false; };
    // Guard the two ways --rebased gets misused, because both produce a result that
    // LOOKS like an answer: passing the other displacement instead of the sub-object
    // delta, and a delta that leaves a tiny displacement matching half the image.
    for (int64_t k : rebaseBy) {
        if (k >= wantDisp && wantDisp > 0)
            printf("// WARNING: --rebased 0x%llX is >= the displacement 0x%llX. --rebased takes the SUB-OBJECT OFFSET\n"
                   "//   (the K in `lea rcx,[obj+K]`, usually small), not the other displacement. To search a second\n"
                   "//   displacement you already know, use --also 0x%llX instead.\n",
                   (unsigned long long)k, (unsigned long long)wantDisp, (unsigned long long)k);
        else if (wantDisp - k >= 0 && wantDisp - k < 0x20)
            printf("// WARNING: --rebased 0x%llX makes this also search displacement 0x%llX, which is small enough to\n"
                   "//   match unrelated structures across the whole image. Narrow with --in / --range / --base-reg.\n",
                   (unsigned long long)k, (unsigned long long)(wantDisp - k));
    }
    std::vector<uint8_t> img; std::vector<ExSec> secs;
    if (!LoadPeImage(path, img, secs)) { std::cerr << "[ERROR] couldn't load PE image\n"; return 2; }
    std::string pe = WideToUtf8(path); std::string err;
    NativeAnalyze::Report rep; NativeAnalyze::Analyze(pe, rep, err);
    std::map<uint32_t, std::string> names; for (auto& fe : rep.functions) if (!fe.name.empty()) names[fe.beginRva] = fe.name;
    { std::map<uint32_t, std::string> proj; LoadProjectLabels(moduleName, path, base, proj); for (auto& kv : proj) names[kv.first] = kv.second; }
    std::vector<std::pair<uint32_t, uint32_t>> fns; for (auto& fe : rep.functions) fns.push_back({ fe.beginRva, fe.endRva });
    std::sort(fns.begin(), fns.end());
    // --auto-alias: DISCOVER the sub-object delta instead of requiring it up front.
    // `--rebased K` only helps once you already know K, and finding K was itself the
    // expensive step (a field written through `lea rcx,[session+0x30]` appears at
    // disp-0x30 and no displacement search will find it). So harvest every
    // `lea rX,[rY+K]` constant in the image, keep the ones that are plausibly a
    // sub-object base for THIS displacement, and search those displacements too.
    std::vector<std::pair<int64_t, int>> aliasCands;      // (K, how often that lea appears)
    if (autoAlias) {
        std::map<int64_t, int> leaK;
        csh ah = 0;
        if (cs_open(CS_ARCH_X86, CS_MODE_64, &ah) == CS_ERR_OK) {
            cs_option(ah, CS_OPT_DETAIL, CS_OPT_ON);
            for (auto& s : secs) {
                if (!(s.ch & 0x20000000u) || !s.rs) continue;
                size_t fo = s.rp, clen = (std::min)((size_t)s.rs, img.size() > fo ? img.size() - fo : 0);
                if (!clen) continue;
                cs_insn* ains = nullptr;
                size_t an = cs_disasm(ah, img.data() + fo, clen, base + s.va, 0, &ains);
                for (size_t i = 0; i < an; ++i) {
                    cs_insn& q = ains[i]; if (q.id != X86_INS_LEA || !q.detail) continue;
                    cs_x86& qd = q.detail->x86;
                    if (qd.op_count < 2 || qd.operands[1].type != X86_OP_MEM) continue;
                    const auto& m = qd.operands[1].mem;
                    if (m.base == X86_REG_RIP || m.base == X86_REG_INVALID || m.index != X86_REG_INVALID) continue;
                    int bgp = fieldpp::gpIndex(m.base);
                    if (bgp >= 0 && fieldpp::isStackBase(bgp)) continue;          // frame arithmetic, not a sub-object
                    int64_t k = (int64_t)m.disp;
                    if (k <= 0 || k >= wantDisp) continue;                        // must land before our field
                    if (wantDisp - k < 0x20) continue;                            // leaves a displacement too small to be meaningful
                    leaK[k]++;
                }
                if (an) cs_free(ains, an);
            }
            cs_close(&ah);
        }
        for (auto& kv : leaK) aliasCands.push_back({ kv.first, kv.second });
        std::sort(aliasCands.begin(), aliasCands.end(),
                  [](const std::pair<int64_t,int>& a, const std::pair<int64_t,int>& b) { return a.second > b.second; });
        if (aliasCands.size() > 12) aliasCands.resize(12);                        // the most-used bases only
        printf("// --auto-alias: %zu candidate sub-object base(s) harvested from `lea rX,[rY+K]`; searching 0x%llX and:\n",
               aliasCands.size(), (unsigned long long)wantDisp);
        for (auto& c : aliasCands) {
            wantDisps.push_back(wantDisp - c.first);
            printf("//   +0x%-6llX (base seen %d time(s))  ->  displacement 0x%llX\n",
                   (unsigned long long)c.first, c.second, (unsigned long long)(wantDisp - c.first));
        }
        std::sort(wantDisps.begin(), wantDisps.end());
        wantDisps.erase(std::unique(wantDisps.begin(), wantDisps.end()), wantDisps.end());
        printf("//   A hit at a rebased displacement is only THIS field if the base register really holds that\n"
               "//   sub-object — check the containing function before believing it.\n");
    }
    // Scope: --in <fn|rva> / --range <lo>-<hi>. Narrows a universal-offset query (e.g. +0x10, 174
    // hits binary-wide) down to the function or region actually under investigation.
    RvaScope scope;
    if (!inToks.empty() || !rangeToks.empty()) {
        std::vector<decpp::Sec> dsecs; for (auto& s : secs) dsecs.push_back({ s.va, 0u, s.rp, s.rs, s.ch });
        std::map<std::string, uint32_t> byName;
        for (auto& kv : names) { std::string l = rmnames::Bare(kv.second); for (auto& c : l) c = (char)tolower((unsigned char)c); byName[l] = kv.first; }
        for (auto& t : inToks)
            if (!ScopeAddIn(scope, t, base, img, dsecs, byName)) { std::cerr << "[ERROR] --in: can't resolve '" << t << "'\n"; return 1; }
        for (auto& t : rangeToks)
            if (!ScopeAddRange(scope, t, base)) { std::cerr << "[ERROR] --range: expected <lo>-<hi>, got '" << t << "'\n"; return 1; }
    }
    // P0.2: attribute a hit to its owning function even when the analyzer never indexed it
    // (short leaves without unwind data, .pdata continuation records), and SAY which method
    // answered. `in (no function)+0x0` used to force a manual back-mapping, twice per session.
    std::vector<decpp::Sec> odsecs; for (auto& s : secs) odsecs.push_back({ s.va, 0u, s.rp, s.rs, s.ch });
    auto containing = [&](uint32_t r) -> fieldpp::Owner {
        return fieldpp::resolveOwner(img, odsecs, fns, scope, r, /*allowNearest=*/true); };
    auto nameOf = [&](uint32_t b) -> std::string { auto it = names.find(b); if (it != names.end() && !it->second.empty()) return it->second;
        char t[24]; snprintf(t, sizeof t, "sub_%llX", (unsigned long long)(base + b)); return t; };
    auto secOf = [&](uint32_t r) -> const ExSec* { for (auto& s : secs) if (r >= s.va && r < s.va + (std::max)(s.vs, s.rs)) return &s; return nullptr; };
    csh h = 0; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) { std::cerr << "[ERROR] capstone init\n"; return 4; }
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    int hitCount = 0, rmwCount = 0; bool capped = false; std::string jsites;
    // Scan the SAME code ranges fieldread/fieldio do: analyzer functions UNION .pdata
    // RUNTIME_FUNCTIONs UNION the requested scope. Iterating rep.functions alone silently
    // missed writes inside functions the analyzer never indexed (short leaves without unwind
    // data), e.g. `mov byte [r11+0x4330], cl` at +0x4C1EAB reported as "0 write site(s)".
    // fieldread found it; the two verbs must not disagree about which code exists.
    std::vector<std::pair<uint32_t, uint32_t>> wranges; uint64_t wExec = 0;
    fieldpp::collectCodeRanges(img, secs, rep, scope, wranges, wExec);
    // CHUNK AND RESYNC, DO NOT TRUNCATE. This used to be `if (e - b > 0x40000) e = b + 0x40000;`,
    // which was survivable only while collectCodeRanges returned per-function ranges. Now that it
    // sweeps whole executable sections, a densely packed .text arrives as ONE multi-megabyte range
    // and the clamp discarded everything past its first 256 KB. Compounding it, one cs_disasm per
    // window stops dead at the first undecodable byte and returns only what preceded it.
    // Net effect, measured: `fieldwrite 0x4584` reported "0 write site(s)" for a field written by
    // `vmovups ymmword ptr [r13+0x4584], ymm0` at +0x55D4FC - which `fieldio`, already fixed, found.
    // Same defect and same fix as ripxref; fieldwrite was the last verb still on the old scanner.
    uint64_t fwScanned = 0, fwDecoded = 0; size_t fwResyncs = 0; std::set<uint32_t> fwSeen;
    for (auto& fe : wranges) {
        if (capped) break;
        uint32_t rb = fe.first, re_ = fe.second; if (re_ <= rb) continue;
        if (!scope.overlaps(rb, re_)) continue;                                          // outside --in/--range
      for (uint32_t b = rb; b < re_ && !capped; ) {
        uint32_t e = ((re_ - b) > 0x40000u) ? (b + 0x40000u) : re_;
        const ExSec* s = secOf(b);
        if (!s || !(s->ch & 0x20000000u)) { b = e; continue; }
        uint32_t off = b - s->va; if (off >= s->rs) { b = e; continue; }
        size_t fo = (size_t)s->rp + off, clen = (std::min)((size_t)(e - b), (size_t)(s->rs - off));
        if (fo + clen > img.size()) clen = img.size() - fo;
        uint32_t nextB = (e >= re_) ? re_ : (e - 16u);      // 16-byte overlap at window seams
        fwScanned += clen;
        for (size_t pos = 0; pos < clen && !capped; ) {
        cs_insn* ins = nullptr; size_t n = cs_disasm(h, img.data() + fo + pos, clen - pos, base + b + pos, 0, &ins);
        for (size_t i = 0; i < n && !capped; ++i) { cs_insn& in = ins[i]; if (!in.detail) continue; cs_x86& d = in.detail->x86;
            if (d.op_count < 1) continue;
            cs_x86_op& dst = d.operands[0];
            if (dst.type != X86_OP_MEM) continue;
            if (dst.mem.base == X86_REG_RIP || dst.mem.base == X86_REG_INVALID) continue;  // register-based dest only
            if (!wantsDisp((int64_t)dst.mem.disp)) continue;
            // P0.1: a WRITE is not only `mov`. or/and/xor/bts/btr/btc/inc/dec/add/sub all write
            // the field in place, and on a bitmask field they are the ONLY interesting writers.
            // Share fieldio's classifier so the two verbs cannot disagree, and so a compare
            // (`test`/`cmp`, which writes flags and NOT memory) is never counted as a writer.
            bool mReads = false, mWrites = false;
            if (!fieldpp::memAccessFlags(in, dst, 0, mReads, mWrites) || !mWrites) continue;
            if (wantSize && dst.size != (uint8_t)wantSize) continue;
            if (!baseReg.empty() && !RegMatches(h, dst.mem.base, baseReg)) continue;         // --base-reg
            if (!scope.contains((uint32_t)(in.address - base))) continue;                    // --in / --range
            if (haveVal) { bool ok = false;
                for (int k = 1; k < d.op_count; ++k) if (d.operands[k].type == X86_OP_IMM && (long long)d.operands[k].imm == wantVal) { ok = true; break; }
                if (!ok) continue; }
            uint32_t rva = (uint32_t)(in.address - base); auto f = containing(rva);
            if (!fwSeen.insert(rva).second) continue;      // window-overlap duplicate at a seam
            std::string fn = f.begin ? nameOf(f.begin) : "(no function)"; uint32_t foff = f.begin ? rva - f.begin : 0;

            // Direct in-place update: the instruction itself reads and rewrites the field.
            std::string kind = (mReads && mWrites) ? "rmw" : "write";
            std::string note = FwOpNote(in.id);

            // Register-mediated update: `mov eax,[rcx+OFF] / btr eax,edi / mov [rcx+OFF],eax`.
            // The store looks like a plain `mov`, so reporting only the store answers
            // "who writes this field" with a technically-true, semantically-useless list --
            // the btr is the actual writer and it is what identifies the field as a bitmask.
            FwRmwChain chain;
            if (kind == "write" && d.op_count >= 2 && d.operands[1].type == X86_OP_REG)
                chain = FwTraceRmw(h, ins, n, i, d.operands[1].reg, dst, (int64_t)dst.mem.disp, base);
            if (chain.found) { kind = "rmw-via-reg";
                if (note.empty()) for (auto& m : chain.mods)                      // the modifier that gives the field its meaning
                    if (!m.note.empty() && m.note != "(copy)") { note = m.note.substr(1, m.note.size() - 2); break; } }
            if (kind != "write") ++rmwCount;

            // Frame local? rsp always; rbp only where UNWIND_INFO names it the frame register
            // (the same rule `digest --where writes:` uses, so the two verbs agree).
            const int dstGp = fieldpp::gpIndex(dst.mem.base);
            const bool frameLocal = dstGp == 4 || (dstGp == 5 && fieldpp::unwindFrameRegister(img, odsecs, rva) == 5);
            if (json) { std::string txt = std::string(in.mnemonic) + " " + in.op_str;
                // std::string, not a fixed char buffer: a long modifier chain used to be cut
                // mid-object by snprintf and the whole document stopped being JSON.
                std::string jmods;
                for (size_t m = 0; m < chain.mods.size(); ++m) { char mb[48];
                    snprintf(mb, sizeof mb, "%s{\"at\":\"0x%X\",", m ? "," : "", chain.mods[m].rva);
                    jmods += mb; jmods += "\"text\":\"" + JsonEsc(chain.mods[m].text) + "\",\"note\":\"" + JsonEsc(chain.mods[m].note) + "\"}"; }
                char jb[200];
                snprintf(jb, sizeof jb, "%s{\"at\":\"0x%X\",\"in_rva\":\"0x%X\",\"in_off\":\"0x%X\",\"size\":%u,\"frame_local\":%s,",
                    hitCount ? "," : "", rva, f.begin, foff, (unsigned)dst.size, frameLocal ? "true" : "false");
                jsites += jb;
                jsites += "\"in\":\"" + JsonEsc(fn) + "\",\"in_how\":\"" + std::string(f.how ? f.how : "none") + "\",\"kind\":\"" + kind +
                          "\",\"note\":\"" + JsonEsc(note) + "\",\"text\":\"" + JsonEsc(txt) + "\",\"loads_field_at\":" +
                          (chain.found ? ("\"0x" + ToHexStr(chain.loadRva) + "\"") : std::string("null")) + ",\"modifiers\":[" + jmods + "]}"; }
            else if (printAll || printLimit <= 0 || hitCount < printLimit) {
                std::string tail;
                if (kind != "write") { tail = "   [" + kind; if (!note.empty()) tail += ": " + note; tail += "]"; }
                else if (!note.empty()) tail = "   (" + note + ")";
                if (frameLocal) tail += "   [frame local]";
                printf("%s+0x%-7X in %s+0x%-5X%s  %s %s%s\n", moduleName.c_str(), rva, fn.c_str(), foff,
                    fieldpp::ownerSuffix(f.how), in.mnemonic, in.op_str, tail.c_str());
                // Print the chain oldest-first: load of the field, then each modifier.
                if (chain.found) {
                    printf("      <- +0x%-7X %s   (loads the SAME field: this store is a read-modify-write)\n",
                           chain.loadRva, chain.loadText.c_str());
                    for (size_t m = chain.mods.size(); m-- > 0; )
                        printf("      <- +0x%-7X %s%s%s\n", chain.mods[m].rva, chain.mods[m].text.c_str(),
                               chain.mods[m].note.empty() ? "" : "   ", chain.mods[m].note.c_str());
                }
            }
            if (maxHits > 0 && ++hitCount >= maxHits) capped = true; else if (maxHits <= 0) ++hitCount;
        }
        // Advance by what capstone REALLY produced, not by the window length.
        size_t adv = n ? (size_t)((ins[n - 1].address + ins[n - 1].size) - (base + b + pos)) : 0;
        if (n) cs_free(ins, n);
        fwDecoded += adv; pos += adv;
        if (pos < clen) { ++pos; ++fwResyncs; }            // step over the byte capstone choked on
        }
        b = nextB;
      }
    }
    cs_close(&h);
    // The REVERSEME_ACCESS_AUDIT report is emitted once per process from an atexit hook in
    // MemAccess.h, so it covers whichever verb ran rather than just this one.
    if (json) {
        printf("{\"module\":\"%s\",\"disp\":\"0x%llX\",\"base_reg\":%s,\"want_value\":%s,\"want_size\":%s,"
               "\"count\":%d,\"rmw_count\":%d,\"capped\":%s,\"scope\":\"%s\",\"sites\":[%s]}\n",
               JsonEsc(moduleName).c_str(), (unsigned long long)wantDisp,
               baseReg.empty() ? "null" : ("\"" + JsonEsc(baseReg) + "\"").c_str(),
               haveVal ? std::to_string(wantVal).c_str() : "null",
               wantSize ? std::to_string(wantSize).c_str() : "null",
               hitCount, rmwCount, capped ? "true" : "false", JsonEsc(scope.summary()).c_str(), jsites.c_str());
        return 0;
    }
    if (wantDisps.size() > 1) {
        printf("// searched %zu displacement(s) for this storage:", wantDisps.size());
        for (int64_t w : wantDisps) printf(" 0x%llX", (unsigned long long)w);
        printf("   (--also / --rebased)\n");
    }
    char rmwNote[96] = "";
    if (rmwCount) snprintf(rmwNote, sizeof rmwNote, ", %d of them read-modify-write", rmwCount);
    printf("// fieldwrite %s -> [%s+0x%llX]%s%s: %d write site(s)%s%s%s\n", moduleName.c_str(),
        baseReg.empty() ? "reg" : baseReg.c_str(), (unsigned long long)wantDisp,
        haveVal ? " ==imm" : "", wantSize ? " (sized)" : "", hitCount, rmwNote,
        capped ? " (capped)" : "", scope.summary().c_str());
    if (!printAll && printLimit > 0 && hitCount > printLimit)
        printf("// ... %d more site(s) not printed (first %d shown; --limit N or --all, --json has all)\n", hitCount - printLimit, printLimit);
    if (!scope.active() && hitCount > 40)
        printf("//   too many hits? narrow it:  --in <fn|rva>  |  --range <lo>-<hi>  |  --base-reg <reg>\n");
    // A bare "0 write site(s)" reads as PROOF that nothing writes the field. It is
    // not: the same storage is routinely reached through a different base pointer
    // at a different displacement (container+0x57238 IS session+0x5B328), and this
    // verb only matches the displacement it was given.
    // INDEX FOLDING: MSVC often folds a record's base offset into the INDEX
    // (`add rax,0x52C; lea rax,[rax+rax*2]; mov [base+rax*4],…` IS [base+i*0xC+0x3E10]),
    // leaving displacement 0. Such a site can never match a displacement search, so say
    // so whenever the requested displacement factors as stride*count.
    {
        std::string folds; int nf = 0;
        for (int stride : { 4, 8, 0xC, 0x10, 0x18, 0x20, 0x28, 0x30, 0x40, 0x60, 0x80, 0xB0, 0x128 }) {
            if (wantDisp <= 0 || (wantDisp % stride) != 0) continue;
            long long folded = wantDisp / stride;
            if (folded < 0x10 || folded > 0xFFFFF) continue;
            char b[96]; snprintf(b, sizeof b, "%s0x%X*0x%llX", nf ? ", " : "", stride, (unsigned long long)folded);
            folds += b;
            if (++nf >= 4) break;
        }
        if (nf)
            printf("//   NOTE: an access indexed by a RECORD may FOLD this offset into the index\n"
                   "//   (`add idx,K` then `[base+idx*stride]`), leaving displacement 0 — such sites cannot match ANY\n"
                   "//   displacement search. 0x%llX factors as: %s.  Cross-check with `bytesearch` for the folded\n"
                   "//   immediate that matches the record stride you expect.\n",
                   (unsigned long long)wantDisp, folds.c_str());
    }
    if (hitCount == 0)
        printf("//   0 sites is NOT proof nothing writes this field. The same storage is often reached through a\n"
               "//   DIFFERENT base pointer at a different displacement (e.g. container+0x%llX vs session+0x%llX when\n"
               "//   the container sits at session+0x40F0). Try `--rebased <K>` (also searches DISP-K and DISP+K, for a\n"
               "//   sub-object handed out as `lea rcx,[obj+K]`), `--also <disp>`, `fieldio` for readers too,\n"
               "//   or `digest --where touches:0x%llX` to find every function that mentions it at all.\n",
               (unsigned long long)wantDisp, (unsigned long long)(wantDisp + 0x40F0), (unsigned long long)wantDisp);
    return 0;
}

// fieldread <module> <disp> [--in <fn|rva>] [--size N] [--base <reg>] [--json] [--max N]
// fieldio   <module> <disp> ...        (writers + readers together, ordered by address)
//
// The DUAL of fieldwrite. `fieldwrite` finds who PRODUCES object+0xOFF; this finds who CONSUMES it
// and — the whole point — WHAT HAPPENS TO THE VALUE: the predicate it gates (with both branch
// targets), the call argument it becomes, where it is copied, or an honest "unknown".
//
// Flags mirror fieldwrite exactly (--in/--range/--base-reg/--size/--max/--json/--dll) so switching
// between the two verbs needs no re-learning; --base is accepted as an alias of --base-reg.
//   --both     on either verb prints the combined view (same as `fieldio`)
//   --selftest cross-check: assert reads UNION writes misses no instruction mentioning the
//              displacement, both within the scanned partition and under an independent linear sweep
static bool OpenIndexFor(const std::string& modName, const std::string& dllPath, bincache::View& view, std::string& sha, uint64_t& base);
static int RunFieldIo(int argc, char** argv, bool defaultReads, bool defaultWrites) {
    std::string dllOverride, baseReg, viaTok; std::vector<std::string> pos, inToks, rangeToks;
    std::vector<int64_t> ioAlso, ioRebase;   // --also / --rebased: other displacements naming this storage
    bool ioMaterialised = false; int ioMatWindow = 16;   // --materialised: offset carried in a register
    int maxHits = 0, wantSize = 0, followIns = 40, followBlocks = 6;
    int printLimit = 100; bool printAll = false;    // text output: hits PRINTED (all still counted)
    long long wantVal = 0; bool haveVal = false, json = false, both = false, selftest = false;
    bool noStack = false, noLea = false;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i];
        else if (a == "--json") json = true;
        else if (a == "--both") both = true;
        else if (a == "--selftest" || a == "--self-test") selftest = true;
        else if (a == "--no-stack") noStack = true;
        else if (a == "--no-lea") noLea = true;
        else if (a == "--val" && i + 1 < argc) { wantVal = strtoll(argv[++i], nullptr, 0); haveVal = true; }
        else if (a == "--size" && i + 1 < argc) wantSize = atoi(argv[++i]);
        else if (a == "--in" && i + 1 < argc) inToks.push_back(argv[++i]);
        else if (a == "--range" && i + 1 < argc) rangeToks.push_back(argv[++i]);
        else if (a == "--via" && i + 1 < argc) viaTok = argv[++i];
        else if ((a == "--base" || a == "--base-reg" || a == "--basereg" || a == "--reg") && i + 1 < argc) baseReg = argv[++i];
        else if ((a == "--follow" || a == "--follow-ins") && i + 1 < argc) followIns = atoi(argv[++i]);
        else if (a == "--follow-blocks" && i + 1 < argc) followBlocks = atoi(argv[++i]);
        else if ((a == "--max" || a == "--max-matches") && i + 1 < argc) maxHits = atoi(argv[++i]);
        else if (a == "--limit" && i + 1 < argc) printLimit = atoi(argv[++i]);
        else if (a == "--all") printAll = true;
        else if (a == "--also" && i + 1 < argc) { uint64_t v = 0; if (ParseHex64(NormaliseHex(argv[++i]), v)) ioAlso.push_back((int64_t)v); }
        else if ((a == "--rebased" || a == "--also-rebased") && i + 1 < argc) { uint64_t v = 0; if (ParseHex64(NormaliseHex(argv[++i]), v)) ioRebase.push_back((int64_t)v); }
        else if (a == "--materialised" || a == "--materialized" || a == "--mat") ioMaterialised = true;
        else if ((a == "--mat-window" || a == "--materialised-window") && i + 1 < argc) ioMatWindow = atoi(argv[++i]);
        else pos.push_back(a); }
    if (pos.size() < 2) {
        std::cerr << "usage: reverseme fieldread <module> <disp> [--in <fn|rva>] [--range <lo>-<hi>] [--size 1|2|4|8]\n"
                     "                              [--base <reg>] [--max N] [--json] [--both] [--selftest] [--dll <path>]\n"
                     "                              [--materialised [--mat-window N]]\n"
                     "       reverseme fieldio  <module> <disp> ...   (writers + readers, ordered by address)\n"
                     "  --materialised  ALSO match accesses whose offset arrives in a REGISTER rather than in the\n"
                     "                  instruction encoding (`mov eax,0x30 ; mov [rdi+rax],rbx` -- displacement\n"
                     "                  literally 0, invisible to every displacement search). Such hits are\n"
                     "                  INFERRED and are printed tagged [materialised] with the `mov` that made\n"
                     "                  the constant, so they are never mistaken for literal ones.\n";
        return rmhelp::UsageHint("fieldread"); }
    bool wantReads = defaultReads || both, wantWrites = defaultWrites || both;
    std::string moduleName = ResolveModuleName(TrimCopy(pos[0]));
    std::string path; uint64_t base = 0;
    if (!dllOverride.empty()) { path = WidenUtf8(dllOverride); if (!ReadPeImageBase(path, base)) { std::cerr << "[ERROR] can't read --dll path\n"; return 2; } NoteResolvedDll(path); }
    else if (!FindModulePath(moduleName, path, base)) { std::cerr << "[ERROR] couldn't find " << moduleName << " on disk. Pass --dll <path>.\n"; return 2; }
    std::string dispTok = TrimCopy(pos[1]); if (!dispTok.empty() && dispTok[0] == '+') dispTok.erase(0, 1);
    uint64_t dv = 0; if (!ParseHex64(NormaliseHex(dispTok), dv)) { std::cerr << "[ERROR] bad disp '" << pos[1] << "'\n"; return 1; }
    int64_t wantDisp = (int64_t)dv;
    std::vector<uint8_t> img; std::vector<ExSec> secs;
    if (!LoadPeImage(path, img, secs)) { std::cerr << "[ERROR] couldn't load PE image\n"; return 2; }
    std::string pe = WideToUtf8(path), err;
    NativeAnalyze::Report rep; NativeAnalyze::Analyze(pe, rep, err);
    std::map<uint32_t, std::string> names; for (auto& fe : rep.functions) if (!fe.name.empty()) names[fe.beginRva] = fe.name;
    { std::map<uint32_t, std::string> proj; LoadProjectLabels(moduleName, path, base, proj); for (auto& kv : proj) names[kv.first] = kv.second; }
    std::vector<std::pair<uint32_t, uint32_t>> fns; for (auto& fe : rep.functions) fns.push_back({ fe.beginRva, fe.endRva });
    std::sort(fns.begin(), fns.end());
    RvaScope scope;
    if (!inToks.empty() || !rangeToks.empty()) {
        std::vector<decpp::Sec> dsecs; for (auto& s : secs) dsecs.push_back({ s.va, 0u, s.rp, s.rs, s.ch });
        std::map<std::string, uint32_t> byName;
        for (auto& kv : names) { std::string l = rmnames::Bare(kv.second); for (auto& c : l) c = (char)tolower((unsigned char)c); byName[l] = kv.first; }
        for (auto& t : inToks)
            if (!ScopeAddIn(scope, t, base, img, dsecs, byName)) { std::cerr << "[ERROR] --in: can't resolve '" << t << "'\n"; return 1; }
        for (auto& t : rangeToks)
            if (!ScopeAddRange(scope, t, base)) { std::cerr << "[ERROR] --range: expected <lo>-<hi>, got '" << t << "'\n"; return 1; }
    }
    // --via G: only functions that reference global G (index SP_GLOBAL); hits are kept below
    // when their base register holds the qword loaded from G.
    uint32_t viaRva = 0;
    if (!viaTok.empty()) {
        if (!ResolveFnArg(moduleName, path, base, viaTok, viaRva, "--via")) return 1;
        bincache::View vv; std::string vsha; uint64_t vb = 0;
        if (!OpenIndexFor(moduleName, WideToUtf8(path), vv, vsha, vb)) return 2;
        for (uint32_t i = 0; i < vv.hdr->fnCount; ++i)
            if (vv.has(vv.fns[i], bincache::SP_GLOBAL, (int64_t)viaRva)) scope.ranges.push_back({ vv.fns[i].begin, vv.fns[i].end });
        char d[64]; snprintf(d, sizeof d, "via[g_%llX]:%zu-fn(s)", (unsigned long long)(base + viaRva), scope.ranges.size()); scope.descr.push_back(d);
        if (scope.ranges.empty()) { printf("// --via: no function references %s; nothing to search\n", viaTok.c_str()); return 0; }
    }
    // Owner attribution: analyzer list -> .pdata -> user scope -> labelled guess.
    // Shared with fieldwrite so the two verbs can never disagree about who owns an
    // address, and every hit records WHICH method answered (P0.2).
    std::vector<decpp::Sec> odsecs; for (auto& s : secs) odsecs.push_back({ s.va, 0u, s.rp, s.rs, s.ch });
    auto containing = [&](uint32_t r) -> fieldpp::Owner {
        return fieldpp::resolveOwner(img, odsecs, fns, scope, r, /*allowNearest=*/true); };
    auto nameOf = [&](uint32_t b) -> std::string { auto it = names.find(b); if (it != names.end() && !it->second.empty()) return it->second;
        char t[32]; snprintf(t, sizeof t, "sub_%llX", (unsigned long long)(base + b)); return t; };
    csh h = 0; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) { std::cerr << "[ERROR] capstone init\n"; return 4; }
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);

    fieldpp::ScanOptions o;
    o.disp = wantDisp; o.wantSize = wantSize; o.baseReg = baseReg;
    for (int64_t d2 : ioAlso)  o.altDisps.push_back(d2);
    for (int64_t k : ioRebase) { o.altDisps.push_back(wantDisp - k); o.altDisps.push_back(wantDisp + k); }
    if (!o.altDisps.empty()) {
        printf("// ALSO searching displacement(s):");
        for (int64_t d2 : o.altDisps) printf(" 0x%llX", (unsigned long long)d2);
        printf("   (the same storage addressed through another base)\n");
    }
    o.haveVal = haveVal; o.wantVal = wantVal;
    o.wantReads = wantReads; o.wantWrites = wantWrites;
    o.includeLea = !noLea; o.includeStack = !noStack;
    o.followIns = followIns > 0 ? followIns : 40; o.followBlocks = followBlocks > 0 ? followBlocks : 6;
    o.maxHits = maxHits;
    o.materialised = ioMaterialised; o.matWindow = ioMatWindow > 0 ? ioMatWindow : 16;
    auto res = fieldpp::scan(h, img, secs, base, rep, scope, o, nameOf, containing);
    if (viaRva) {   // keep accesses whose base register holds *G (linear walk from the owner's start)
        std::vector<fieldpp::Hit> kept; size_t dropped = 0;
        for (auto& x : res.hits) { uint32_t at = 0;
            auto fe = std::lower_bound(fns.begin(), fns.end(), std::make_pair(x.fnRva, 0u));
            uint32_t fend = (fe != fns.end() && fe->first == x.fnRva) ? fe->second : x.rva + 16;
            if (!x.stackBased && x.fnRva && gexplain::ViaLoaded(img, secs, base, x.fnRva, fend, x.rva, viaRva, x.baseReg, at)) {
                char b[64]; snprintf(b, sizeof b, "   [via *g_%llX loaded at 0x%llX]", (unsigned long long)(base + viaRva), (unsigned long long)(base + at));
                x.text += b; kept.push_back(x); }
            else ++dropped; }
        res.hits.swap(kept);
        fprintf(stderr, "// --via %s: %zu access(es) through the loaded pointer kept, %zu other +0x%llX access(es) in the same functions dropped\n",
                viaTok.c_str(), res.hits.size(), dropped, (unsigned long long)wantDisp);
    }

    fieldpp::SelfTestResult st; bool ranSelfTest = false;
    if (selftest) {
        // The self-test compares against the UNION of both directions, so force both on for it.
        fieldpp::ScanOptions uo = o; uo.wantReads = uo.wantWrites = true; uo.includeLea = true; uo.includeStack = true;
        uo.haveVal = false; uo.wantSize = 0; uo.maxHits = 0;
        auto uni = fieldpp::scan(h, img, secs, base, rep, scope, uo, nameOf, containing);
        std::set<uint32_t> rvas; for (auto& x : uni.hits) rvas.insert(x.rva);
        st = fieldpp::selfTest(h, img, secs, base, rep, scope, wantDisp, rvas);
        ranSelfTest = true;
    }
    cs_close(&h);

    const char* verb = (wantReads && wantWrites) ? "fieldio" : (wantWrites ? "fieldwrite" : "fieldread");
    if (json) {
        std::ostringstream j;
        j << "{\"verb\":\"" << verb << "\",\"module\":\"" << JsonEsc(moduleName) << "\"";
        { char b[48]; std::snprintf(b, sizeof b, "\"0x%llX\"", (unsigned long long)wantDisp); j << ",\"disp\":" << b; }
        j << ",\"base_reg\":" << (baseReg.empty() ? "null" : "\"" + JsonEsc(baseReg) + "\"")
          << ",\"want_size\":" << (wantSize ? std::to_string(wantSize) : "null")
          << ",\"scope\":\"" << JsonEsc(scope.summary()) << "\""
          << ",\"count\":" << res.hits.size() << ",\"capped\":" << (res.capped ? "true" : "false")
          << ",\"decode\":{\"scanned_bytes\":" << res.scannedBytes
          << ",\"resync_events\":" << res.gaps << ",\"skipped_bytes\":" << res.skippedBytes
          << ",\"recovered_hits\":" << res.recovered
          << ",\"materialised_hits\":" << res.materialised
          << ",\"materialised_constants_seen\":" << res.matConstants
          << ",\"materialised_constants_unused\":" << res.matNoUse
          << ",\"byte_candidates\":" << res.candidates
          << ",\"overlap_rejected\":" << res.overlapRejected
          << ",\"unresolved_candidates\":" << res.unresolvedCandidates
          << ",\"exec_bytes\":" << res.execBytes << ",\"uncovered_code_bytes\":" << res.uncoveredBytes << "}"
          << ",\"sites\":[";
        for (size_t i = 0; i < res.hits.size(); ++i) { auto& x = res.hits[i];
            char b[900];
            std::snprintf(b, sizeof b, "%s{\"at\":\"0x%X\",\"kind\":\"%s\",\"size\":%u,\"in\":\"%s\",\"in_rva\":\"0x%X\",\"in_off\":\"0x%X\","
                "\"in_how\":\"%s\","
                "\"base\":\"%s\",\"stack_based\":%s,\"frame_base_unknown\":%s,\"recovered\":%s,\"consensus_anchors\":%d,"
                "\"materialised\":%s,\"materialised_at\":%s,\"materialised_reg\":\"%s\",\"materialised_by\":\"%s\","
                "\"text\":\"%s\",\"bytes\":\"%s\",\"consumers\":[",
                i ? "," : "", x.rva, x.kind.c_str(), x.size, JsonEsc(x.fnName).c_str(), x.fnRva, x.fnOff,
                JsonEsc(x.fnHow).c_str(),
                JsonEsc(x.baseReg).c_str(), x.stackBased ? "true" : "false",
                x.frameBaseUnknown ? "true" : "false",
                x.recovered ? "true" : "false", x.consensusAnchors,
                x.materialised ? "true" : "false",
                x.materialised ? ("\"0x" + ToHexStr(x.matAt) + "\"").c_str() : "null",
                JsonEsc(x.matReg).c_str(), JsonEsc(x.matText).c_str(),
                JsonEsc(x.text).c_str(), JsonEsc(x.bytes).c_str());
            j << b;
            for (size_t c = 0; c < x.consumers.size(); ++c) { auto& cc = x.consumers[c];
                char cb[900];
                std::snprintf(cb, sizeof cb, "%s{\"kind\":\"%s\",\"at\":\"0x%X\",\"text\":\"%s\"",
                    c ? "," : "", cc.kind.c_str(), cc.at, JsonEsc(cc.text).c_str());
                j << cb;
                if (!cc.predicate.empty()) j << ",\"predicate\":\"" << JsonEsc(cc.predicate) << "\"";
                if (cc.taken || cc.notTaken) { char tb[96];
                    std::snprintf(tb, sizeof tb, ",\"taken\":\"0x%llX\",\"not_taken\":\"0x%llX\"",
                        (unsigned long long)cc.taken, (unsigned long long)cc.notTaken); j << tb; }
                if (cc.argIndex) j << ",\"arg_index\":" << cc.argIndex;
                if (!cc.target.empty()) j << ",\"target\":\"" << JsonEsc(cc.target) << "\"";
                j << "}";
            }
            j << "]}";
        }
        j << "]";
        if (ranSelfTest) {
            j << ",\"selftest\":{\"pass\":" << (st.pass() ? "true" : "false")
              << ",\"union_sites\":" << st.unionCount << ",\"naive_sites\":" << st.naiveCount
              << ",\"sweep_sites\":" << st.sweepCount << ",\"sweep_skipped_bytes\":" << st.sweepSkippedBytes
              << ",\"missed\":[";
            for (size_t i = 0; i < st.naiveMissed.size(); ++i) j << (i ? "," : "") << "\"" << JsonEsc(st.naiveMissed[i]) << "\"";
            j << "],\"sweep_only_review\":[";
            for (size_t i = 0; i < st.sweepOnly.size() && i < 50; ++i) j << (i ? "," : "") << "\"" << JsonEsc(st.sweepOnly[i]) << "\"";
            j << "]}";
        }
        j << "}";
        printf("%s\n", j.str().c_str());
        return (ranSelfTest && !st.pass()) ? 5 : 0;
    }

    printf("// %s %s -> [%s+0x%llX]%s: %zu site(s)%s%s\n", verb, moduleName.c_str(),
        baseReg.empty() ? "reg" : baseReg.c_str(), (unsigned long long)wantDisp,
        wantSize ? " (sized)" : "", res.hits.size(), res.capped ? " (CAPPED — raise --max)" : "",
        scope.summary().c_str());
    if (res.gaps)
        printf("// WARNING: decoder resynced %u time(s), stepping over %llu undecodable byte(s). "
               "A byte-level prefilter + consensus decode then re-checked those regions.\n",
               res.gaps, (unsigned long long)res.skippedBytes);
    if (res.recovered)
        printf("// RECOVERED: %d site(s) the linear decode desynced past were recovered from raw bytes "
               "(marked [recovered] below; their consumers are reported as unknown, not guessed).\n", res.recovered);
    if (res.unresolvedCandidates)
        printf("// UNRESOLVED: of %llu raw byte position(s) that literally encode 0x%llX, %llu could not be explained "
               "as an instruction by any decode anchor. These are overwhelmingly incidental data bytes (jump tables, "
               "constants, other operands), NOT suppressed hits — but they are the honest upper bound on what a "
               "byte-level scan cannot rule out.\n",
               (unsigned long long)res.candidates, (unsigned long long)wantDisp,
               (unsigned long long)res.unresolvedCandidates);
    if (res.overlapRejected)
        printf("// REJECTED: %llu candidate start(s) fell strictly inside an already-decoded instruction "
               "(a mis-decode, e.g. skipping a REX prefix) and were discarded rather than reported.\n",
               (unsigned long long)res.overlapRejected);
    if (ioMaterialised) {
        printf("// MATERIALISED: %d site(s) below are marked [materialised]. Their instruction encodes displacement 0;\n"
               "//   the offset 0x%llX arrived in a register from a nearby `mov reg,imm`. These are INFERRED, not read\n"
               "//   off the operand: the inference is sound only if that register still held the constant and the OTHER\n"
               "//   register really is the object pointer. The `mov` is printed with each hit so you can check.\n",
               res.materialised, (unsigned long long)wantDisp);
        printf("//   %llu `mov reg,0x%llX` site(s) were found in scope; %llu had no memory use of that register within\n"
               "//   %d instruction(s) and are NOT reported (they are constants used for something else).\n",
               (unsigned long long)res.matConstants, (unsigned long long)wantDisp,
               (unsigned long long)res.matNoUse, o.matWindow);
    }
    // Unscoped runs now sweep every executable byte, so this fires only on a real
    // gap. It states the shortfall as an ABSOLUTE byte count first: a percentage
    // alone rounds a genuine hole to "100.0%" and reads as completeness.
    if (res.uncoveredBytes)
        printf("// NOTE: %llu of %llu byte(s) in scope were NOT disassembled (%.2f%% covered). "
               "A field access in those bytes would not appear above.\n",
               (unsigned long long)res.uncoveredBytes, (unsigned long long)res.execBytes,
               res.execBytes ? 100.0 * (double)(res.execBytes - res.uncoveredBytes) / (double)res.execBytes : 0.0);
    size_t printedHits = 0;
    for (auto& x : res.hits) {
        if (!printAll && printLimit > 0 && (int)printedHits >= printLimit) break;
        ++printedHits;
        char rec[80] = ""; if (x.recovered) std::snprintf(rec, sizeof rec, "  [recovered: %d decode anchor(s) agree]", x.consensusAnchors);
        // rbp is only a frame base where UNWIND_INFO says so; in frame-pointer-omitted code
        // (the x64 default) `[rbp+disp]` is an ordinary struct-field access. Claiming FRAME
        // LOCAL there was wrong and contradicted fieldwrite on the very same instruction.
        const char* baseNote = x.stackBased
            ? "  (base is a FRAME POINTER — a frame local, not a struct field)"
            : (x.frameBaseUnknown ? "  (rbp base, no unwind info: frame-local vs struct field UNKNOWN)" : "");
        printf("\n%s+0x%-7X in %s+0x%-5X%s  [%s]%s%s\n", moduleName.c_str(), x.rva, x.fnName.c_str(), x.fnOff,
               fieldpp::ownerSuffix(x.fnHow.c_str()),
               x.kind.c_str(), baseNote, rec);
        printf("    %-56s ; %s\n", x.text.c_str(), x.bytes.c_str());
        if (x.materialised)
            printf("      [materialised] offset 0x%llX is NOT in this instruction; it came from %s, set at +0x%X by\n"
                   "                     `%s` ; %s   -- INFERRED hit, verify %s still held it here.\n",
                   (unsigned long long)wantDisp, x.matReg.c_str(), x.matAt, x.matText.c_str(),
                   x.matBytes.c_str(), x.matReg.c_str());
        for (auto& c : x.consumers) printf("      -> %s\n", c.text.c_str());
    }
    if (printedHits < res.hits.size())
        printf("\n// ... %zu more hit(s) not printed (first %zu shown; --limit N, --all, or --json)\n", res.hits.size() - printedHits, printedHits);
    if (!scope.active() && res.hits.size() > 40)
        printf("\n//   too many hits? narrow it:  --in <fn|rva>  |  --range <lo>-<hi>  |  --base <reg>  |  --size N\n");
    if (ranSelfTest) {
        printf("\n// ---- self-test: does (reads UNION writes) miss any instruction mentioning +0x%llX? ----\n", (unsigned long long)wantDisp);
        printf("//   classified union: %d site(s);  naive displacement filter over the same code: %d site(s)\n", st.unionCount, st.naiveCount);
        if (st.naiveMissed.empty()) printf("//   PASS: the classified scan contains every naive match.\n");
        else { printf("//   FAIL: %zu instruction(s) matched the displacement but were NOT reported:\n", st.naiveMissed.size());
               for (auto& m : st.naiveMissed) printf("//     %s\n", m.c_str()); }
        printf("//   independent linear sweep of executable sections: %d site(s) (%llu byte(s) resynced)\n",
               st.sweepCount, (unsigned long long)st.sweepSkippedBytes);
        if (st.sweepOnly.empty()) printf("//   the sweep found nothing the union missed.\n");
        else { printf("//   REVIEW: %zu sweep-only match(es) — outside the analyzed function partition, or linear-sweep desync:\n", st.sweepOnly.size());
               size_t shown = 0; for (auto& m : st.sweepOnly) { if (shown++ >= 20) { printf("//     ... %zu more\n", st.sweepOnly.size() - 20); break; } printf("//     %s\n", m.c_str()); } }
        if (!st.pass()) return 5;
    }
    return 0;
}

// callchain <module> <start-fn|rva> --grep "<pattern>" [--depth D] [--max-fns M] [--regex] [--context K] [--jobs J] [--dll]
// NATIVE: walk callees transitively from a start function (bounded by depth + max-fns), decompile each,
// and grep the pseudo-C for the pattern. Finds "which function down this call tree does X".
static int RunCallChain(int argc, char** argv) {
    bool useRegex = false, noProject = false; std::string dllOverride, nameFilter, grepPat; int maxHits = 0, ctx = 0, jobs = 0;
    std::vector<std::string> pos; int depth = 6, maxFns = 800;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--depth" && i + 1 < argc) depth = atoi(argv[++i]);
        else if (a == "--max-fns" && i + 1 < argc) maxFns = atoi(argv[++i]);
        else if (a == "--regex") useRegex = true; else if (a == "--no-project") noProject = true;
        else if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i];
        else if (a == "--grep" && i + 1 < argc) grepPat = argv[++i];
        else if ((a == "--max" || a == "--max-matches") && i + 1 < argc) maxHits = atoi(argv[++i]);
        else if ((a == "--context" || a == "-C") && i + 1 < argc) ctx = atoi(argv[++i]);
        else if (a == "--jobs" && i + 1 < argc) jobs = atoi(argv[++i]);
        else pos.push_back(a); }
    if (pos.size() < 2) { std::cerr << "usage: reverseme callchain <module> <start-fn|rva> --grep \"<pattern>\" [--depth D] [--max-fns M] [--regex] [--jobs J] [--dll <path>]\n"; return rmhelp::UsageHint("callchain"); }
    std::string moduleName = ResolveModuleName(TrimCopy(pos[0])); std::string startTok = TrimCopy(pos[1]);
    if (grepPat.empty()) { for (size_t i = 2; i < pos.size(); ++i) { if (!grepPat.empty()) grepPat += " "; grepPat += pos[i]; } }
    if (grepPat.empty()) { std::cerr << "[ERROR] give a pattern via --grep \"<pattern>\" (or as a trailing arg)\n"; return 1; }
    std::string path; uint64_t base = 0;
    if (!dllOverride.empty()) { path = WidenUtf8(dllOverride); if (!ReadPeImageBase(path, base)) { std::cerr << "[ERROR] can't read --dll path\n"; return 2; } NoteResolvedDll(path); }
    else if (!FindModulePath(moduleName, path, base)) { std::cerr << "[ERROR] couldn't find " << moduleName << " on disk. Pass --dll <path>.\n"; return 2; }
    std::string pe = WideToUtf8(path); std::string err;
    NativeAnalyze::Report rep; if (!NativeAnalyze::Analyze(pe, rep, err)) { std::cerr << "[ERROR] analyze failed: " << err << "\n"; return 3; }
    std::map<uint32_t, std::string> names; std::map<uint32_t, uint32_t> fnEndOf; std::set<uint32_t> fnStartSet;
    for (auto& fe : rep.functions) { if (!fe.name.empty()) names[fe.beginRva] = fe.name; fnEndOf[fe.beginRva] = fe.endRva; fnStartSet.insert(fe.beginRva); }
    if (!noProject) { std::map<uint32_t, std::string> proj; LoadProjectLabels(moduleName, path, base, proj); for (auto& kv : proj) names[kv.first] = kv.second; }
    auto lower = [](std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s; };
    auto endOf = [&](uint32_t s) -> uint32_t { auto it = fnEndOf.find(s); if (it != fnEndOf.end()) return (uint32_t)it->second;
        unsigned a = 0, b = 0; std::string e; if (NativeAnalyze::FindContainingFunction(pe, s, a, b, e)) return b; return s; };
    // resolve the start function (rva or name/project label)
    uint32_t startRva = 0;
    { uint32_t r = 0; if (!ResolveFnArg(moduleName, path, base, startTok, r)) return 4;   // address OR name (Names.h)
      unsigned fs = 0, fe = 0; std::string e; if (NativeAnalyze::FindContainingFunction(pe, r, fs, fe, e)) startRva = fs; else startRva = r; }
    // BFS callees (transitive), bounded by depth + max-fns
    std::vector<uint32_t> order; std::set<uint32_t> have;
    auto addFn = [&](uint32_t s) { if (have.insert(s).second) order.push_back(s); };
    addFn(startRva);
    { std::vector<std::pair<uint32_t, int>> q{ { startRva, 0 } }; size_t qi = 0;
      while (qi < q.size() && (int)order.size() < maxFns) { uint32_t s = q[qi].first; int d = q[qi].second; ++qi; if (d >= depth) continue;
          std::vector<NativeAnalyze::CalleeSite> cs; if (!NativeAnalyze::FindDirectCalleesOf(pe, s, endOf(s), cs, err)) continue; std::set<uint32_t> seen;
          for (auto& c : cs) { if (!fnStartSet.count(c.calleeRva) || !seen.insert(c.calleeRva).second) continue; if ((int)order.size() >= maxFns) break;
              bool isNew = !have.count(c.calleeRva); addFn(c.calleeRva); if (isNew) q.push_back({ c.calleeRva, d + 1 }); } } }
    jobs = DefaultJobs(jobs);
    std::string startName = names.count(startRva) ? names[startRva] : ("sub_" + [&]{ char b[16]; snprintf(b, sizeof b, "%llX", (unsigned long long)(base + startRva)); return std::string(b); }());
    std::vector<uint8_t> gImg; std::vector<ExSec> gRaw; std::vector<decpp::Sec> gSecs;   // load once for string/global inlining
    if (LoadPeImage(path, gImg, gRaw)) for (auto& s : gRaw) gSecs.push_back({ s.va, 0u, s.rp, s.rs, s.ch });
    fprintf(stderr, "// callchain from %s: %zu functions in the call tree (depth<=%d), grepping \"%s\" (%d jobs)…\n", startName.c_str(), order.size(), depth, grepPat.c_str(), jobs);
    auto hits = GrepDecompileSet(pe, base, gImg, gSecs, order, names, grepPat, useRegex, ctx, maxHits, jobs, true);
    printf("// callchain %s <- %s \"%s\": %zu of %zu functions matched\n", moduleName.c_str(), startName.c_str(), grepPat.c_str(), hits.size(), order.size());
    for (auto& h : hits) { printf("\n%s  (%s+0x%X)\n", h.name.c_str(), moduleName.c_str(), h.rva); for (auto& l : h.lines) printf("%s\n", l.c_str()); }
    return 0;
}

// ---- crash dump analysis (the crash/analyze verb) ----
#if !RM_NO_MINIDUMP
// The entire crash/analyze/dumpread surface (dbghelp MiniDump* stream readers, the
// DbgEng CrashInfo bridge, the deep-scan heap walk, WER/GPU/HRESULT decoding) is
// dropped on Linux (RM_NO_MINIDUMP): dbghelp has no Linux equivalent and the
// external AnalyzeCrashDump()/ScanStackForReturnAddresses() live in the Windows-only
// analysis lib. The dispatch entries print "not supported in this build" instead.
static const char* ExceptionName(unsigned code) {
    switch (code) {
        case 0xC0000005: return "ACCESS_VIOLATION";
        case 0xC00000FD: return "STACK_OVERFLOW";
        case 0xC000001D: return "ILLEGAL_INSTRUCTION";
        case 0xC0000094: return "INTEGER_DIVIDE_BY_ZERO";
        case 0xC0000409: return "STACK_BUFFER_OVERRUN (/GS)";
        case 0x80000003: return "BREAKPOINT";
        case 0xC0000374: return "HEAP_CORRUPTION";
        case 0xC0000096: return "PRIVILEGED_INSTRUCTION";
        case 0xE0434352: return "CLR_EXCEPTION (.NET)";
        case 0xE06D7363: return "CPP_EXCEPTION";
        default: return "";
    }
}
// SEH-guard the DbgEng call (a corrupt/wrong-arch dump can AV inside the lib). No C++
// locals in this frame, so __except is well-formed.
static bool SafeAnalyzeCrash(const std::string& dp, CrashInfo& ci, std::string& err) {
    __try { return AnalyzeCrashDump(dp, ci, err); }
    __except (EXCEPTION_EXECUTE_HANDLER) { err = "DbgEng faulted on this dump (corrupt, or a different architecture)"; return false; }
}
static std::wstring NewestDump() {
    std::vector<std::wstring> dirs;
    dirs.push_back(L"C:\\CrashDumps");
    wchar_t lad[MAX_PATH]{}; if (GetEnvironmentVariableW(L"LOCALAPPDATA", lad, MAX_PATH)) dirs.push_back(std::wstring(lad) + L"\\CrashDumps");
    wchar_t cd[2048]{}; if (GetEnvironmentVariableW(L"REVERSEME_CRASH_DIRS", cd, 2048)) {
        std::wstring s = cd; size_t p = 0; for (;;) { size_t semi = s.find(L';', p);
            std::wstring d = s.substr(p, semi == std::wstring::npos ? std::wstring::npos : semi - p);
            if (!d.empty()) dirs.push_back(d); if (semi == std::wstring::npos) break; p = semi + 1; } }
    std::wstring best; FILETIME bestT{};
    for (auto& d : dirs) { WIN32_FIND_DATAW fd{}; HANDLE h = FindFirstFileW((d + L"\\*.dmp").c_str(), &fd); if (h == INVALID_HANDLE_VALUE) continue;
        do { if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
             if (best.empty() || CompareFileTime(&fd.ftLastWriteTime, &bestT) > 0) { bestT = fd.ftLastWriteTime; best = d + L"\\" + fd.cFileName; }
        } while (FindNextFileW(h, &fd)); FindClose(h); }
    return best;
}

// Known graphics-driver / D3D module name fragments → vendor. Lets the crash verb call out
// a GPU/driver crash (the kind that plagued the MccMapStudio renderer).
static const char* GpuVendor(const std::string& nameLc) {
    struct P { const char* frag; const char* vendor; };
    static const P pats[] = {
        {"nvwgf2um","NVIDIA"},{"nvoglv","NVIDIA"},{"nvd3dum","NVIDIA"},{"nvldumd","NVIDIA"},{"nvcuda","NVIDIA"},{"nvapi","NVIDIA"},{"nvlddmkm","NVIDIA"},{"nvgpucomp","NVIDIA"},
        {"atidxx","AMD"},{"atiumd","AMD"},{"atig6","AMD"},{"aticfx","AMD"},{"amdxc64","AMD"},{"amdihk","AMD"},{"atikmdag","AMD"},{"amdvlk","AMD"},{"amdxn","AMD"},
        {"igd","Intel"},{"igc64","Intel"},{"igdgmm","Intel"},{"igxelpicd","Intel"},{"igvk64","Intel"},
        {"d3d12","Direct3D"},{"d3d11","Direct3D"},{"d3d10","Direct3D"},{"d3d9","Direct3D"},{"dxgi","DXGI"},{"d3dcompiler","Direct3D"},{"dcomp","DirectComposition"},
        {"vulkan-1","Vulkan"},{"opengl32","OpenGL"},{"dxcore","DXCore"},{"gfxsdk","GFX SDK"},{"gameoverlayrenderer","Steam overlay"},{"sharpdx","SharpDX"},
        {0,0}
    };
    for (int i = 0; pats[i].frag; ++i) if (nameLc.find(pats[i].frag) != std::string::npos) return pats[i].vendor;
    return nullptr;
}
// DXGI / D3D / common HRESULTs — so a raw 0x887A0005 reads as DXGI_ERROR_DEVICE_REMOVED.
static const char* HresultName(uint32_t h) {
    switch (h) {
        case 0x887A0001: return "DXGI_ERROR_INVALID_CALL";
        case 0x887A0002: return "DXGI_ERROR_NOT_FOUND";
        case 0x887A0004: return "DXGI_ERROR_UNSUPPORTED";
        case 0x887A0005: return "DXGI_ERROR_DEVICE_REMOVED";
        case 0x887A0006: return "DXGI_ERROR_DEVICE_HUNG";
        case 0x887A0007: return "DXGI_ERROR_DEVICE_RESET";
        case 0x887A0020: return "DXGI_ERROR_DRIVER_INTERNAL_ERROR";
        case 0x887A0022: return "DXGI_ERROR_NOT_CURRENTLY_AVAILABLE";
        case 0x887A0026: return "DXGI_ERROR_SDK_COMPONENT_MISSING";
        case 0x887A002B: return "DXGI_ERROR_ACCESS_LOST";
        case 0x887A0001u + 0x2C: return "DXGI_ERROR_ACCESS_DENIED"; // 0x887A002D
        default: return nullptr;
    }
}
static bool IsDeviceRemovedReason(uint32_t h) {
    return h == 0x887A0006 || h == 0x887A0007 || h == 0x887A0020 || h == 0x887A002B || h == 0x887A0005;
}
// Read a module's file version off disk (the dump records the on-disk path).
static std::string FileVersionOf(const std::string& path) {
    if (path.empty()) return "";
    std::wstring wp = WidenUtf8(path);
    DWORD h = 0, sz = GetFileVersionInfoSizeW(wp.c_str(), &h); if (!sz) return "";
    std::vector<char> buf(sz); if (!GetFileVersionInfoW(wp.c_str(), 0, sz, buf.data())) return "";
    VS_FIXEDFILEINFO* fi = nullptr; UINT len = 0; if (!VerQueryValueW(buf.data(), L"\\", (void**)&fi, &len) || !fi) return "";
    char b[48]; snprintf(b, sizeof b, "%u.%u.%u.%u", HIWORD(fi->dwFileVersionMS), LOWORD(fi->dwFileVersionMS), HIWORD(fi->dwFileVersionLS), LOWORD(fi->dwFileVersionLS));
    return b;
}

// Deep dump scan (the "heap walk"): map the .dmp, walk its memory regions for DXGI
// device-removed HRESULTs (the smoking gun for a GPU/TDR crash), pull the WER comment,
// and the unloaded-module list — all data DbgEng's CrashInfo doesn't surface.
struct UnloadedMod { std::string name; uint64_t base, size; };
struct DeepScan {
    std::map<uint32_t, int> dxgiHits;     // hresult -> occurrence count in memory
    std::vector<std::string> strHits;     // notable marker strings found in memory
    std::wstring werComment;
    std::vector<UnloadedMod> unloaded;
    uint64_t scannedMB = 0; bool truncated = false; bool hadMemory = false;
};
static void DumpDeepScan(const std::wstring& dump, DeepScan& out) {
    HANDLE hF = CreateFileW(dump.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (hF == INVALID_HANDLE_VALUE) return;
    HANDLE hM = CreateFileMappingW(hF, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (!hM) { CloseHandle(hF); return; }
    void* base = MapViewOfFile(hM, FILE_MAP_READ, 0, 0, 0);
    if (!base) { CloseHandle(hM); CloseHandle(hF); return; }

    static const char* kStr[] = { "DXGI_ERROR_DEVICE_REMOVED","DXGI_ERROR_DEVICE_HUNG","DXGI_ERROR_DEVICE_RESET","DXGI_ERROR_DRIVER_INTERNAL_ERROR",
        "DXGI_ERROR_ACCESS_LOST","DeviceRemovedReason","GpuCrashDump","Aftermath","D3D12 ERROR","HUNG","DRED ", nullptr };
    std::set<std::string> strSeen;
    const uint64_t kCap = 768ull << 20; uint64_t scanned = 0;
    auto scanRegion = [&](const uint8_t* m, size_t n) {
        if (scanned >= kCap) { out.truncated = true; return; }
        size_t lim = (size_t)(std::min)((uint64_t)n, kCap - scanned); scanned += lim;
        for (size_t i = 0; i + 4 <= lim; ++i) { uint32_t v; memcpy(&v, m + i, 4); if ((v & 0xFFFF0000u) == 0x887A0000u && HresultName(v)) out.dxgiHits[v]++; }
        for (const char** kp = kStr; *kp; ++kp) { const char* k = *kp; size_t kl = strlen(k); if (strSeen.count(k) || kl > lim) continue;
            for (size_t i = 0; i + kl <= lim; ++i) if (m[i] == (uint8_t)k[0] && !memcmp(m + i, k, kl)) { strSeen.insert(k); break; } }
    };
    PMINIDUMP_DIRECTORY dir = nullptr; PVOID sp = nullptr; ULONG ss = 0;
    if (MiniDumpReadDumpStream(base, Memory64ListStream, &dir, &sp, &ss)) {
        auto* ml = (MINIDUMP_MEMORY64_LIST*)sp; uint64_t rva = ml->BaseRva; out.hadMemory = ml->NumberOfMemoryRanges > 0;
        for (ULONG64 i = 0; i < ml->NumberOfMemoryRanges && scanned < kCap; ++i) { auto& d = ml->MemoryRanges[i]; scanRegion((const uint8_t*)base + rva, (size_t)d.DataSize); rva += d.DataSize; }
    } else if (MiniDumpReadDumpStream(base, MemoryListStream, &dir, &sp, &ss)) {
        auto* ml = (MINIDUMP_MEMORY_LIST*)sp; out.hadMemory = ml->NumberOfMemoryRanges > 0;
        for (ULONG32 i = 0; i < ml->NumberOfMemoryRanges && scanned < kCap; ++i) { auto& d = ml->MemoryRanges[i]; scanRegion((const uint8_t*)base + d.Memory.Rva, (size_t)d.Memory.DataSize); }
    }
    out.scannedMB = scanned >> 20; for (auto& s : strSeen) out.strHits.push_back(s);

    if (MiniDumpReadDumpStream(base, CommentStreamW, &dir, &sp, &ss) && ss >= 2) out.werComment = std::wstring((wchar_t*)sp, ss / 2);
    else if (MiniDumpReadDumpStream(base, CommentStreamA, &dir, &sp, &ss) && ss >= 1) out.werComment = WidenUtf8(std::string((char*)sp, ss));
    while (!out.werComment.empty() && (out.werComment.back() == L'\0' || out.werComment.back() == L'\n' || out.werComment.back() == L'\r')) out.werComment.pop_back();

    if (MiniDumpReadDumpStream(base, UnloadedModuleListStream, &dir, &sp, &ss)) {
        auto* ul = (MINIDUMP_UNLOADED_MODULE_LIST*)sp; const uint8_t* e = (const uint8_t*)sp + ul->SizeOfHeader;
        for (ULONG32 i = 0; i < ul->NumberOfEntries && i < 64; ++i) { auto* um = (MINIDUMP_UNLOADED_MODULE*)(e + (size_t)i * ul->SizeOfEntry);
            auto* ms = (MINIDUMP_STRING*)((uint8_t*)base + um->ModuleNameRva);
            std::wstring nm(ms->Buffer, ms->Length / 2);
            out.unloaded.push_back({ WideToUtf8(nm), um->BaseOfImage, um->SizeOfImage }); }
    }
    UnmapViewOfFile(base); CloseHandle(hM); CloseHandle(hF);
}

// ---- read arbitrary VA memory out of a minidump (object / pointer-chain walking) ----
// Maps the .dmp, indexes its memory regions (Memory64List / MemoryList) into a VA->file
// map, and reads bytes at any captured VA. Resolves qwords to clean module+offset using
// the dump's own module list. Powers the `dumpread` verb (post-mortem struct walking).
struct DumpMem {
    HANDLE hF = INVALID_HANDLE_VALUE, hM = nullptr; void* base = nullptr;
    struct Region { uint64_t va, foff, size; };
    std::vector<Region> regions;
    struct Mod { std::string name; uint64_t base, size; };
    std::vector<Mod> mods;
    ~DumpMem() { if (base) UnmapViewOfFile(base); if (hM) CloseHandle(hM); if (hF != INVALID_HANDLE_VALUE) CloseHandle(hF); }
    bool open(const std::wstring& path) {
        hF = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (hF == INVALID_HANDLE_VALUE) return false;
        hM = CreateFileMappingW(hF, nullptr, PAGE_READONLY, 0, 0, nullptr); if (!hM) return false;
        base = MapViewOfFile(hM, FILE_MAP_READ, 0, 0, 0); if (!base) return false;
        PMINIDUMP_DIRECTORY dir = nullptr; PVOID sp = nullptr; ULONG ss = 0;
        if (MiniDumpReadDumpStream(base, Memory64ListStream, &dir, &sp, &ss)) {
            auto* ml = (MINIDUMP_MEMORY64_LIST*)sp; uint64_t rva = ml->BaseRva;
            for (ULONG64 i = 0; i < ml->NumberOfMemoryRanges; ++i) { auto& d = ml->MemoryRanges[i]; regions.push_back({ d.StartOfMemoryRange, rva, d.DataSize }); rva += d.DataSize; }
        } else if (MiniDumpReadDumpStream(base, MemoryListStream, &dir, &sp, &ss)) {
            auto* ml = (MINIDUMP_MEMORY_LIST*)sp;
            for (ULONG32 i = 0; i < ml->NumberOfMemoryRanges; ++i) { auto& d = ml->MemoryRanges[i]; regions.push_back({ d.StartOfMemoryRange, d.Memory.Rva, d.Memory.DataSize }); }
        }
        if (MiniDumpReadDumpStream(base, ModuleListStream, &dir, &sp, &ss)) {
            auto* ml = (MINIDUMP_MODULE_LIST*)sp;
            for (ULONG32 i = 0; i < ml->NumberOfModules; ++i) { auto& m = ml->Modules[i];
                auto* ms = (MINIDUMP_STRING*)((uint8_t*)base + m.ModuleNameRva);
                std::wstring w(ms->Buffer, ms->Length / 2); std::string n = WideToUtf8(w);
                size_t sl = n.find_last_of("\\/"); if (sl != std::string::npos) n = n.substr(sl + 1);
                mods.push_back({ n, m.BaseOfImage, m.SizeOfImage }); }
        }
        return !regions.empty();
    }
    bool read(uint64_t va, void* dst, size_t n) const {
        for (auto& r : regions) if (va >= r.va && va + n <= r.va + r.size) { memcpy(dst, (const uint8_t*)base + r.foff + (va - r.va), n); return true; }
        return false;
    }
    std::string modOff(uint64_t va) const {
        if (!va) return "0x0";
        for (auto& m : mods) if (va >= m.base && va < m.base + m.size) { char b[64]; snprintf(b, sizeof b, "%s+0x%llX", m.name.c_str(), (unsigned long long)(va - m.base)); return b; }
        char b[24]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)va); return b;
    }
    // Base VA of a loaded module by name (case-insensitive, matches with or without extension). 0 if absent.
    uint64_t modBase(const std::string& want) const {
        auto low = [](std::string s) { for (char& c : s) c = (char)tolower((unsigned char)c); return s; };
        std::string w = low(want);
        for (auto& m : mods) { std::string n = low(m.name);
            if (n == w || n == w + ".dll" || n == w + ".exe") return m.base; }
        return 0;
    }
};
static int RunDumpRead(int argc, char** argv) {
    // dumpread <dump.dmp> <VA> [size] [--chain off1,off2,...]
    std::string chainArg; long size = 64; std::vector<std::string> pos;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--chain" && i + 1 < argc) chainArg = argv[++i]; else pos.push_back(a); }
    if (pos.size() < 2) { std::cerr << "usage: reverseme dumpread <dump.dmp> <VA | module+0xRVA> [size] [--chain off1,off2,...]\n"; return rmhelp::UsageHint("dumpread"); }
    if (pos.size() >= 3) size = strtol(pos[2].c_str(), nullptr, 0);
    DumpMem dm;
    if (!dm.open(WidenUtf8(pos[0]))) { std::cerr << "[ERROR] cannot open/parse dump (no memory stream): " << pos[0] << "\n"; return 2; }
    // Address: full VA, or `module+0xRVA` resolved against the dump's own module list.
    uint64_t va = 0;
    { std::string a = TrimCopy(pos[1]); size_t plus = a.find('+');
      if (plus != std::string::npos) {
          std::string mod = TrimCopy(a.substr(0, plus)); uint64_t off = strtoull(NormaliseHex(TrimCopy(a.substr(plus + 1))).c_str(), nullptr, 0);
          uint64_t mb = dm.modBase(mod);
          if (!mb) { std::cerr << "[ERROR] module '" << mod << "' not found in dump's module list. Loaded modules with 'crash', or pass a full VA.\n"; return 2; }
          va = mb + off;
      } else va = strtoull(a.c_str(), nullptr, 0); }
    if (!chainArg.empty()) {
        std::vector<long> offs; { size_t p = 0; for (;;) { size_t c = chainArg.find(',', p); std::string t = chainArg.substr(p, c == std::string::npos ? std::string::npos : c - p);
            if (!t.empty()) offs.push_back(strtol(t.c_str(), nullptr, 0)); if (c == std::string::npos) break; p = c + 1; } }
        uint64_t cur = va; printf("chain start %s (0x%llX)\n", dm.modOff(cur).c_str(), (unsigned long long)cur);
        for (long off : offs) { uint64_t q; if (!dm.read(cur + off, &q, 8)) { printf("  [+0x%lX] NOT IN DUMP\n", off); return 3; }
            printf("  [%s +0x%lX] = 0x%llX  -> %s\n", dm.modOff(cur).c_str(), off, (unsigned long long)q, dm.modOff(q).c_str()); cur = q; }
        va = cur;
    }
    std::vector<uint8_t> buf(size);
    if (!dm.read(va, buf.data(), size)) { std::cerr << "[ERROR] VA 0x" << std::hex << va << " not present in dump memory\n"; return 3; }
    printf("// dump read %ld bytes @ va 0x%llX  (%s)\n", size, (unsigned long long)va, dm.modOff(va).c_str());
    for (long i = 0; i < size; i += 16) { printf("0x%llX  ", (unsigned long long)(va + i));
        for (int j = 0; j < 16; ++j) { if (i + j < size) printf("%02X ", buf[i + j]); else printf("   "); }
        printf(" |"); for (int j = 0; j < 16 && i + j < size; ++j) { uint8_t c = buf[i + j]; putchar(c >= 32 && c < 127 ? c : '.'); } printf("|\n"); }
    printf("qwords (resolved):\n");
    for (long i = 0; i + 8 <= size; i += 8) { uint64_t q; memcpy(&q, &buf[i], 8); printf("  +0x%02lX  0x%llX  -> %s\n", i, (unsigned long long)q, dm.modOff(q).c_str()); }
    return 0;
}
// ---- native minidump analyzer (fallback) --------------------------------------------------
// The prebuilt ReverseMe_Analysis.lib's AnalyzeCrashDump() rejects large (>~160 MB) dumps with
// "Not a valid minidump file (bad signature)" — its own preliminary header read does not use a
// full-file mapping, so on big WER / UE crash dumps the signature check lands on the wrong bytes.
// This native path maps the WHOLE file (MapViewOfFile(...,0,0,0) — 64-bit, size-agnostic) and
// walks the minidump streams directly, populating the exact same CrashInfo the DbgEng path does,
// so RunCrash's formatter is unchanged. It still rejects genuine non-MDMP files (signature check).
static bool NativeAnalyzeCrashDump(const std::string& dp, CrashInfo& ci, std::string& err) {
    ci.dumpPath = dp;
    ci.exceptionCode = 0; ci.exceptionAddress = 0; ci.exceptionRva = 0;
    ci.exceptionSymbolOffset = 0; ci.exceptionNumberParameters = 0;
    memset(ci.exceptionParameters, 0, sizeof ci.exceptionParameters);
    memset(ci.context, 0, sizeof ci.context);
    memset(ci.misc, 0, sizeof ci.misc);
    ci.ripBytes.valid = false; ci.ripBytes.rip = 0; ci.ripBytes.preBytes = 0; ci.ripBytes.data.clear();

    std::wstring wp = WidenUtf8(dp);
    HANDLE hF = CreateFileW(wp.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (hF == INVALID_HANDLE_VALUE) { err = "Cannot open dump file."; return false; }
    LARGE_INTEGER fsz{}; GetFileSizeEx(hF, &fsz);
    HANDLE hM = CreateFileMappingW(hF, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (!hM) { CloseHandle(hF); err = "cannot map dump file"; return false; }
    void* base = MapViewOfFile(hM, FILE_MAP_READ, 0, 0, 0);   // 64-bit whole-file view (the fix)
    if (!base) { CloseHandle(hM); CloseHandle(hF); err = "cannot view dump file"; return false; }
    auto cleanup = [&] { if (base) UnmapViewOfFile(base); if (hM) CloseHandle(hM); if (hF != INVALID_HANDLE_VALUE) CloseHandle(hF); };
    const uint8_t* fb = (const uint8_t*)base; uint64_t flen = (uint64_t)fsz.QuadPart;

    if (flen < sizeof(MINIDUMP_HEADER) || ((const MINIDUMP_HEADER*)base)->Signature != MINIDUMP_SIGNATURE) {
        cleanup(); err = "Not a valid minidump file (bad signature)."; return false; }

    // Modules
    PMINIDUMP_DIRECTORY dir = nullptr; PVOID sp = nullptr; ULONG ss = 0;
    if (MiniDumpReadDumpStream(base, ModuleListStream, &dir, &sp, &ss)) {
        auto* ml = (MINIDUMP_MODULE_LIST*)sp;
        for (ULONG32 i = 0; i < ml->NumberOfModules; ++i) { auto& m = ml->Modules[i];
            std::string full, nm;
            if (m.ModuleNameRva && m.ModuleNameRva + 4 <= flen) {
                auto* msr = (MINIDUMP_STRING*)(fb + m.ModuleNameRva);
                std::wstring w(msr->Buffer, msr->Length / 2); full = WideToUtf8(w); }
            nm = full; size_t sl = nm.find_last_of("\\/"); if (sl != std::string::npos) nm = nm.substr(sl + 1);
            CrashModule cm; cm.base = m.BaseOfImage; cm.size = m.SizeOfImage; cm.name = nm; cm.fullPath = full;
            ci.modules.push_back(std::move(cm)); }
    }
    auto modName = [&](uint64_t va, uint64_t& rvaOut) -> std::string {
        for (auto& m : ci.modules) if (va >= m.base && va < m.base + m.size) { rvaOut = va - m.base; return m.name; }
        rvaOut = 0; return ""; };

    // Memory (for RIP byte capture) — Memory64List (big dumps) or MemoryList
    struct Reg { uint64_t va, foff, size; }; std::vector<Reg> regions;
    if (MiniDumpReadDumpStream(base, Memory64ListStream, &dir, &sp, &ss)) {
        auto* ml = (MINIDUMP_MEMORY64_LIST*)sp; uint64_t rva = ml->BaseRva;
        for (ULONG64 i = 0; i < ml->NumberOfMemoryRanges; ++i) { auto& d = ml->MemoryRanges[i]; regions.push_back({ d.StartOfMemoryRange, rva, d.DataSize }); rva += d.DataSize; }
    } else if (MiniDumpReadDumpStream(base, MemoryListStream, &dir, &sp, &ss)) {
        auto* ml = (MINIDUMP_MEMORY_LIST*)sp;
        for (ULONG32 i = 0; i < ml->NumberOfMemoryRanges; ++i) { auto& d = ml->MemoryRanges[i]; regions.push_back({ d.StartOfMemoryRange, d.Memory.Rva, d.Memory.DataSize }); }
    }
    auto readMem = [&](uint64_t va, void* dst, size_t n) -> bool {
        for (auto& r : regions) if (va >= r.va && va + n <= r.va + r.size && r.foff + (va - r.va) + n <= flen) {
            memcpy(dst, fb + r.foff + (va - r.va), n); return true; } return false; };

    CrashContext* cctx = (CrashContext*)ci.context;
    CrashMisc*    cmsc = (CrashMisc*)ci.misc;

    // Exception record + faulting-thread register context
    if (MiniDumpReadDumpStream(base, ExceptionStream, &dir, &sp, &ss)) {
        auto* es = (MINIDUMP_EXCEPTION_STREAM*)sp; auto& er = es->ExceptionRecord;
        ci.exceptionCode = er.ExceptionCode;
        ci.exceptionAddress = er.ExceptionAddress;
        ci.exceptionNumberParameters = er.NumberParameters;
        for (ULONG i = 0; i < er.NumberParameters && i < 15; ++i) ci.exceptionParameters[i] = er.ExceptionInformation[i];
        ci.exceptionModule = modName(ci.exceptionAddress, ci.exceptionRva);
        cmsc->crashThreadId = es->ThreadId;
        if (es->ThreadContext.Rva && es->ThreadContext.DataSize >= sizeof(CONTEXT) &&
            es->ThreadContext.Rva + sizeof(CONTEXT) <= flen) {
            auto* c = (const CONTEXT*)(fb + es->ThreadContext.Rva);
            cctx->valid = true;
            cctx->Rax = c->Rax; cctx->Rbx = c->Rbx; cctx->Rcx = c->Rcx; cctx->Rdx = c->Rdx;
            cctx->Rsi = c->Rsi; cctx->Rdi = c->Rdi; cctx->Rbp = c->Rbp; cctx->Rsp = c->Rsp;
            cctx->R8 = c->R8; cctx->R9 = c->R9; cctx->R10 = c->R10; cctx->R11 = c->R11;
            cctx->R12 = c->R12; cctx->R13 = c->R13; cctx->R14 = c->R14; cctx->R15 = c->R15;
            cctx->Rip = c->Rip; cctx->EFlags = c->EFlags;
            cctx->SegCs = c->SegCs; cctx->SegSs = c->SegSs; cctx->SegDs = c->SegDs;
            cctx->SegEs = c->SegEs; cctx->SegFs = c->SegFs; cctx->SegGs = c->SegGs;
        }
    }

    // Faulting-instruction bytes (16 pre + up to 16 at RIP) so the formatter can disassemble.
    uint64_t rip = cctx->valid ? cctx->Rip : ci.exceptionAddress;
    if (rip) {
        unsigned char buf[32];
        if (readMem(rip - 16, buf, 32)) { ci.ripBytes.valid = true; ci.ripBytes.rip = rip; ci.ripBytes.preBytes = 16; ci.ripBytes.data.assign(buf, buf + 32); }
        else if (readMem(rip, buf, 16)) { ci.ripBytes.valid = true; ci.ripBytes.rip = rip; ci.ripBytes.preBytes = 0;  ci.ripBytes.data.assign(buf, buf + 16); }
    }

    // Thread count + OS / CPU info (for the summary line)
    if (MiniDumpReadDumpStream(base, ThreadListStream, &dir, &sp, &ss)) {
        auto* tl = (MINIDUMP_THREAD_LIST*)sp; cmsc->totalThreadCount = tl->NumberOfThreads; }
    if (MiniDumpReadDumpStream(base, SystemInfoStream, &dir, &sp, &ss)) {
        auto* si = (MINIDUMP_SYSTEM_INFO*)sp; cmsc->hasOsInfo = true;
        cmsc->osMajor = (unsigned short)si->MajorVersion; cmsc->osMinor = (unsigned short)si->MinorVersion; cmsc->osBuild = si->BuildNumber;
        cmsc->processorArchitecture = si->ProcessorArchitecture; cmsc->numberOfProcessors = si->NumberOfProcessors; }

    cleanup();
    return true;
}
// SEH-guard the native walk (a malformed dump could reference an out-of-range RVA). No C++
// locals with destructors in this frame, so __except is well-formed.
static bool SafeNativeAnalyzeCrash(const std::string& dp, CrashInfo& ci, std::string& err) {
    __try { return NativeAnalyzeCrashDump(dp, ci, err); }
    __except (EXCEPTION_EXECUTE_HANDLER) { err = "native minidump parse faulted (corrupt dump)"; return false; }
}

static int RunCrash(int argc, char** argv) {
    long budget = 0; std::string dumpArg;
    // The dump is the sole positional arg. `--budget N` caps output; `--dll <path>` is accepted
    // (and ignored) for call-site compatibility — the module table comes from the dump itself, so
    // an external DLL isn't needed. Any other `--flag value` pair is skipped, not mistaken for the dump.
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--budget" && i + 1 < argc) budget = atol(argv[++i]);
        else if (a == "--dll" && i + 1 < argc) ++i;               // accept + ignore (symbols come from the dump)
        else if (a.size() > 2 && a[0] == '-' && a[1] == '-' && i + 1 < argc) ++i;  // skip other --flag value pairs
        else dumpArg = a; }
    std::wstring dump = dumpArg.empty() ? NewestDump() : WidenUtf8(dumpArg);
    if (dump.empty()) { std::cerr << "usage: reverseme crash <dump.dmp>   (no arg = newest .dmp in %LOCALAPPDATA%\\CrashDumps + REVERSEME_CRASH_DIRS)\n"; return rmhelp::UsageHint("crash"); }
    std::string dp = WideToUtf8(dump), err;
    CrashInfo ci;
    if (!SafeAnalyzeCrash(dp, ci, err)) {
        // The DbgEng-backed lib path failed (notably: it rejects large >~160 MB dumps with a bad
        // "bad signature" error). Fall back to the native whole-file-mapped stream parser, which is
        // size-agnostic. Only surface an error if the native path also fails (e.g. a genuine non-dump).
        CrashInfo ci2; std::string nerr;
        if (SafeNativeAnalyzeCrash(dp, ci2, nerr)) { ci = std::move(ci2); }
        else { std::cerr << "[ERROR] " << (err.empty() ? nerr : err) << "\n"; return 3; }
    }
    const CrashContext* ctx = reinterpret_cast<const CrashContext*>(ci.context);
    const CrashMisc*    mc  = reinterpret_cast<const CrashMisc*>(ci.misc);
    DeepScan ds; DumpDeepScan(dump, ds);   // heap walk + WER comment + unloaded modules

    // EVERY address → clean "module.dll+0xoffset" from the dump's module table (offset from
    // the module LOAD BASE, never from a nearby export/import symbol). Non-module pointers
    // (stack/heap) are left raw. This is the whole point of the verb.
    auto modOff = [&](uint64_t va) -> std::string {
        if (!va) return "0x0";
        for (auto& m : ci.modules) if (va >= m.base && va < m.base + m.size) {
            char b[40]; snprintf(b, sizeof b, "+0x%llX", (unsigned long long)(va - m.base)); return m.name + b; }
        char b[24]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)va); return b;
    };

    std::ostringstream o; auto line = [&](const std::string& s) { o << s << "\n"; };
    line("================  CRASH ANALYSIS  ================");
    { size_t sl = dp.find_last_of("\\/"); line("Dump:    " + (sl == std::string::npos ? dp : dp.substr(sl + 1))); }
    { char code[16]; snprintf(code, sizeof code, "%08X", (unsigned)ci.exceptionCode); std::string exn = ExceptionName(ci.exceptionCode);
      std::string f = "Fault:   " + std::string(code) + (exn.empty() ? "" : ("  " + exn));
      if (ci.exceptionCode == 0xC0000005 && ci.exceptionNumberParameters >= 2) {
          const char* op = ci.exceptionParameters[0] == 0 ? "reading" : ci.exceptionParameters[0] == 1 ? "writing" : ci.exceptionParameters[0] == 8 ? "executing" : "accessing";
          f += "  —  " + std::string(op) + " " + modOff(ci.exceptionParameters[1]); }
      line(f); }
    line("In:      " + modOff(ci.exceptionAddress));    // crash location — ALWAYS clean module+offset
    if (IsGsCanaryFailure(ci)) line("  /GS STACK-COOKIE / BUFFER OVERRUN — faulting frame is __report_gsfailure;\n    the REAL corruption is a caller below.");
    if (IsManagedDump(ci)) line("  Managed (.NET) dump — native frames shown; managed frames need a CLR analyzer.");
    for (auto& m : ci.modules) if (ci.exceptionAddress >= m.base && ci.exceptionAddress < m.base + m.size) {
        char b[120]; snprintf(b, sizeof b, "Module:  %s  loaded @ 0x%llX  (size 0x%llX)", m.name.c_str(), (unsigned long long)m.base, (unsigned long long)m.size); line(b); break; }
    // Use-after-unload: a fault address inside an UNLOADED module = executing/reading freed module memory.
    // A currently-LOADED module takes precedence (a DLL can be unloaded then reloaded at the same base over the
    // process lifetime, leaving a stale unload record — that is NOT a use-after-unload).
    auto inLoaded = [&](uint64_t va) { for (auto& m : ci.modules) if (va >= m.base && va < m.base + m.size) return true; return false; };
    auto inUnloaded = [&](uint64_t va) -> const UnloadedMod* { for (auto& u : ds.unloaded) if (u.size && va >= u.base && va < u.base + u.size) return &u; return nullptr; };
    const UnloadedMod* faultUnl = inLoaded(ci.exceptionAddress) ? nullptr : inUnloaded(ci.exceptionAddress);
    if (faultUnl) { char b[180]; snprintf(b, sizeof b, "  ** USE-AFTER-UNLOAD: fault is in UNLOADED module %s (was @0x%llX) — the code/data was freed when its DLL unloaded. **", faultUnl->name.c_str(), (unsigned long long)faultUnl->base); line(b); }
    if (!ds.werComment.empty()) line("WER:     " + WideToUtf8(ds.werComment));

    // ---- GRAPHICS / GPU diagnosis (revived MccMapStudio heap-walk): is a graphics driver
    // implicated, and is there a DXGI device-removed / TDR signature in the exception or memory? ----
    { auto lc = [](std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s; };
      auto inGpu = [&](uint64_t va) -> const std::string* { for (auto& m : ci.modules) if (va >= m.base && va < m.base + m.size && GpuVendor(lc(m.name))) return &m.name; return nullptr; };
      const std::string* faultGpu = inGpu(ci.exceptionAddress);
      std::set<std::string> stackGpu; for (auto& f : ci.stack) { auto* g = inGpu(f.va); if (g) stackGpu.insert(*g); }
      std::set<uint32_t> exHres; if (HresultName(ci.exceptionCode)) exHres.insert(ci.exceptionCode);
      for (unsigned i = 0; i < ci.exceptionNumberParameters && i < 15; ++i) { uint32_t p = (uint32_t)ci.exceptionParameters[i]; if (HresultName(p)) exHres.insert(p); }
      const char* faultUnlGpu = (faultUnl ? GpuVendor(lc(faultUnl->name)) : nullptr);
      // Collect DXGI/D3D HRESULTs (exception record + heap-walked memory) and check for a device-removed/TDR reason.
      std::set<uint32_t> allHres = exHres; for (auto& kv : ds.dxgiHits) allHres.insert(kv.first);
      bool devRemoved = false; for (uint32_t hh : allHres) if (IsDeviceRemovedReason(hh)) devRemoved = true;
      // STRONG signal = a real GPU fault signature (fault in a driver, a DXGI HRESULT in the exception, or device-removed).
      // WEAK = drivers merely loaded / generic memory markers (e.g. NVIDIA's "Aftermath" string is present in any NV process).
      bool strong = faultGpu || faultUnlGpu || !exHres.empty() || devRemoved;
      bool any = strong || !stackGpu.empty() || !ds.dxgiHits.empty() || !ds.strHits.empty();
      if (any) {
          line(""); line(strong ? "---- GRAPHICS / GPU DIAGNOSIS ----" : "---- Graphics drivers (informational) ----");
          if (faultGpu) line("  ** FAULT IS INSIDE A GRAPHICS DRIVER: " + *faultGpu + "  (" + GpuVendor(lc(*faultGpu)) + ") **");
          else if (faultUnlGpu) line("  ** FAULT IS IN AN UNLOADED GRAPHICS DRIVER: " + faultUnl->name + "  (" + faultUnlGpu + ") — driver DLL was unloaded; executing freed driver code. **");
          else if (!stackGpu.empty()) { std::string s; for (auto& g : stackGpu) { if (!s.empty()) s += ", "; s += g; } line("  Graphics driver on the call stack: " + s); }
          for (uint32_t hh : allHres) { const char* nm = HresultName(hh); if (!nm) continue;
              char hx[16]; snprintf(hx, sizeof hx, "0x%08X", hh); std::string s = std::string("  ") + hx + "  " + nm;
              if (exHres.count(hh)) s += "   (in the exception)";
              if (ds.dxgiHits.count(hh)) s += "   (x" + std::to_string(ds.dxgiHits[hh]) + " in memory)";
              line(s); }
          if (devRemoved) line("  => DEVICE REMOVED / TDR — the GPU reset or the driver timed out/crashed. Usually a\n     driver bug, overclock, or VRAM exhaustion (check the driver version below), not app code.");
          std::set<std::string> shownV;
          for (auto& m : ci.modules) { if (!GpuVendor(lc(m.name))) continue; std::string ver = FileVersionOf(m.fullPath);
              if (!ver.empty() && shownV.insert(m.name).second) line("  driver: " + m.name + "  v" + ver); }
          if (!ds.strHits.empty()) { std::string s; for (auto& h : ds.strHits) { if (!s.empty()) s += ", "; s += h; } line("  memory markers: " + s); }
          if (ds.hadMemory) { char b[72]; snprintf(b, sizeof b, "  (heap-walked %lluMB of dump memory%s)", (unsigned long long)ds.scannedMB, ds.truncated ? ", capped" : ""); line(b); }
          if (!strong) line("  (no GPU-fault signature; drivers listed for reference — the crash is most likely elsewhere.)");
      } }

    uint64_t rip = ci.ripBytes.valid ? ci.ripBytes.rip : (ctx->valid ? ctx->Rip : 0);
    if (!ci.ripBytes.data.empty() && rip) {
        size_t off = (ci.ripBytes.preBytes < ci.ripBytes.data.size()) ? ci.ripBytes.preBytes : 0;
        line(""); line("Faulting instruction @ " + modOff(rip) + ":");
        csh h = 0; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) == CS_ERR_OK) {
            cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
            cs_insn* ins = nullptr; size_t n = cs_disasm(h, ci.ripBytes.data.data() + off, ci.ripBytes.data.size() - off, rip, 1, &ins);
            line(n ? ("   " + std::string(ins[0].mnemonic) + " " + ins[0].op_str) : "   (could not decode)");
            // Probable cause: correlate the faulting memory operand's base register with its value in the crash context.
            if (n && ins[0].detail && ctx->valid && ci.exceptionCode == 0xC0000005 && ci.exceptionNumberParameters >= 2) {
                uint64_t fa = ci.exceptionParameters[1];           // access target address (read/write/execute)
                if (ci.exceptionParameters[0] == 8) {
                    line("   => DEP / execute fault: tried to run non-code memory (corrupted return address, stale function pointer, or smashed vtable).");
                } else {
                    auto regVal = [&](unsigned r, bool& ok) -> uint64_t { ok = true; switch (r) {
                        case X86_REG_RAX: case X86_REG_EAX: return ctx->Rax; case X86_REG_RBX: case X86_REG_EBX: return ctx->Rbx;
                        case X86_REG_RCX: case X86_REG_ECX: return ctx->Rcx; case X86_REG_RDX: case X86_REG_EDX: return ctx->Rdx;
                        case X86_REG_RSI: case X86_REG_ESI: return ctx->Rsi; case X86_REG_RDI: case X86_REG_EDI: return ctx->Rdi;
                        case X86_REG_RBP: case X86_REG_EBP: return ctx->Rbp; case X86_REG_RSP: case X86_REG_ESP: return ctx->Rsp;
                        case X86_REG_R8: return ctx->R8; case X86_REG_R9: return ctx->R9; case X86_REG_R10: return ctx->R10; case X86_REG_R11: return ctx->R11;
                        case X86_REG_R12: return ctx->R12; case X86_REG_R13: return ctx->R13; case X86_REG_R14: return ctx->R14; case X86_REG_R15: return ctx->R15;
                        case X86_REG_RIP: return ctx->Rip; default: ok = false; return 0; } };
                    auto sentinel = [](uint64_t v) -> const char* {
                        if (v == 0) return "NULL";
                        if (v == 0xFFFFFFFFFFFFFFFFULL || v == 0xFFFFFFFFULL) return "-1 (an invalid-handle / 'none' index sentinel)";
                        if (v == 0xCCCCCCCCCCCCCCCCULL) return "0xCC.. (uninitialized STACK memory — /RTC fill)";
                        if (v == 0xCDCDCDCDCDCDCDCDULL) return "0xCD.. (uninitialized HEAP — debug CRT)";
                        if (v == 0xDDDDDDDDDDDDDDDDULL) return "0xDD.. (FREED heap — debug CRT)";
                        if (v == 0xFEEEFEEEFEEEFEEEULL) return "0xFEEE.. (FREED heap)";
                        if (v == 0xBAADF00DBAADF00DULL || v == 0xBAADF00DULL) return "0xBAADF00D (uninitialized HeapAlloc)";
                        return nullptr; };
                    const x86_op_mem* mem = nullptr;
                    for (int i = 0; i < ins[0].detail->x86.op_count; ++i)
                        if (ins[0].detail->x86.operands[i].type == X86_OP_MEM) { mem = &ins[0].detail->x86.operands[i].mem; break; }
                    bool explained = false;
                    // Only attribute the fault to a register when the captured context arithmetically reproduces the
                    // fault address (base + index*scale + disp == fault addr). Otherwise the context is stale/garbage
                    // relative to this RIP and a register correlation would be misleading.
                    if (mem && mem->base != X86_REG_INVALID) {
                        bool okB = false; uint64_t bv = regVal(mem->base, okB); const char* rn = cs_reg_name(h, mem->base);
                        uint64_t ix = 0; bool okI = true; if (mem->index != X86_REG_INVALID) ix = regVal(mem->index, okI);
                        uint64_t ea = bv + (mem->index != X86_REG_INVALID ? ix * (uint64_t)(mem->scale > 0 ? mem->scale : 1) : 0) + (uint64_t)mem->disp;
                        bool consistent = okB && okI && ea == fa;
                        if (consistent) { char b[240]; const char* sen = sentinel(bv);
                            const char* ds_ = mem->disp < 0 ? "-0x" : "+0x"; unsigned long long da_ = (unsigned long long)(mem->disp < 0 ? -mem->disp : mem->disp);
                            if (sen) { snprintf(b, sizeof b, "   => PROBABLE CAUSE: base register %s = %s; the dereference of [%s%s%llX] reads/writes a bad pointer.", rn ? rn : "reg", sen, rn ? rn : "reg", ds_, da_); line(b); explained = true; }
                            else if (fa < 0x10000) { snprintf(b, sizeof b, "   => PROBABLE CAUSE: NEAR-NULL dereference — %s = 0x%llX, field offset %s%llX lands at 0x%llX (low/null struct pointer).", rn ? rn : "reg", (unsigned long long)bv, ds_, da_, (unsigned long long)fa); line(b); explained = true; }
                            else if (fa >= 0x0000800000000000ULL) { snprintf(b, sizeof b, "   => WILD POINTER: fault address 0x%llX is non-canonical / kernel-space (%s = 0x%llX) — the base pointer is corrupted (often a -1 or uninitialized value).", (unsigned long long)fa, rn ? rn : "reg", (unsigned long long)bv); line(b); explained = true; } }
                    }
                    if (!explained && fa < 0x10000) { char b[140]; snprintf(b, sizeof b, "   => NEAR-NULL dereference (fault address 0x%llX is in the first 64 KB — almost always a null pointer + struct offset).", (unsigned long long)fa); line(b); }
                    else if (!explained && fa >= 0x0000800000000000ULL) { char b[140]; snprintf(b, sizeof b, "   => WILD POINTER (fault address 0x%llX is non-canonical / kernel-space — the pointer is corrupted, often a -1 or uninitialized value).", (unsigned long long)fa); line(b); }
                }
            }
            if (ins) cs_free(ins, n); cs_close(&h);
        }
    }
    if (ctx->valid) {
        line(""); line("Registers:   (-> where the value points, as module+offset)");
        auto reg = [&](const char* nm, uint64_t v) { std::string ann;
            for (auto& m : ci.modules) if (v >= m.base && v < m.base + m.size) { char b[48]; snprintf(b, sizeof b, "    -> %s+0x%llX", m.name.c_str(), (unsigned long long)(v - m.base)); ann = b; break; }
            char buf[48]; snprintf(buf, sizeof buf, "   %-3s %016llX", nm, (unsigned long long)v); line(std::string(buf) + ann); };
        reg("RIP", ctx->Rip); reg("RAX", ctx->Rax); reg("RBX", ctx->Rbx); reg("RCX", ctx->Rcx); reg("RDX", ctx->Rdx);
        reg("RSI", ctx->Rsi); reg("RDI", ctx->Rdi); reg("RBP", ctx->Rbp); reg("RSP", ctx->Rsp);
        reg("R8", ctx->R8); reg("R9", ctx->R9); reg("R10", ctx->R10); reg("R11", ctx->R11);
        reg("R12", ctx->R12); reg("R13", ctx->R13); reg("R14", ctx->R14); reg("R15", ctx->R15);
    }

    std::vector<ScannedFrame> scanned;
    if (ci.stack.size() < 4) scanned = ScanStackForReturnAddresses(dp, ci, 64);
    line(""); line("Call stack (" + std::to_string(ci.stack.size()) + (scanned.empty() ? "" : (" +" + std::to_string(scanned.size()) + " scanned")) + "):");
    int idx = 0;
    for (auto& f : ci.stack) { char num[8]; snprintf(num, sizeof num, "  %02d  ", idx++);
        std::string s = std::string(num) + modOff(f.va);
        if (!f.symbolName.empty() && f.symbolOffset == 0) s += "   " + f.symbolName;   // exact symbol only — never import+offset
        line(s); }
    if (!scanned.empty()) { line("  -- scanned return addresses (heuristic) --");
        for (auto& sf : scanned) { char num[8]; snprintf(num, sizeof num, "  %02d~ ", idx++); line(std::string(num) + modOff(sf.va)); } }

    { line(""); char tb[160]; snprintf(tb, sizeof tb, "Crash thread 0x%X  -  %u threads  -  %zu modules  -  %u CPUs",
            mc->crashThreadId, mc->totalThreadCount, ci.modules.size(), mc->numberOfProcessors); line(tb);
      if (mc->hasOsInfo) { char ob[48]; snprintf(ob, sizeof ob, "OS %u.%u build %u", mc->osMajor, mc->osMinor, mc->osBuild); line(ob); } }
    if (!ds.unloaded.empty()) {
        // Windows records every load/unload event over the process lifetime → dedup by (name, base), keep a cycle count.
        std::vector<std::pair<UnloadedMod, int>> uniqUnl;
        for (auto& u : ds.unloaded) { bool found = false;
            for (auto& p : uniqUnl) if (p.first.name == u.name && p.first.base == u.base) { p.second++; found = true; break; }
            if (!found) uniqUnl.push_back({ u, 1 }); }
        line(""); line("Recently UNLOADED modules (" + std::to_string(uniqUnl.size()) + " unique — a fault/frame here = use-after-unload):");
        for (auto& p : uniqUnl) {
            std::string cnt = p.second > 1 ? ("  (x" + std::to_string(p.second) + " load/unload cycles)") : "";
            bool isFault = faultUnl && faultUnl->name == p.first.name && faultUnl->base == p.first.base;
            char ub[200]; snprintf(ub, sizeof ub, "   %s  @ 0x%llX  (size 0x%llX)%s%s", p.first.name.c_str(),
                (unsigned long long)p.first.base, (unsigned long long)p.first.size, cnt.c_str(), isFault ? "   <-- FAULT HERE" : "");
            line(ub); } }
    if (!ci.modules.empty()) { line(""); line("Loaded modules (" + std::to_string(ci.modules.size()) + "):");
        size_t cap = 40, shown = 0; for (auto& m : ci.modules) { if (shown++ >= cap) { line("   ... +" + std::to_string(ci.modules.size() - cap) + " more"); break; }
            char b[140]; snprintf(b, sizeof b, "   %-30s @ 0x%llX  (0x%llX)", m.name.c_str(), (unsigned long long)m.base, (unsigned long long)m.size); line(b); } }

    line(""); line("NEXT STEPS");
    line("  explain crash fn:  reverseme explain " + modOff(ci.exceptionAddress));
    line("  decompile:         reverseme func " + modOff(ci.exceptionAddress));

    std::string out = o.str();
    if (budget > 0 && (long)out.size() > budget) { out = out.substr(0, (size_t)budget) + "\n… [truncated to --budget]\n"; }
    std::cout << out;
    return 0;
}
#else
// No dbghelp/DbgEng: the portable MDMP reader + x64 .pdata unwinder serves the same verbs.
#include "MiniDump.h"
static int RunCrash(int argc, char** argv)    { return mdmp::RunCrash(argc, argv); }
static int RunDumpRead(int argc, char** argv) { return mdmp::RunDumpRead(argc, argv); }
#endif // !RM_NO_MINIDUMP  (crash / analyze / dumpread verb)
#endif // REVERSEME_HAVE_NATIVE

// ---------------------------------------------------------------------------
// tag / untag / tags / find / show   --  the annotation store (Annotations.h)
// ---------------------------------------------------------------------------
// Names help a human read output; TAGS make a function findable later. A record
// is keyed by (build sha256, rva) so annotations can never be applied across
// builds whose RVAs have drifted.

// Resolve the binary a tag verb is talking about, plus its build hash. Every tag
// verb needs exactly this, and any of it failing is fatal: an annotation written
// against the wrong build is worse than no annotation.
static bool AnnotTarget(const std::string& moduleRaw, const std::string& dllOverride,
                        std::string& modName, std::string& path, uint64_t& base, std::string& sha) {
    modName = ResolveModuleName(TrimCopy(moduleRaw));
    if (!dllOverride.empty()) { path = WidenUtf8(dllOverride); if (!ReadPeImageBase(path, base)) { std::cerr << "[ERROR] can't read --dll path\n"; return false; } NoteResolvedDll(path); }
    else if (!FindModulePath(modName, path, base)) { std::cerr << "[ERROR] couldn't find " << modName << " on disk. Pass --dll <path>.\n"; return false; }
    sha = annot::Sha256File(path);
    if (sha.empty()) { std::cerr << "[ERROR] couldn't hash the binary; refusing to write annotations that cannot be pinned to a build.\n"; return false; }
    return true;
}

// Accept the address forms the other verbs print: bare hex RVA, full VA, and the
// synthetic `sub_<VA>` names `reach`/`guards`/`fieldwrite` emit.
static bool AnnotParseRva(const std::string& tokRaw, uint64_t base, uint32_t& rva) {
    std::string t = TrimCopy(tokRaw);
    if (t.size() > 4 && (t.compare(0, 4, "sub_") == 0 || t.compare(0, 4, "SUB_") == 0)) t = t.substr(4);
    size_t plus = t.find('+');
    if (plus != std::string::npos) t = t.substr(plus + 1);          // module+0xRVA
    uint64_t v = 0;
    if (!ParseHex64(NormaliseHex(t), v)) return false;
    rva = (uint32_t)(v >= base ? v - base : v);
    return true;
}

static void AnnotPrintOtherBuilds(const std::string& sha) {
    auto others = annot::OtherBuilds(sha);
    for (auto& o : others)
        printf("// NOTE: %zu annotation(s) exist for a DIFFERENT build (sha %s…%s). RVAs drift between builds,\n"
               "//       so they are NOT applied here. Re-derive them against this build before trusting them.\n",
               o.records, o.sha16.c_str(), o.module.empty() ? "" : (", " + o.module).c_str());
}

#include "NamesVerb.h"   // `names <module> stats|list|resolve|import|export` (docs/NAMES.md)
#include "HybridVerb.h"  // `hybrid <module> <function>... --src <file.c>` (docs/HYBRID.md)
#include "import/Verb.h"    // `import <module> --from ida|ghidra|file`, `import-script` (docs/release/IMPORT.md)
#include "import/Verb2.h"
#include "import/Verb3.h"

// tag <module> <addr> [tag ...] [--name N] [--note S] [--confidence high|med|low] [--evidence S] [--by W]
static int RunTag(int argc, char** argv) {
    std::string dll, name, note, conf, evid, by; std::vector<std::string> pos, tags; bool json = false, replaceNote = false;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dll = argv[++i];
        else if (a == "--name" && i + 1 < argc) name = argv[++i];
        else if (a == "--note" && i + 1 < argc) note = argv[++i];
        else if ((a == "--confidence" || a == "--conf") && i + 1 < argc) conf = argv[++i];
        else if (a == "--evidence" && i + 1 < argc) evid = argv[++i];
        else if (a == "--by" && i + 1 < argc) by = argv[++i];
        else if (a == "--json") json = true;
        else if (a == "--replace-note") replaceNote = true;
        else if (a == "--tag" && i + 1 < argc) tags.push_back(argv[++i]);
        else pos.push_back(a); }
    if (pos.size() < 2) { std::cerr << "usage: reverseme tag <module> <addr> [tag ...] [--name N] [--note S]"
                                       " [--confidence high|med|low] [--evidence S] [--by who] [--dll <path>]\n"; return rmhelp::UsageHint("tag"); }
    for (size_t i = 2; i < pos.size(); ++i) tags.push_back(pos[i]);
    if (conf == "medium") conf = "med";                    // friendly alias for the middle level
    if (!conf.empty() && conf != "high" && conf != "med" && conf != "low") {
        if (conf == "verified")
            std::cerr << "[ERROR] --confidence has no 'verified' level; it is high|med|low. To record WHAT makes a\n"
                         "        claim verified, put the proof in --evidence \"...\" (and use --confidence high).\n";
        else
            std::cerr << "[ERROR] --confidence must be high|med|low (or 'medium', got '" << conf << "'). An unrecognised"
                         " value would be stored verbatim and silently weaken every query that filters on it.\n";
        return 1; }
    std::string modName, sha; std::string path; uint64_t base = 0;
    if (!AnnotTarget(pos[0], dll, modName, path, base, sha)) return 2;
    uint32_t rva = 0;
    if (!ResolveFnArg(modName, path, base, pos[1], rva)) return 1;   // address OR name (Names.h)

    auto cur = annot::Load(sha);
    annot::Record r;
    auto it = cur.find(rva);
    bool merged = false; std::string priorBy; std::vector<std::string> priorTags;
    if (it != cur.end()) {                                          // merge onto what is already known
        r = it->second; merged = true; priorBy = r.by; priorTags = r.tags;
    }
    r.rva = rva; r.module = modName;
    std::string priorName = r.name, priorNote = r.note;
    if (!name.empty()) r.name = name;
    // NEVER silently destroy someone else's note. Several agents annotate the same
    // binary concurrently, and an overwrite loses evidence that cannot be recovered
    // from the store (only the newest record is read back). Default is to APPEND with
    // attribution; --replace-note is the explicit way to discard the old text.
    if (!note.empty()) {
        if (!r.note.empty() && r.note != note && !replaceNote) {
            r.note = r.note + "  ||  [" + (by.empty() ? "user" : by) + "] " + note;
        } else {
            r.note = note;
        }
    }
    // A NAME CHANGE is a new claim by THIS writer: it must not inherit the previous record's
    // writer (`by:"proj"`), confidence or evidence -- those described the old name.
    const bool renamed = !name.empty() && name != priorName;
    if (renamed) {
        if (conf.empty()) r.confidence = "med";
        if (evid.empty()) r.evidence = priorName.empty() ? std::string() : ("renamed from '" + priorName + "'" + (priorBy.empty() ? "" : " (by " + priorBy + ")"));
    }
    if (!conf.empty()) r.confidence = conf;
    if (!evid.empty()) r.evidence = evid;
    r.by = by.empty() ? ((r.by.empty() || renamed) ? "user" : r.by) : by;
    r.ts = annot::NowStamp();
    int added = 0;
    for (auto& t : tags) if (!t.empty() && !r.hasTag(t)) { r.tags.push_back(t); ++added; }
    std::sort(r.tags.begin(), r.tags.end());

    // An unsupported claim is exactly what this store exists to prevent accumulating.
    // These advisories go to STDERR, not stdout: in --json mode a `// NOTE:` line
    // printed here would land before the JSON object and corrupt it for any parser.
    // They stay visible to a human but never pollute machine-read output.
    if (r.confidence.empty() && (!r.note.empty() || !r.name.empty()))
        fprintf(stderr, "// NOTE: no --confidence given; this record cannot say how strongly it is believed.\n");
    if (r.evidence.empty() && !r.note.empty())
        fprintf(stderr, "// NOTE: no --evidence given; a claim with no stated basis is a guess in six weeks.\n");

    std::string err;
    if (!annot::Append(sha, r, err)) { std::cerr << "[ERROR] " << err << "\n"; return 2; }
    if (json) { printf("{\"ok\":true,\"rva\":\"0x%X\",\"tags_added\":%d,\"tags\":[", rva, added);
        for (size_t i = 0; i < r.tags.size(); ++i) printf("%s\"%s\"", i ? "," : "", JsonEsc(r.tags[i]).c_str());
        printf("],\"build\":\"%s\"}\n", sha.substr(0, 16).c_str()); return 0; }
    // Say when tags came from an existing record rather than from this command.
    // Several agents annotate the same binary concurrently, and silently inheriting
    // someone else's tags reads as "the tool invented tags I never passed".
    if (merged && (!priorName.empty() || !priorNote.empty())) {
        if (!priorName.empty() && !name.empty() && priorName != name)
            printf("// NOTE: renamed from '%s' to '%s' (the previous name came from '%s').\n",
                   priorName.c_str(), name.c_str(), priorBy.c_str());
        if (!priorNote.empty() && !note.empty() && priorNote != note)
            printf("// NOTE: %s. Previous note by '%s' is preserved above yours:\n//   %s\n",
                   replaceNote ? "REPLACED the previous note (--replace-note)" : "your note was APPENDED, not substituted",
                   priorBy.c_str(), priorNote.c_str());
    }
    if (merged && !priorTags.empty()) {
        printf("// MERGED into an existing record last written by '%s'. Tags already present: ", priorBy.c_str());
        for (size_t i = 0; i < priorTags.size(); ++i) printf("%s%s", i ? ", " : "", priorTags[i].c_str());
        printf("\n//   (they are kept; `untag` removes any you disagree with.)\n");
    }
    printf("tagged %s+0x%X", modName.c_str(), rva);
    if (!r.name.empty()) printf("  (%s)", r.name.c_str());
    printf("\n  tags: ");
    for (size_t i = 0; i < r.tags.size(); ++i) printf("%s%s", i ? ", " : "", r.tags[i].c_str());
    printf("\n  confidence: %s   by: %s   build: %s\n",
           r.confidence.empty() ? "(unstated)" : r.confidence.c_str(), r.by.c_str(), sha.substr(0, 16).c_str());
    if (!r.evidence.empty()) printf("  evidence: %s\n", r.evidence.c_str());
    return 0;
}

// untag <module> <addr> <tag>...   |   untag <module> <addr> --all
static int RunUntag(int argc, char** argv) {
    std::string dll; std::vector<std::string> pos; bool all = false;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dll = argv[++i];
        else if (a == "--all") all = true;
        else pos.push_back(a); }
    if (pos.size() < 2) { std::cerr << "usage: reverseme untag <module> <addr> <tag>... | --all\n"; return rmhelp::UsageHint("untag"); }
    std::string modName, sha; std::string path; uint64_t base = 0;
    if (!AnnotTarget(pos[0], dll, modName, path, base, sha)) return 2;
    uint32_t rva = 0;
    if (!ResolveFnArg(modName, path, base, pos[1], rva)) return 1;   // address OR name (Names.h)
    auto cur = annot::Load(sha);
    auto it = cur.find(rva);
    if (it == cur.end()) { printf("// nothing annotated at %s+0x%X\n", modName.c_str(), rva); return 0; }
    annot::Record r = it->second;
    if (all) { r.tags.clear(); r.name.clear(); r.note.clear(); }     // written as a tombstone
    else for (size_t i = 2; i < pos.size(); ++i)
        r.tags.erase(std::remove(r.tags.begin(), r.tags.end(), pos[i]), r.tags.end());
    r.ts = annot::NowStamp();
    std::string err;
    if (!annot::Append(sha, r, err)) { std::cerr << "[ERROR] " << err << "\n"; return 2; }
    printf("%s %s+0x%X;  tags now: %s\n", all ? "removed record for" : "untagged", modName.c_str(), rva,
           r.tags.empty() ? "(none)" : "");
    for (size_t i = 0; i < r.tags.size(); ++i) printf("%s%s", i ? ", " : "  ", r.tags[i].c_str());
    if (!r.tags.empty()) printf("\n");
    return 0;
}

// tags <module>   -- the vocabulary, with counts. This is how you discover what
// previous sessions considered worth marking.
static int RunTagsList(int argc, char** argv) {
    std::string dll; std::vector<std::string> pos; bool json = false;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dll = argv[++i]; else if (a == "--json") json = true; else pos.push_back(a); }
    if (pos.empty()) { std::cerr << "usage: reverseme tags <module> [--dll <path>]\n"; return rmhelp::UsageHint("tags"); }
    std::string modName, sha; std::string path; uint64_t base = 0;
    if (!AnnotTarget(pos[0], dll, modName, path, base, sha)) return 2;
    size_t raw = 0; auto cur = annot::Load(sha, &raw);
    std::map<std::string, int> counts; int byAuto = 0;
    for (auto& kv : cur) { for (auto& t : kv.second.tags) counts[t]++; if (kv.second.by == "autotag") ++byAuto; }
    if (json) { printf("{\"build\":\"%s\",\"records\":%zu,\"tags\":{", sha.substr(0, 16).c_str(), cur.size());
        bool first = true; for (auto& kv : counts) { printf("%s\"%s\":%d", first ? "" : ",", JsonEsc(kv.first).c_str(), kv.second); first = false; }
        printf("}}\n"); return 0; }
    printf("// annotations for %s  build %s…  (%zu function(s), %zu revision(s) on disk)\n",
           modName.c_str(), sha.substr(0, 16).c_str(), cur.size(), raw);
    if (cur.empty()) printf("// none yet. Start with:  reverseme tag %s <addr> <tag> --note \"…\" --confidence med --evidence \"…\"\n", modName.c_str());
    // `tags <module> <tag>` reads as a filter, so honour it instead of printing the
    // histogram and silently ignoring the argument: several sessions concluded there
    // was no way to list tagged functions at all and parsed the JSONL by hand.
    if (pos.size() >= 2) {
        std::string want = pos[1];
        int shown = 0;
        printf("// functions tagged '%s':\n", want.c_str());
        for (auto& kv : cur) {
            if (!kv.second.hasTag(want)) continue;
            ++shown;
            printf("  %s+0x%-7X  %-46s  [", modName.c_str(), kv.first,
                   kv.second.name.empty() ? "(unnamed)" : kv.second.name.c_str());
            for (size_t i = 0; i < kv.second.tags.size(); ++i) printf("%s%s", i ? ", " : "", kv.second.tags[i].c_str());
            printf("]  conf=%s by=%s\n", kv.second.confidence.empty() ? "?" : kv.second.confidence.c_str(), kv.second.by.c_str());
        }
        if (!shown) printf("//   none. Known tags are listed by `tags %s` with no tag argument.\n", modName.c_str());
        printf("// full records: `show %s <addr>`   |   combine tags: `find %s --tag %s --tag <other>`\n",
               modName.c_str(), modName.c_str(), want.c_str());
        return 0;
    }
    for (auto& kv : counts) printf("  %-28s %d\n", kv.first.c_str(), kv.second);
    if (!counts.empty())
        printf("// list the functions carrying one: `tags %s <tag>`   |   combine: `find %s --tag A --tag B` (--any, !X)\n",
               modName.c_str(), modName.c_str());
    if (byAuto) printf("// %d record(s) were written by autotag (structural, derived) rather than claimed by a human.\n", byAuto);
    AnnotPrintOtherBuilds(sha);
    return 0;
}

// find <module> --tag X [--tag Y] [--any] [--tag !Z] [--name ~sub] [--confidence high]
static int RunFindAnnot(int argc, char** argv) {
    std::string dll, nameLike, wantConf, noteLike, evidLike, wantBy, anyTextLike;
    std::vector<std::string> pos, want, notWant; bool anyMode = false, json = false;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dll = argv[++i];
        else if (a == "--tag" && i + 1 < argc) { std::string t = argv[++i]; if (!t.empty() && t[0] == '!') notWant.push_back(t.substr(1)); else want.push_back(t); }
        else if (a == "--any") anyMode = true;
        else if (a == "--json") json = true;
        else if (a == "--name" && i + 1 < argc) nameLike = argv[++i];
        else if (a == "--note" && i + 1 < argc) noteLike = argv[++i];
        else if (a == "--evidence" && i + 1 < argc) evidLike = argv[++i];
        else if (a == "--by" && i + 1 < argc) wantBy = argv[++i];
        else if (a == "--text" && i + 1 < argc) anyTextLike = argv[++i];
        else if ((a == "--confidence" || a == "--conf") && i + 1 < argc) wantConf = argv[++i];
        else pos.push_back(a); }
    if (wantConf == "medium") wantConf = "med";            // same alias `tag` accepts, so the filter matches
    if (pos.empty()) { std::cerr << "usage: reverseme find <module> [--tag X [--tag Y]] [--any] [--tag !Z]\n"
                                    "                          [--name ~pat] [--note ~pat] [--evidence ~pat] [--text ~pat]\n"
                                    "                          [--by who] [--confidence high|med|low] [--json]\n"
                                    "       --note / --text are how you AUDIT the store: find every record still using\n"
                                    "       wording that a later finding corrected, e.g. --note ~membership_state\n"; return rmhelp::UsageHint("find"); }
    std::string modName, sha; std::string path; uint64_t base = 0;
    if (!AnnotTarget(pos[0], dll, modName, path, base, sha)) return 2;
    auto cur = annot::Load(sha);
    auto strip = [](std::string v) { if (!v.empty() && v[0] == '~') v = v.substr(1); return LowerCopy(v); };
    std::string nl = strip(nameLike), notel = strip(noteLike), evl = strip(evidLike), anyl = strip(anyTextLike);

    std::vector<annot::Record> hits;
    for (auto& kv : cur) {
        const annot::Record& r = kv.second;
        bool ok;
        if (want.empty()) ok = true;
        else if (anyMode) { ok = false; for (auto& t : want) if (r.hasTag(t)) { ok = true; break; } }
        else { ok = true; for (auto& t : want) if (!r.hasTag(t)) { ok = false; break; } }
        if (ok) for (auto& t : notWant) if (r.hasTag(t)) { ok = false; break; }
        if (ok && !nl.empty())    ok = LowerCopy(r.name).find(nl) != std::string::npos;
        // Searching NOTES is what makes a correction propagate: when one record is fixed,
        // every other record still carrying the old wording has to be findable, or the
        // store quietly keeps contradicting itself.
        if (ok && !notel.empty()) ok = LowerCopy(r.note).find(notel) != std::string::npos;
        if (ok && !evl.empty())   ok = LowerCopy(r.evidence).find(evl) != std::string::npos;
        if (ok && !wantBy.empty()) ok = (r.by == wantBy);
        if (ok && !anyl.empty()) {
            std::string hay = LowerCopy(r.name + " " + r.note + " " + r.evidence);
            for (auto& t : r.tags) hay += " " + LowerCopy(t);
            ok = hay.find(anyl) != std::string::npos;
        }
        if (ok && !wantConf.empty()) ok = (r.confidence == wantConf);
        if (ok) hits.push_back(r);
    }
    std::sort(hits.begin(), hits.end(), [](const annot::Record& a, const annot::Record& b) { return a.rva < b.rva; });
    if (json) {
        printf("{\"build\":\"%s\",\"count\":%zu,\"results\":[", sha.substr(0, 16).c_str(), hits.size());
        for (size_t i = 0; i < hits.size(); ++i) { auto& r = hits[i];
            printf("%s{\"rva\":\"0x%X\",\"va\":\"0x%llX\",\"name\":\"%s\",\"confidence\":\"%s\",\"by\":\"%s\",\"note\":\"%s\",\"evidence\":\"%s\",\"tags\":[",
                i ? "," : "", r.rva, (unsigned long long)(base + r.rva), JsonEsc(r.name).c_str(),
                JsonEsc(r.confidence).c_str(), JsonEsc(r.by).c_str(), JsonEsc(r.note).c_str(), JsonEsc(r.evidence).c_str());
            for (size_t t = 0; t < r.tags.size(); ++t) printf("%s\"%s\"", t ? "," : "", JsonEsc(r.tags[t]).c_str());
            printf("]}"); }
        printf("]}\n"); return 0;
    }
    printf("// find %s: %zu match(es)  [build %s…]\n", modName.c_str(), hits.size(), sha.substr(0, 16).c_str());
    for (auto& r : hits) {
        printf("\n%s+0x%-7X  (VA 0x%llX)  %s\n", modName.c_str(), r.rva, (unsigned long long)(base + r.rva),
               r.name.empty() ? "(unnamed)" : r.name.c_str());
        printf("   tags: ");
        for (size_t i = 0; i < r.tags.size(); ++i) printf("%s%s", i ? ", " : "", r.tags[i].c_str());
        printf("\n   confidence: %s   by: %s\n", r.confidence.empty() ? "(unstated)" : r.confidence.c_str(), r.by.c_str());
        if (!r.note.empty())     printf("   note: %s\n", r.note.c_str());
        if (!r.evidence.empty()) printf("   evidence: %s\n", r.evidence.c_str());
    }
    if (hits.empty()) AnnotPrintOtherBuilds(sha);
    return 0;
}

// show <module> <addr>  -- everything the store knows about one address.
static int RunShowAnnot(int argc, char** argv) {
    std::string dll; std::vector<std::string> pos; bool json = false;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dll = argv[++i]; else if (a == "--json") json = true; else pos.push_back(a); }
    if (pos.size() < 2) { std::cerr << "usage: reverseme show <module> <addr> [--dll <path>]\n"; return rmhelp::UsageHint("show"); }
    std::string modName, sha; std::string path; uint64_t base = 0;
    if (!AnnotTarget(pos[0], dll, modName, path, base, sha)) return 2;
    uint32_t rva = 0;
    if (!ResolveFnArg(modName, path, base, pos[1], rva)) return 1;   // address OR name (Names.h)
    auto cur = annot::Load(sha);
    auto it = cur.find(rva);
    if (it == cur.end()) {
        if (json) { printf("{\"found\":false,\"rva\":\"0x%X\",\"build\":\"%s\"}\n", rva, sha.substr(0, 16).c_str()); return 0; }
        printf("// nothing annotated at %s+0x%X (build %s…)\n", modName.c_str(), rva, sha.substr(0, 16).c_str());
        AnnotPrintOtherBuilds(sha);
        return 0;
    }
    const annot::Record& r = it->second;
    if (json) { printf("{\"found\":true,%s}\n", annot::Emit(r).substr(1, annot::Emit(r).size() - 2).c_str()); return 0; }
    printf("=== %s+0x%X   (VA 0x%llX)   build %s…\n", modName.c_str(), rva, (unsigned long long)(base + rva), sha.substr(0, 16).c_str());
    printf("name:       %s\n", r.name.empty() ? "(unnamed)" : r.name.c_str());
    printf("tags:       ");
    for (size_t i = 0; i < r.tags.size(); ++i) printf("%s%s", i ? ", " : "", r.tags[i].c_str());
    if (r.tags.empty()) printf("(none)");
    printf("\nconfidence: %s%s\n", r.confidence.empty() ? "(unstated)" : r.confidence.c_str(),
           r.by == "autotag" ? "   [DERIVED by autotag - structural, not a verified claim]" : "");
    printf("by:         %s   last updated %s\n", r.by.c_str(), r.ts.c_str());
    if (!r.note.empty())     printf("note:       %s\n", r.note.c_str());
    if (!r.evidence.empty()) printf("evidence:   %s\n", r.evidence.c_str());
    printf("\nNEXT: reverseme func %s+0x%X   |   guards %s 0x%X   |   fieldio …\n", modName.c_str(), rva, modName.c_str(), rva);
    return 0;
}

// autotag [--apply] [--max N]
// Propose STRUCTURAL tags for every function in the image. Structural means the
// rule reads a shape off the decode -- "this body is one ret", "this jumps
// backwards", "nothing in the image references this address" -- and never guesses
// what the code MEANS. Every record is written with by=autotag so a derived fact
// can never be mistaken for a verified claim, and the whole set can be
// regenerated wholesale.
static int RunAutotag(int argc, char** argv) {
    std::string dll; std::vector<std::string> pos; bool apply = false; int maxShow = 40;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dll = argv[++i];
        else if (a == "--apply") apply = true;
        else if (a == "--max" && i + 1 < argc) maxShow = atoi(argv[++i]);
        else pos.push_back(a); }
    if (pos.empty()) { std::cerr << "usage: reverseme autotag <module> [--apply] [--max N] [--dll <path>]\n"
                                    "       proposes structural tags; --apply writes them (by=autotag)\n"; return rmhelp::UsageHint("autotag"); }
    std::string modName, sha; std::string path; uint64_t base = 0;
    if (!AnnotTarget(pos[0], dll, modName, path, base, sha)) return 2;
    std::vector<uint8_t> img; std::vector<ExSec> secs;
    if (!LoadPeImage(path, img, secs)) { std::cerr << "[ERROR] couldn't load PE image\n"; return 2; }
    std::string pe = WideToUtf8(path), err;
    NativeAnalyze::Report rep; NativeAnalyze::Analyze(pe, rep, err);
    std::map<uint32_t, std::string> strAt; for (auto& se : rep.strings) if (se.value.size() >= 4) strAt[se.rva] = se.value;

    csh h = 0; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) { std::cerr << "[ERROR] capstone init\n"; return 4; }
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    struct Row { uint32_t rva; std::vector<std::string> tags; };
    std::vector<Row> rows;
    std::map<uint32_t, FnTraits> traits;
    std::set<uint32_t> referenced;                       // every address the image points at
    // Scan analyzer functions UNION .pdata entries. The analyzer's list omits small
    // leaves without unwind data -- which is exactly the shape `stub:ret` exists to
    // find, so scanning it alone made that rule match nothing at all.
    std::vector<std::pair<uint32_t, uint32_t>> scanSet; std::set<uint32_t> haveStart, continuation;
    for (auto& fe : rep.functions) {
        if (fe.endRva <= fe.beginRva || fe.endRva - fe.beginRva > 0x40000) continue;
        if (haveStart.insert(fe.beginRva).second) scanSet.push_back({ fe.beginRva, fe.endRva });
    }
    { std::vector<decpp::Sec> dS; for (auto& s : secs) dS.push_back({ s.va, 0u, s.rp, s.rs, s.ch });
      size_t pdOff = 0, nent = 0;
      if (decpp::pdataArray(img, dS, pdOff, nent))
          for (size_t i = 0; i < nent; ++i) {
              uint32_t pb = 0, pe2 = 0;
              std::memcpy(&pb, &img[pdOff + i * 12], 4); std::memcpy(&pe2, &img[pdOff + i * 12 + 4], 4);
              if (pe2 <= pb || pe2 - pb > 0x40000) continue;
              // A CONTINUATION record is not a function: MSVC splits one function over
              // several .pdata entries, and nothing ever references the continuation's
              // address. Tagging those would call half the image an "orphan" -- noise
              // that buries the real leads. Scan them (their instructions still count
              // as references), but do not treat them as functions to tag.
              { uint32_t cs2 = 0, ce2 = 0;
                if (decpp::pdataBounds(img, dS, pb, cs2, ce2) && ce2 > cs2 && cs2 != pb) continuation.insert(pb); }
              if (haveStart.insert(pb).second) scanSet.push_back({ pb, pe2 });
          } }
    for (auto& fr : scanSet) {
        FnTraits ft; ScanFnTraits(h, img, secs, base, fr.first, fr.second, strAt, ft);
        for (uint32_t c : ft.callTargets) referenced.insert(c);
        for (uint32_t g : ft.globals) referenced.insert(g);
        traits[fr.first] = std::move(ft);
    }
    cs_close(&h);
    // A C++ binary reaches most methods through VTABLES, which are arrays of
    // absolute VAs in data -- not code references. Counting only code references
    // marked 55% of the image "orphan", which is not a finding, it is noise that
    // would bury the real leads. So also treat any function whose address appears
    // as a qword anywhere in a data section as referenced.
    for (auto& s : secs) {
        if (s.ch & 0x20000000u) continue;                       // executable: handled above
        size_t start = s.rp, len = s.rs;
        if (start + len > img.size()) len = img.size() > start ? img.size() - start : 0;
        for (size_t off = 0; off + 8 <= len; off += 8) {
            uint64_t v; std::memcpy(&v, &img[start + off], 8);
            if (v <= base) continue;
            uint64_t r = v - base;
            if (r < 0x10000000ull) referenced.insert((uint32_t)r);
        }
    }

    for (auto& kv : traits) {
        // Skip .pdata continuations -- EXCEPT when something actually points at the
        // address. A tiny `ret` stub is often chained into the preceding record yet is
        // a genuine entry point reached through a vtable, and dropping those silently
        // is how the `stub:ret` rule went from 80 matches to none.
        if (continuation.count(kv.first) && !referenced.count(kv.first)) continue;
        const FnTraits& t = kv.second; Row r; r.rva = kv.first;
        if (t.thunk)                      r.tags.push_back("thunk");
        if (t.onlyRet)                    r.tags.push_back("stub:ret");
        if (t.constRet) {
            r.tags.push_back("stub:const");
            if (t.constRetVal == 1)       r.tags.push_back("stub:const-true");
            else if (t.constRetVal == 0)  r.tags.push_back("stub:const-false");
        }
        // A field that is both SET and TESTED bit-wise in one function is a latch.
        for (int64_t d : t.bitSet) if (t.bitTest.count(d)) { r.tags.push_back("has-latch"); break; }
        if (t.hasBackEdge)                r.tags.push_back("loops");
        if (t.indirect > 10)              r.tags.push_back("dispatch-heavy");
        if (!referenced.count(kv.first))  r.tags.push_back("orphan:no-static-refs");
        if (!r.tags.empty()) rows.push_back(r);
    }

    printf("// autotag %s  build %s…  %zu function(s) scanned, %zu with a structural tag\n",
           modName.c_str(), sha.substr(0, 16).c_str(), traits.size(), rows.size());
    printf("// Rules are STRUCTURAL only. `orphan:no-static-refs` means no DIRECT reference was found in the\n"
           "// scanned code — a vtable slot or a runtime-computed address still reaches it, so it is a lead,\n"
           "// not a verdict. Nothing here is a claim about what the code means.\n");
    std::map<std::string, int> counts;
    for (auto& r : rows) for (auto& t : r.tags) counts[t]++;
    for (auto& kv : counts) printf("  %-26s %d\n", kv.first.c_str(), kv.second);

    if (!apply) {
        printf("\n// proposal only — nothing written. Re-run with --apply to record them (by=autotag).\n");
        int shown = 0;
        for (auto& r : rows) { if (shown++ >= maxShow) { printf("//   … +%zu more\n", rows.size() - shown + 1); break; }
            printf("  %s+0x%-7X ", modName.c_str(), r.rva);
            for (size_t i = 0; i < r.tags.size(); ++i) printf("%s%s", i ? ", " : "", r.tags[i].c_str());
            printf("\n"); }
        return 0;
    }
    // Applying must not clobber a human's record: merge tags, never touch name,
    // note, confidence or evidence, and never overwrite `by` on a record a person
    // wrote (that would relabel their claim as machine-derived).
    auto cur = annot::Load(sha);
    int written = 0, mergedInto = 0;
    for (auto& r : rows) {
        annot::Record rec; bool had = false;
        auto it = cur.find(r.rva);
        if (it != cur.end()) { rec = it->second; had = true; }
        rec.rva = r.rva; rec.module = modName;
        size_t before = rec.tags.size();
        for (auto& t : r.tags) if (!rec.hasTag(t)) rec.tags.push_back(t);
        if (rec.tags.size() == before) continue;                       // nothing new to say
        std::sort(rec.tags.begin(), rec.tags.end());
        if (!had) rec.by = "autotag"; else if (rec.by.empty()) rec.by = "autotag";
        rec.ts = annot::NowStamp();
        std::string werr;
        if (!annot::Append(sha, rec, werr)) { std::cerr << "[ERROR] " << werr << "\n"; return 2; }
        ++written; if (had) ++mergedInto;
    }
    printf("\n// applied: %d record(s) written (%d merged into existing annotations, whose name/note/confidence were left untouched).\n",
           written, mergedInto);
    return 0;
}

// `script` / `repl`: batch and interactive drivers that dispatch every line back
// through RunCli in ONE process, so the PE is parsed and indexed once instead of
// once per command. Included after every verb is defined; it calls RunCli only
// through the Cli.h declaration, so no verb needs to know it exists.
#include "Script.h"

// ---------------------------------------------------------------------------
// ask  --  the one-shot context bundle  (Phase 2, B.3)
// ---------------------------------------------------------------------------
// Re-entering a topic used to cost ~50 hand-issued commands: look up the
// functions, digest each, run guards on each, chase the fields, then read the
// strings. `ask` assembles that whole bundle in ONE invocation, in ONE process,
// off the annotation store.
//
// It deliberately COMPOSES the existing verbs through the same in-process
// dispatcher `script` uses, rather than reimplementing their analysis: a bundle
// that quietly disagreed with the verb it summarises would be worse than no
// bundle. Every section is labelled with the exact command that produced it, so
// any line can be reproduced and checked.
static int RunAsk(int argc, char** argv) {
    std::string dll, topic; std::vector<std::string> pos, tags;
    long budget = 40000; int maxFns = 12; bool noGuards = false;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dll = argv[++i];
        else if (a == "--tag" && i + 1 < argc) tags.push_back(argv[++i]);
        else if (a == "--budget" && i + 1 < argc) budget = atol(argv[++i]);
        else if (a == "--max" && i + 1 < argc) maxFns = atoi(argv[++i]);
        else if (a == "--no-guards") noGuards = true;
        else pos.push_back(a); }
    if (pos.empty()) { std::cerr << "usage: reverseme ask <module> --tag <topic> [--tag <t2>] [--budget N] [--max N] [--no-guards]\n"
                                    "       reverseme ask <module> <addr> [<addr>...]      (bundle around specific functions)\n"; return rmhelp::UsageHint("ask"); }
    std::string modName, sha; std::string path; uint64_t base = 0;
    if (!AnnotTarget(pos[0], dll, modName, path, base, sha)) return 2;

    // Which functions is this topic about? Either the tagged set, or the
    // addresses given. A tag with no records is reported, not silently empty.
    struct AskFn { uint32_t rva = 0; annot::Record rec; bool annotated = false; };
    std::vector<AskFn> fns;
    auto recs = annot::Load(sha);
    if (!tags.empty()) {
        for (auto& kv : recs) {
            bool all = true;
            for (auto& t : tags) if (!kv.second.hasTag(t)) { all = false; break; }
            if (all) { AskFn f; f.rva = kv.first; f.rec = kv.second; f.annotated = true; fns.push_back(f); }
        }
    }
    for (size_t i = 1; i < pos.size(); ++i) {
        uint32_t r = 0; if (!ResolveFnArg(modName, path, base, pos[i], r)) return 1;   // address OR name
        AskFn f; f.rva = r; auto it = recs.find(r); if (it != recs.end()) { f.rec = it->second; f.annotated = true; }
        fns.push_back(f);
    }
    std::sort(fns.begin(), fns.end(), [](const AskFn& a, const AskFn& b) { return a.rva < b.rva; });
    fns.erase(std::unique(fns.begin(), fns.end(), [](const AskFn& a, const AskFn& b) { return a.rva == b.rva; }), fns.end());

    std::ostringstream o;
    o << "=== ASK  " << modName << "  build " << sha.substr(0, 16) << "…\n";
    if (!tags.empty()) { o << "topic: "; for (size_t i = 0; i < tags.size(); ++i) o << (i ? " AND " : "") << "tag:" << tags[i]; o << "\n"; }
    if (fns.empty()) {
        o << "\nNo functions match. The annotation store holds " << recs.size() << " record(s) for this build.\n";
        if (recs.empty()) o << "Nothing has been tagged yet — start with `tag <module> <addr> <tags…> --confidence … --evidence …`.\n";
        else { o << "Known tags: "; std::map<std::string, int> c; for (auto& kv : recs) for (auto& t : kv.second.tags) c[t]++;
               bool first = true; for (auto& kv : c) { o << (first ? "" : ", ") << kv.first << "(" << kv.second << ")"; first = false; } o << "\n"; }
        std::cout << o.str(); return 0;
    }
    const size_t total = fns.size();
    if ((int)fns.size() > maxFns) fns.resize(maxFns);

    // ---- 1. what we already believe, and how strongly -----------------------
    o << "\n--- KNOWN (" << fns.size() << " of " << total << " function(s)"
      << (total > fns.size() ? "; raise with --max" : "") << ") ---\n";
    int unstated = 0, derived = 0;
    for (auto& f : fns) {
        char b[64]; snprintf(b, sizeof b, "%s+0x%X", modName.c_str(), f.rva);
        o << "\n" << b << "  " << (f.rec.name.empty() ? "(unnamed)" : f.rec.name) << "\n";
        if (!f.annotated) { o << "   (not annotated — nothing recorded for this address yet)\n"; continue; }
        o << "   tags: "; for (size_t i = 0; i < f.rec.tags.size(); ++i) o << (i ? ", " : "") << f.rec.tags[i]; o << "\n";
        o << "   confidence: " << (f.rec.confidence.empty() ? "(unstated)" : f.rec.confidence)
          << "   by: " << f.rec.by << "\n";
        if (f.rec.confidence.empty()) ++unstated;
        if (f.rec.by == "autotag") ++derived;
        if (!f.rec.note.empty())     o << "   note: " << f.rec.note << "\n";
        if (!f.rec.evidence.empty()) o << "   evidence: " << f.rec.evidence << "\n";
    }
    if (unstated) o << "\n// " << unstated << " record(s) state no confidence: treat them as unverified.\n";
    if (derived)  o << "// " << derived << " record(s) were DERIVED by autotag (structural), not verified by a human.\n";

    // ---- 2..n. the analysis, composed from the real verbs -------------------
    rmscript::RunnerCfg cfg;
    cfg.module = modName;
    cfg.dllPath = WideToUtf8(path);
    cfg.dllOneShot = true;     // the resolved path, not a user --dll: never recorded, not printed
    std::vector<std::string> addrToks;
    for (auto& f : fns) { char b[24]; snprintf(b, sizeof b, "0x%X", f.rva); addrToks.push_back(b); }

    auto section = [&](const std::string& title, std::vector<std::string> toks) {
        rmscript::StepResult r = rmscript::ExecOne(toks, cfg, 0, "");
        o << "\n--- " << title << " ---\n// $ reverseme " << r.cmd << "\n";
        if (!r.ok && r.out.empty()) { o << "// FAILED (exit " << r.exitCode << ")\n" << r.err; return; }
        o << r.out;
        if (!r.err.empty()) o << r.err;
    };

    { std::vector<std::string> t; t.push_back("digest");
      for (auto& a : addrToks) t.push_back(a);
      t.push_back("--select"); t.push_back("fields,vcalls"); t.push_back("--group-by"); t.push_back("field");
      section("FIELDS, ROLLED UP ACROSS THE TOPIC (who writes / who reads each offset)", t); }

    { std::vector<std::string> t; t.push_back("digest");
      for (auto& a : addrToks) t.push_back(a);
      t.push_back("--select"); t.push_back("calls,strings");
      section("CALLS AND STRINGS (the call graph among these functions, and what they reference)", t); }

    if (!noGuards) {
        o << "\n--- GATES (dominating preconditions and silent no-op paths, per function) ---\n";
        size_t guardCap = (std::min)(fns.size(), (size_t)6);
        for (size_t i = 0; i < guardCap; ++i) {
            std::vector<std::string> t; t.push_back("guards"); t.push_back(addrToks[i]);
            section(std::string("gates: ") + (fns[i].rec.name.empty() ? addrToks[i] : fns[i].rec.name), t);
        }
        if (guardCap < fns.size())
            o << "\n// gates shown for " << guardCap << " of " << fns.size() << " function(s); run `guards <addr>` for the rest.\n";
    }

    std::string out = o.str();
    if (budget > 0 && (long)out.size() > budget) {
        out = out.substr(0, (size_t)budget);
        out += "\n… [truncated to --budget " + std::to_string(budget) + " chars; raise --budget or narrow with --max / more --tag]\n";
    }
    std::cout << out;
    return 0;
}

// ---------------------------------------------------------------------------
// classify -- ask Jev (TypeSafe's System One model) what a function IS
//
// WHY THIS IS A VERB AND NOT A SCRIPT
//   `autotag` already proposes tags from STRUCTURE: a function that ends in a
//   bare `ret` is a stub, a function nothing references is an orphan. Those
//   rules are exact and they are also nearly all of what structure alone can
//   say. What they cannot say is what a function is ABOUT -- and the digest we
//   already build carries that evidence (its strings, its callees, the shape of
//   its arguments); nothing was reading it.
//
//   Jev reads it. It is given a CLOSED SET of options and returns a calibrated
//   probability over that set, which is the one property that makes this safe
//   to write into the annotation store: a confidence that means something can
//   be thresholded, and a record below the threshold is simply not written.
//   Every record lands with by=jev:<version>, so `find --tag X` can always be
//   told apart from what a human verified, and `untag` can drop the lot.
//
// WHAT IT COSTS
//   One request per function, ~3.5k input tokens for a typical digest. Billing
//   is on input only. Measured on this binary: 200 functions in 3.5s at
//   --jobs 16 (57/sec) with no rate-limit rejections, ~$0.10 for the 200 -- the
//   published limits are 1,200 requests/minute and 250k tokens/sec, and a 429
//   backs off rather than failing the run.
// ---------------------------------------------------------------------------
static int RunClassify(int argc, char** argv) {
    std::string dll, model, classifier, questionsFile, outFile, addrsFile;
    std::vector<std::string> pos, whereToks, asks; int topN = 15;
    bool apply = false, json = false, showAll = false;
    int  maxFns = 64, jobs = 8, attempts = 4;
    jevc::Thresholds th;

    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if      (a == "--dll"        && i + 1 < argc) dll = argv[++i];
        else if (a == "--where"      && i + 1 < argc) whereToks.push_back(argv[++i]);
        else if (a == "--max"        && i + 1 < argc) maxFns = atoi(argv[++i]);
        else if (a == "--jobs"       && i + 1 < argc) jobs = atoi(argv[++i]);
        else if (a == "--model"      && i + 1 < argc) model = argv[++i];
        else if (a == "--classifier" && i + 1 < argc) classifier = argv[++i];
        else if (a == "--questions"  && i + 1 < argc) questionsFile = argv[++i];
        else if (a == "--min-conf"   && i + 1 < argc) th.minConf = atof(argv[++i]);
        else if (a == "--high-conf"  && i + 1 < argc) th.highConf = atof(argv[++i]);
        else if (a == "--noul-min"   && i + 1 < argc) th.noulMin = atof(argv[++i]);
        else if (a == "--evidence-min" && i + 1 < argc) th.evidenceMin = atof(argv[++i]);
        else if (a == "--retries"    && i + 1 < argc) attempts = atoi(argv[++i]);
        else if (a == "--ask"        && i + 1 < argc) asks.push_back(argv[++i]);
        else if (a == "--addrs"      && i + 1 < argc) addrsFile = argv[++i];
        else if (a == "--top"        && i + 1 < argc) topN = atoi(argv[++i]);
        else if (a == "--apply")  apply = true;
        else if (a == "--json")   json = true;
        else if (a == "--all")    showAll = true;
        else pos.push_back(a); }
    // --addrs: addresses from a file (or `-` for stdin), one or many per line. A
    // 6000-function pool does not fit on a Windows command line (8191 chars),
    // and a pipeline should not have to care.
    if (!addrsFile.empty()) {
        std::istream* in = &std::cin; std::ifstream fin;
        if (addrsFile != "-") { fin.open(addrsFile); if (!fin) { std::cerr << "[ERROR] --addrs: cannot open " << addrsFile << "\n"; return 1; } in = &fin; }
        std::string tok; while (*in >> tok) if (!tok.empty() && tok[0] != '#') pos.push_back(tok);
    }

    if (pos.empty()) {
        std::cerr <<
          "usage: reverseme classify <module> <addr> [<addr>…] [--apply] [--dll <path>]\n"
          "       reverseme classify <module> --where <trait> [--max N] [--apply]\n"
          "       Asks the classifier model (`reverseme classifier`) what each function is, from its `digest --json`.\n"
          "       Writes nothing unless --apply; then tags land with by=<jev|ai|llm>:<model>.\n"
          "       --classifier jev|reverseme|google|openai[:model]  this run's classifier (default: `reverseme classifier status`)\n"
          "       thresholds: --min-conf 0.70  --high-conf 0.85  --noul-min 0.80  --evidence-min 0.75\n"
          "       --questions <file.json> replaces the built-in question set (see JevClassify.h)\n"
          "       --jobs N concurrent requests (default 8)   --all also prints functions that were skipped\n"
          "       --ask \"does X\"  (repeatable) rank the pool by a yes/no question instead of tagging it:\n"
          "                      `classify m --where string:~scenario --ask \"loads the scenario tag\"`\n"
          "       --addrs <file|->  addresses from a file / stdin (a pool too big for the command line)\n"
          "       --top N           how many to print per --ask (default 15)\n";
        return rmhelp::UsageHint("classify");
    }
    if (jobs < 1) jobs = 1;
    if (jobs > 32) jobs = 32;   // the account's request/minute budget, not a thread-count limit

    // --- key ---------------------------------------------------------------
    clf::Backend be;
    { std::string cerr_; if (!clf::Resolve(classifier, model, true, be, cerr_)) { std::cerr << "[ERROR] classify: " << cerr_ << "\n"; return 2; } }
    model = be.model;

    // --- questions ---------------------------------------------------------
    rmjson::Value questions = jevc::BuiltinQuestions();
    std::string qsetName = jevc::kQuestionSetVersion;
    if (!questionsFile.empty()) {
        std::string err;
        if (!jevc::LoadQuestions(questionsFile, questions, err)) { std::cerr << "[ERROR] " << err << "\n"; return 1; }
        qsetName = questionsFile;
    }
    // --ask: the everyday case. "Which of these 162 --where hits actually does
    // X?" is a yes/no question per function, and the answer is a RANKING of the
    // pool, not a tag. So each --ask becomes one Noul, the pool is printed in
    // score order, and nothing is written unless --apply is also given (then
    // the tag is the question text, which is at least honest about its origin).
    if (!asks.empty()) {
        if (questionsFile.empty()) questions = rmjson::Value(rmjson::Object{});
        for (size_t i = 0; i < asks.size(); ++i) {
            rmjson::Object q, crit;
            q["type"] = rmjson::Value("noul");
            q["instructions"] = rmjson::Value(
                "The state is a static-analysis digest of ONE function from a compiled game engine: its string "
                "literals, the functions it calls, the struct fields it reads and writes, and its call arguments. "
                "Names of the form sub_<address> are placeholders and carry no information. "
                "Does THIS function do the following? " + asks[i]);
            crit["true"]  = rmjson::Value("This function itself does that: " + asks[i]);
            crit["false"] = rmjson::Value("Anything else, including a caller that merely leads to it, a wrapper "
                                          "around it, or adjacent code in the same subsystem.");
            q["criteria"] = rmjson::Value(crit);
            questions.o["ask" + std::to_string(i)] = rmjson::Value(q);
        }
        qsetName = questionsFile.empty() ? "--ask" : qsetName + " + --ask";
    }

    // --- the binary, so annotations can be pinned to THIS build -------------
    std::string modName, sha, path; uint64_t base = 0;
    if (!AnnotTarget(pos[0], dll, modName, path, base, sha)) return 2;

    // --- the digests -------------------------------------------------------
    // Reuse `digest --json` wholesale. Re-implementing it here is how the two
    // would silently disagree about what a function's strings are.
    std::vector<std::string> dargs;
    dargs.push_back("rm"); dargs.push_back("digest"); dargs.push_back(pos[0]);
    for (size_t i = 1; i < pos.size(); ++i) dargs.push_back(pos[i]);
    for (auto& w : whereToks) { dargs.push_back("--where"); dargs.push_back(w); }
    dargs.push_back("--max"); dargs.push_back(std::to_string(maxFns));
    if (!dll.empty()) { dargs.push_back("--dll"); dargs.push_back(dll); }
    dargs.push_back("--json");
    std::vector<char*> dargv; for (auto& a : dargs) dargv.push_back(const_cast<char*>(a.c_str()));

    std::string digestJson;
    int drc;
    {
        // The digest step narrates to stdout (`// NOTE: scanned …`, the --where
        // match list, the store banner). That narration is worth keeping -- it
        // says which index answered and how much of the image it covered -- but
        // in --json mode stdout has to be ONE document, so it is moved to stderr
        // for the duration rather than suppressed. Redirecting the fd and not
        // just std::cout is deliberate: the notes are printf(), the sink path is
        // std::cout, and only the fd covers both.
        struct StdoutToStderr {
            int saved = -1;
            explicit StdoutToStderr(bool on) {
                if (!on) return;
                fflush(stdout); std::cout.flush();
                saved = dup(1); dup2(2, 1);
            }
            ~StdoutToStderr() {
                if (saved < 0) return;
                fflush(stdout); std::cout.flush();
                dup2(saved, 1); close(saved);
            }
        } quiet(json);
        drc = RunDigest((int)dargv.size(), dargv.data(), &digestJson);
    }
    if (drc != 0 || digestJson.empty()) {
        std::cerr << "[ERROR] classify: the digest step produced nothing (digest exit " << drc << ")\n";
        return drc ? drc : 3;
    }
    rmjson::Value doc; std::string perr;
    if (!rmjson::Parse(digestJson, doc, perr)) {
        std::cerr << "[ERROR] classify: could not read the digest JSON: " << perr << "\n";
        return 3;
    }
    const rmjson::Value& fns = doc["functions"];
    if (!fns.isArr() || fns.a.empty()) { std::cerr << "[ERROR] classify: the digest contains no functions\n"; return 3; }

    FILE* narrate = json ? stderr : stdout;       // see StdoutToStderr above
    fprintf(narrate, "// classify: %zu function(s), classifier %s (from %s), question set %s\n",
            fns.a.size(), be.describe().c_str(), be.from.c_str(), qsetName.c_str());
    if (be.isLlm()) fprintf(narrate, "// note: an LLM's stated confidence is not calibrated like Jev's probabilities; the thresholds were tuned on Jev\n");
    if (!apply) fprintf(narrate, "// DRY RUN — nothing will be written. Add --apply to record these tags (by=%s).\n", be.label().c_str());

    // --- ask ---------------------------------------------------------------
    // One request per function, `jobs` in flight. Jev answers far faster than a
    // TLS handshake takes, so each worker holds one keep-alive connection (see
    // JevClient.h) and the wall clock is dominated by the request rate, not by
    // setup. Results are written into a pre-sized vector by index, so the report
    // comes out in digest order no matter what order the answers land in.
    std::vector<jevc::Classification> out(fns.a.size());
    std::atomic<size_t> next{0};
    std::atomic<int>    failures{0};
    std::atomic<long>   totalTokens{0};
    auto t0 = std::chrono::steady_clock::now();

    auto worker = [&]() {
        for (;;) {
            size_t i = next.fetch_add(1);
            if (i >= fns.a.size()) return;
            const rmjson::Value& f = fns.a[i];
            jevc::Classification& c = out[i];
            c.name = f["name"].str();
            c.rva  = (uint32_t)strtoul(f["rva"].str("0").c_str() + (f["rva"].str("0").compare(0,2,"0x")==0 ? 2 : 0), nullptr, 16);

            // Fit the digest to the model's state budget before spending a
            // request on it. An oversized state comes back as a 400 that loses
            // the function outright; a trimmed one still answers, and says it
            // was trimmed. (See TrimState in JevClassify.h.)
            rmjson::Value state = f;
            c.trimmed = jevc::TrimState(state);
            jev::Result r = clf::Ask(be, state, questions, attempts);
            c.seconds = r.seconds;

            if (!r.err.empty()) { c.error = r.err; ++failures; continue; }
            if (r.status != 200) {
                // The server's own message is the useful part; it names the
                // offending field on a 422 and the limit on a 429.
                std::string msg = r.body.size() > 300 ? r.body.substr(0, 300) + "…" : r.body;
                c.error = "HTTP " + std::to_string(r.status) + ": " + msg;
                ++failures; continue;
            }
            std::string err;
            if (!jevc::ParseAnswers(r.body, c, err)) { c.error = "unreadable response: " + err; ++failures; continue; }
            totalTokens += c.inputTokens;
            jevc::ToTags(c, th, be.byPrefix());
        }
    };

    {
        std::vector<std::thread> pool;
        int n = std::min<int>(jobs, (int)fns.a.size());
        for (int k = 0; k < n; ++k) pool.emplace_back(worker);
        for (auto& t : pool) t.join();
    }
    double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    auto costText = [&]() -> std::string {
        double usd = clf::EstimateUsd(be, (double)totalTokens.load(), (double)out.size(), (double)questions.size());
        if (usd < 0) return "cost unknown";
        char b[32]; snprintf(b, sizeof b, "~$%.4f", usd); return b;
    };

    // --- write -------------------------------------------------------------
    // Serial and after every answer is in: the store is append-only with
    // last-write-wins, and a partial run that already wrote half its records is
    // harder to reason about than one that wrote none.
    int written = 0, skipped = 0;
    if (apply) {
        auto cur = annot::Load(sha);
        for (auto& c : out) {
            if (!c.error.empty() || c.tags.empty()) continue;
            annot::Record r;
            auto it = cur.find(c.rva);
            if (it != cur.end()) r = it->second;     // merge onto what is already known
            r.rva = c.rva; r.module = modName;
            if (r.name.empty()) r.name = c.name;
            for (auto& t : c.tags) if (!r.hasTag(t)) r.tags.push_back(t);
            std::sort(r.tags.begin(), r.tags.end());
            // A human's verdict outranks a model's. If a record already carries a
            // confidence from someone other than jev, it is left alone -- this
            // verb adds tags, it does not overwrite anyone's judgement.
            const bool priorIsHuman = !r.by.empty() && !clf::IsModelBy(r.by);
            if (!priorIsHuman) { r.confidence = c.confidence; r.evidence = c.evidence; }
            else if (!r.evidence.empty()) r.evidence += "  ||  " + c.evidence;
            else r.evidence = c.evidence;
            r.by = priorIsHuman ? r.by : (be.byPrefix() + ":" + (c.model.empty() ? model : c.model));
            r.ts = annot::NowStamp();
            std::string werr;
            if (!annot::Append(sha, r, werr)) { std::cerr << "[ERROR] " << werr << "\n"; return 2; }
            ++written;
        }
    }
    for (auto& c : out) if (c.error.empty() && c.tags.empty()) ++skipped;

    // --- report ------------------------------------------------------------
    if (json) {
        std::ostringstream o;
        o << "{\"module\":\"" << JsonEsc(modName) << "\",\"build\":\"" << sha.substr(0, 16)
          << "\",\"model\":\"" << JsonEsc(model) << "\",\"classifier\":\"" << JsonEsc(be.label()) << "\",\"questionSet\":\"" << JsonEsc(qsetName)
          << "\",\"applied\":" << (apply ? "true" : "false")
          << ",\"seconds\":" << (long)(elapsed * 1000) / 1000.0
          << ",\"inputTokens\":" << totalTokens.load()
          << ",\"functions\":[";
        for (size_t i = 0; i < out.size(); ++i) { auto& c = out[i];
            char h[16]; snprintf(h, sizeof h, "%X", c.rva);
            o << (i ? "," : "") << "{\"rva\":\"0x" << h << "\",\"name\":\"" << JsonEsc(c.name) << "\"";
            if (!c.error.empty())      o << ",\"error\":\"" << JsonEsc(c.error) << "\"";
            if (!c.skipReason.empty()) o << ",\"skipped\":\"" << JsonEsc(c.skipReason) << "\"";
            if (!c.trimmed.empty())    o << ",\"trimmed\":\"" << JsonEsc(c.trimmed) << "\"";
            o << ",\"tags\":["; for (size_t k = 0; k < c.tags.size(); ++k) o << (k ? "," : "") << "\"" << JsonEsc(c.tags[k]) << "\"";
            o << "],\"confidence\":\"" << JsonEsc(c.confidence) << "\",\"answers\":{";
            bool first = true;
            for (auto& a : c.answers) {
                if (!first) o << ","; first = false;
                o << "\"" << JsonEsc(a.id) << "\":{\"type\":\"" << a.type << "\"";
                if (a.type == "choice") {
                    o << ",\"choice\":\"" << JsonEsc(a.choice) << "\",\"confidence\":" << a.confidence << ",\"top\":{";
                    for (size_t k = 0; k < a.topProbs.size(); ++k)
                        o << (k ? "," : "") << "\"" << JsonEsc(a.topProbs[k].first) << "\":" << a.topProbs[k].second;
                    o << "}";
                } else if (a.type == "noul") o << ",\"noul\":" << a.noul;
                else if (a.type == "score")  o << ",\"score\":" << a.score << ",\"levels\":" << (a.scoreMax + 1)
                                               << ",\"confidence\":" << a.confidence;
                o << "}";
            }
            o << "},\"inputTokens\":" << c.inputTokens << "}"; }
        o << "],\"written\":" << written << ",\"skipped\":" << skipped
          << ",\"failed\":" << failures.load() << "}\n";
        std::cout << o.str();
        return failures.load() ? 4 : 0;
    }

    if (!asks.empty()) {
        // One ranked list per question. The score is a within-run comparison
        // only: on a stripped build every score compresses, so the order and
        // the gap to #2 are the product, never an absolute threshold.
        for (size_t i = 0; i < asks.size(); ++i) {
            std::string id = "ask" + std::to_string(i);
            std::vector<std::pair<double, const jevc::Classification*>> ranked;
            for (auto& c : out) if (c.error.empty()) if (const jevc::Answer* a = c.find(id)) ranked.push_back({ a->noul, &c });
            std::sort(ranked.begin(), ranked.end(), [](auto& x, auto& y) { return x.first > y.first; });
            printf("\n=== %s   (%zu scored)\n", asks[i].c_str(), ranked.size());
            for (size_t k = 0; k < ranked.size() && (int)k < topN; ++k) {
                char h[16]; snprintf(h, sizeof h, "%X", ranked[k].second->rva);
                printf("  %2zu. %.2f  %s+0x%-8s %s\n", k + 1, ranked[k].first, modName.c_str(), h, ranked[k].second->name.c_str());
            }
            if (ranked.size() > 1 && ranked[0].first - ranked[1].first < 0.08)
                printf("  NOTE: #1 and #2 are within %.2f — no clear winner; read both.\n", ranked[0].first - ranked[1].first);
        }
        int nf = failures.load();
        printf("// %zu function(s), %d failed — %.1fs, %ld input tokens (%s)\n",
               out.size(), nf, elapsed, totalTokens.load(), costText().c_str());
        return nf ? 4 : 0;
    }

    for (auto& c : out) {
        char h[16]; snprintf(h, sizeof h, "%X", c.rva);
        if (!c.error.empty()) {
            printf("%s+0x%-8s %-40s  !! %s\n", modName.c_str(), h, c.name.c_str(), c.error.c_str());
            continue;
        }
        if (c.tags.empty() && !showAll) continue;
        printf("%s+0x%-8s %s\n", modName.c_str(), h, c.name.c_str());
        for (auto& a : c.answers) {
            if (a.type == "choice") {
                printf("    %-16s %-24s conf %.2f   ", a.id.c_str(), a.choice.c_str(), a.confidence);
                for (size_t k = 0; k < a.topProbs.size(); ++k)
                    printf("%s%s %.2f", k ? " | " : "", a.topProbs[k].first.c_str(), a.topProbs[k].second);
                printf("\n");
            } else if (a.type == "noul") {
                printf("    %-16s %.2f%s\n", a.id.c_str(), a.noul, a.noul >= th.noulMin ? "  <- tag" : "");
            } else if (a.type == "score") {
                printf("    %-16s %.2f / %.0f   conf %.2f\n", a.id.c_str(), a.score, a.scoreMax, a.confidence);
            }
        }
        if (!c.trimmed.empty()) printf("    !! digest shortened to fit the model's state budget: %s\n", c.trimmed.c_str());
        if (!c.skipReason.empty()) printf("    -> NOT TAGGED: %s\n", c.skipReason.c_str());
        else {
            printf("    -> tags:");
            for (auto& t : c.tags) printf(" %s", t.c_str());
            printf("   (confidence %s)%s\n", c.confidence.c_str(), apply ? "" : "  [dry run]");
        }
    }

    // The summary states what was NOT done as plainly as what was: a run that
    // silently skipped half its functions and printed only the successes is how
    // a caller ends up believing a binary was fully classified.
    printf("// %zu function(s): %d tagged, %d below threshold, %d failed — %.1fs, %ld input tokens (%s)\n",
           out.size(), apply ? written : (int)(out.size() - skipped - failures.load()),
           skipped, failures.load(), elapsed, totalTokens.load(), costText().c_str());
    // Only offer --apply when there is actually something to apply. Printing it
    // after a run where every request failed reads as "we have results, go save
    // them", which is the opposite of what happened.
    const bool anythingToWrite = std::any_of(out.begin(), out.end(),
        [](const jevc::Classification& c) { return c.error.empty() && !c.tags.empty(); });
    if (!apply && anythingToWrite)
        printf("// re-run with --apply to write these to the annotation store for build %s…\n", sha.substr(0, 16).c_str());
    return failures.load() ? 4 : 0;
}

// ---------------------------------------------------------------------------
// callers / callees / calltree / callpath -- native, from the trait index.
// See CallGraph.h for what the graph does and does not contain.
// Returns -1 when the module cannot be resolved on disk, so the dispatcher can
// fall through to the Ghidra bridge exactly as before.
// ---------------------------------------------------------------------------
static int RunCallGraph(const std::string& verb, int argc, char** argv) {
    std::string dll; std::vector<std::string> pos; bool json = false, up = false, hubs = false, directOnly = false;
    int depth = 3, maxNodes = 200, maxDepth = 12, listLimit = 200; bool listAll = false;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if      (a == "--dll" && i + 1 < argc) dll = argv[++i];
        else if (a == "--limit" && i + 1 < argc) listLimit = atoi(argv[++i]);
        else if (a == "--all") listAll = true;
        else if (a == "--depth" && i + 1 < argc) depth = atoi(argv[++i]);
        else if (a == "--max" && i + 1 < argc) maxNodes = atoi(argv[++i]);
        else if (a == "--max-depth" && i + 1 < argc) maxDepth = atoi(argv[++i]);
        else if (a == "--in" || a == "--up" || a == "in") up = true;
        else if (a == "--out" || a == "--down" || a == "out") up = false;
        else if (a == "--hubs") hubs = true;
        else if (a == "--direct") directOnly = true;
        else if (a == "--json") json = true;
        else if (a == "decompile") { /* bridge-era flag; the native tree does not inline bodies */ }
        else if (a.size() > 2 && a[0] == '-' && a[1] == '-') { /* ignore unknown flags */ }
        else pos.push_back(a); }
    const size_t need = (verb == "callpath") ? 3 : 2;
    if (pos.size() < need) {
        std::cerr << "usage: reverseme " << verb << " <module> <fn|rva>" << (verb == "callpath" ? " <fn|rva>" : "")
                  << (verb == "calltree" ? " [--depth N=3] [--in|--out] [--max N=200] [--hubs]" : "")
                  << (verb == "callpath" ? " [--max-depth N=12] [--up]" : "") << " [--dll <path>] [--json]\n"; return rmhelp::UsageHint(verb.c_str()); }

    // A bare "module+rva" first token carries the address too.
    std::string modTok = pos[0];
    { size_t plus = modTok.find('+'); if (plus != std::string::npos) { pos.insert(pos.begin() + 1, modTok.substr(plus + 1)); modTok = modTok.substr(0, plus); } }
    std::string modName, sha, path; uint64_t base = 0;
    if (!AnnotTarget(modTok, dll, modName, path, base, sha)) return -1;

    // ---- the index (built on the spot when missing or stale) ----------------
    std::error_code ec; uint64_t binSize = (uint64_t)std::filesystem::file_size(std::filesystem::path(path), ec); if (ec) binSize = 0;
    bincache::View view;
    if (!view.Open(sha, binSize)) {
        fprintf(stderr, "// index: %s -- building it now (one-time, ~1s)\n", view.why.c_str());
        std::vector<std::string> ia = { "rm", "index", modName, "--dll", WideToUtf8(path) };
        std::vector<char*> iv; for (auto& s : ia) iv.push_back(const_cast<char*>(s.c_str()));
        { struct Quiet { int saved; Quiet() { fflush(stdout); saved = dup(1); dup2(2, 1); } ~Quiet() { fflush(stdout); dup2(saved, 1); close(saved); } } q;
          DllRecordGuard once; RunIndex((int)iv.size(), iv.data()); }
        if (!view.Open(sha, binSize)) { std::cerr << "[ERROR] no usable index for " << modName << ": " << view.why << "\n"; return 2; }
    }
    cg::Graph G; G.Load(view);

    // ---- names: annotation store first, then sub_<VA> ------------------------
    std::map<uint32_t, std::string> labels; LoadProjectLabels(modName, path, base, labels);
    std::map<std::string, uint32_t> byName; for (auto& kv : labels) byName[LowerCopy(rmnames::Bare(kv.second))] = kv.first;
    auto nameOf = [&](uint32_t r) -> std::string { auto it = labels.find(r); if (it != labels.end() && !it->second.empty()) return it->second;
        char b[24]; snprintf(b, sizeof b, "sub_%llX", (unsigned long long)(base + r)); return b; };
    auto resolve = [&](const std::string& tok, uint32_t& r) -> bool { return ResolveFnArg(modName, path, base, tok, r); };   // Names.h
    auto row = [&](uint32_t r) { char b[24]; snprintf(b, sizeof b, "0x%X", r);
        char line[256]; snprintf(line, sizeof line, "  %s+%-10s %-44s %6u b  %5zu caller(s)%s", modName.c_str(), b, nameOf(r).c_str(),
                 G.IsFn(r) ? G.size[r] : 0u, G.InDeg(r), G.InDeg(r) >= cg::kHubInDegree ? "  [hub]" : (G.IsFn(r) ? "" : "  [not an indexed function start]"));
        std::string ct = ClassTagFor(modName, WideToUtf8(path), base, r); return std::string(line) + (ct.empty() ? "" : "  [class " + ct + "]"); };
    auto jrow = [&](uint32_t r) { char b[24]; snprintf(b, sizeof b, "0x%X", r);
        std::string ct = ClassTagFor(modName, WideToUtf8(path), base, r);
        return "{\"rva\":\"" + std::string(b) + "\",\"name\":\"" + JsonEsc(nameOf(r)) + "\",\"size\":" + std::to_string(G.IsFn(r) ? G.size[r] : 0u)
             + ",\"callers\":" + std::to_string(G.InDeg(r)) + ",\"hub\":" + (G.InDeg(r) >= cg::kHubInDegree ? "true" : "false") + (ct.empty() ? "" : ",\"class\":\"" + JsonEsc(ct) + "\"") + "}"; };

    uint32_t fn = 0; if (!resolve(pos[1], fn)) return 1;

    // ---- indirect edges: labels need the RTTI class of a vtable (built only when printed) ----
    const bool ind = !directOnly && G.haveIndirect;
    clsm::Model cmod; bool cmodBuilt = false;
    auto clsOf = [&](uint32_t vt) -> std::string {
        if (!cmodBuilt) { cmodBuilt = true; std::vector<uint8_t> im; std::vector<ExSec> ss; if (LoadPeImage(path, im, ss)) cmod.build(im, ss, base); }
        auto it = cmod.vtIndex.find(vt); return it == cmod.vtIndex.end() ? std::string() : it->second.first; };
    auto ilabel = [&](const bincache::IndRec& r) { return iedge::Label(r, base, clsOf); };
    auto isite = [&](const bincache::IndRec& r) { char b[40] = ""; if (r.site) snprintf(b, sizeof b, "  @0x%llX", (unsigned long long)(base + r.site)); return std::string(b); };
    // data_ptr rows: the functions whose code references the pointer run (K_TABLE edges), by run start
    std::map<uint32_t, std::set<uint32_t>> runReaders; bool runReadersBuilt = false;
    auto readersOf = [&](uint32_t run) -> std::string {
        if (!runReadersBuilt) { runReadersBuilt = true;
            for (auto& kv : G.iout) for (auto& e : kv.second) if (e.kind == iedge::K_TABLE) runReaders[e.aux].insert(e.src); }
        auto it = runReaders.find(run);
        char va[24]; snprintf(va, sizeof va, "0x%llX", (unsigned long long)(base + run));
        if (it == runReaders.end()) return "no code reads the table directly; `table " + modName + " " + va + "`";
        std::string s = "run read by"; size_t k = 0;
        for (uint32_t f : it->second) { if (k++ == 4) { s += " ..."; break; } s += " " + nameOf(f); }
        return s; };
    auto irow = [&](const bincache::IndRec& r, bool callersSide) -> std::string {
        if (callersSide && !r.src && r.kind == iedge::K_DATAPTR) { char b[64]; snprintf(b, sizeof b, "  %s+0x%-10X", modName.c_str(), r.site);
            return std::string(b) + " " + ilabel(r) + "   [data_ptr; " + readersOf(r.aux) + "]"; }
        if (callersSide && !r.src) { char b[64]; snprintf(b, sizeof b, "  %s+0x%-10X", modName.c_str(), r.aux);
            return std::string(b) + " " + std::string(44, ' ').replace(0, std::min<size_t>(44, ilabel(r).size()), ilabel(r)) + "   [data: vtable]"; }
        return row(callersSide ? r.src : r.dst) + "   [" + ilabel(r) + "]" + isite(r); };
    auto ijson = [&](const bincache::IndRec& r, bool callersSide) {
        char b[160]; snprintf(b, sizeof b, ",\"kind\":\"%s\",\"site\":\"0x%X\",\"aux\":\"0x%X\",\"slot\":%u", iedge::KindName(r.kind), r.site, r.aux, r.slot);
        uint32_t o = callersSide ? r.src : r.dst;
        std::string j = o ? jrow(o) : std::string("{\"rva\":null}");
        j.pop_back(); return j + b + ",\"label\":\"" + JsonEsc(ilabel(r)) + "\"}"; };

    if (verb == "callers" || verb == "callees") {
        bool callers = (verb == "callers");
        const auto& lst = callers ? G.In(fn) : G.Out(fn);
        const auto& ilst = callers ? G.IIn(fn) : G.IOut(fn);
        if (json) { std::cout << "{\"module\":\"" << JsonEsc(modName) << "\",\"fn\":" << jrow(fn) << ",\"" << verb << "\":[";
            for (size_t i = 0; i < lst.size(); ++i) std::cout << (i ? "," : "") << jrow(lst[i]);
            if (ind) { std::cout << "],\"indirect\":["; for (size_t i = 0; i < ilst.size(); ++i) std::cout << (i ? "," : "") << ijson(ilst[i], callers); }
            std::cout << "],\"edges\":\"" << (ind ? "direct call + tail jmp, and indirect (vtable/vcall/fn-ptr table/address-taken/data_ptr)" : "direct call + tail jmp (index)") << "\"}\n"; return 0; }
        if (ind) printf("// %s of %s  [%zu direct + %zu indirect edge(s) from the index; --direct for direct only]\n",
                        verb.c_str(), row(fn).c_str() + 2, lst.size(), ilst.size());
        else printf("// %s of %s  [%zu direct edge(s) from the index; indirect calls are NOT here -- see `reach`/`vcalls`]\n",
               verb.c_str(), row(fn).c_str() + 2, lst.size());
        // callers/callees of a hub (tag_get: 3,000+) printed every row (R12): cap the listing.
        const size_t cap = listAll ? lst.size() : (size_t)(listLimit > 0 ? listLimit : 200);
        for (size_t i = 0; i < lst.size() && i < cap; ++i) printf("%s\n", row(lst[i]).c_str());
        if (lst.size() > cap) printf("// ... %zu more (first %zu shown; --limit N, --all, or --json)\n", lst.size() - cap, cap);
        if (lst.empty()) printf("  (none)\n");
        if (ind && !ilst.empty()) {
            printf("// indirect (%zu): vtable slots, virtual calls, fn-ptr tables, address-taken, data pointers (data_ptr)\n", ilst.size());
            for (size_t i = 0; i < ilst.size() && i < cap; ++i) printf("%s\n", irow(ilst[i], callers).c_str());
            if (ilst.size() > cap) printf("// ... %zu more indirect (first %zu shown; --limit N, --all, or --json)\n", ilst.size() - cap, cap);
        }
        return 0;
    }

    if (verb == "calltree") {
        if (!json) printf("// calltree %s %s  depth %d, %s edges%s%s\n", up ? "IN (callers)" : "OUT (callees)", row(fn).c_str() + 2, depth,
               up ? "caller" : "callee", ind ? " (+ indirect call edges, labelled [..]; --direct to omit)" : "", hubs ? "" : "  [hubs (>=200 callers) shown but not expanded; --hubs to expand]");
        std::set<uint32_t> seen; int printed = 0; bool truncated = false; std::string jn;   // json: the nodes, pre-order
        std::function<void(uint32_t,int,const std::string&)> walk = [&](uint32_t r, int d, const std::string& tag) {
            if (printed >= maxNodes) { truncated = true; return; }
            bool again = !seen.insert(r).second;
            if (json) jn += std::string(printed ? "," : "") + "{\"depth\":" + std::to_string(d) + ",\"fn\":" + jrow(r) + ",\"via\":\"" + JsonEsc(tag) + "\",\"seen\":" + (again ? "true" : "false") + "}";
            else printf("%*s%s%s%s\n", d * 2, "", row(r).c_str() + 2, tag.empty() ? "" : ("   [" + tag + "]").c_str(), again ? "  (seen above)" : "");
            ++printed;
            if (again || d >= depth) return;
            if (!hubs && d > 0 && G.InDeg(r) >= cg::kHubInDegree && !up) return;
            for (uint32_t n : (up ? G.In(r) : G.Out(r))) walk(n, d + 1, "");
            if (ind) for (auto& e : (up ? G.IIn(r) : G.IOut(r)))
                if (iedge::IsCallKind(e.kind) && (up ? e.src : e.dst)) walk(up ? e.src : e.dst, d + 1, ilabel(e));
                else if (up && e.kind == iedge::K_DATAPTR && printed < maxNodes) {   // a leaf: no function holds the pointer
                    if (json) jn += std::string(",{\"depth\":") + std::to_string(d + 1) + ",\"fn\":null,\"via\":\"" + JsonEsc(ilabel(e)) + "\",\"readers\":\"" + JsonEsc(readersOf(e.aux)) + "\",\"seen\":false}";
                    else printf("%*s[%s; %s]\n", (d + 1) * 2, "", ilabel(e).c_str(), readersOf(e.aux).c_str()); ++printed; }
        };
        walk(fn, 0, "");
        if (json) { printf("{\"direction\":\"%s\",\"root\":%s,\"depth\":%d,\"max\":%d,\"truncated\":%s,\"nodes\":[%s]}\n", up ? "in" : "out", jrow(fn).c_str(), depth, maxNodes,
                           truncated ? "true" : "false", jn.c_str()); return 0; }
        if (truncated) printf("// TRUNCATED at --max %d node(s); raise --max or lower --depth\n", maxNodes);
        return 0;
    }

    // callpath
    uint32_t to = 0; if (!resolve(pos[2], to)) return 1;
    std::vector<uint32_t> p; size_t explored = 0;
    bool ok = G.Path(fn, to, maxDepth, up, p, &explored);
    bool viaIndirect = false;
    if (!ok && ind) { p.clear(); size_t ex2 = 0; ok = G.Path(fn, to, maxDepth, up, p, &ex2, true); viaIndirect = ok; explored += ex2; }
    // the label of hop a -> b when it is not a direct edge
    auto hopLabel = [&](uint32_t a, uint32_t b) -> std::string {
        uint32_t from = up ? b : a, too = up ? a : b;
        const auto& d = G.Out(from); if (std::binary_search(d.begin(), d.end(), too)) return "";
        for (auto& e : G.IOut(from)) if (e.dst == too && iedge::IsCallKind(e.kind)) return "   [" + ilabel(e) + "]";
        return ""; };
    if (json) { std::cout << "{\"from\":" << jrow(fn) << ",\"to\":" << jrow(to) << ",\"found\":" << (ok ? "true" : "false") << ",\"path\":[";
        for (size_t i = 0; i < p.size(); ++i) std::cout << (i ? "," : "") << jrow(p[i]);
        std::cout << "],\"explored\":" << explored << ",\"maxDepth\":" << maxDepth << "}\n"; return ok ? 0 : 3; }
    if (!ok) {
        printf(ind ? "// callpath: NO path (direct or indirect call edges) from %s to %s within %d hop(s) (%zu function(s) explored).\n"
                   : "// callpath: NO direct-call path from %s to %s within %d hop(s) (%zu function(s) explored).\n",
               nameOf(fn).c_str(), nameOf(to).c_str(), maxDepth, explored);
        printf("//   This graph holds direct `call` and tail-`jmp` edges only. The target may still be reached\n"
               "//   through a vtable slot or a function pointer: `reach %s %s` shows address-taken evidence,\n"
               "//   `vcalls` resolves vtable dispatch. Or raise --max-depth.\n", modName.c_str(), pos[2].c_str());
        return 3;
    }
    printf("// callpath: %zu hop(s) from %s to %s  (shortest over %s; %zu function(s) explored)\n",
           p.size() - 1, nameOf(fn).c_str(), nameOf(to).c_str(),
           viaIndirect ? "direct + indirect call edges: NO direct-only path exists" : "direct edges", explored);
    for (size_t i = 0; i < p.size(); ++i) printf("  %s%s%s\n", i ? "-> " : "   ", row(p[i]).c_str() + 2, i ? hopLabel(p[i - 1], p[i]).c_str() : "");
    return 0;
}


// ---------------------------------------------------------------------------
// registrations -- recover name -> handler tables from a STRIPPED binary
//
// WHY
//   A shipping Halo build has no symbols, but it still registers every
//   HaloScript function, console command and global BY NAME at startup: one
//   giant initializer does `lea r9,"description"; lea r8,<handler>; lea rdx,
//   "object_create"; call register(...)` a few hundred times. That is a symbol
//   table sitting in plain sight. Finding groundhog.dll's object_new started
//   from exactly one of those triples, read by hand out of a 14 KB function;
//   this verb reads all of them, for every registrar in the image, in one pass.
//
// WHAT COUNTS
//   A call site (direct or indirect) preceded, since the previous call, by
//   `lea <argreg>,[rip+X]` loads where at least one X is a known string and at
//   least one X is a known function start. The identifier-shaped string is the
//   name; any other strings are the description; the code pointer is the
//   handler. A function is reported as a REGISTRAR when it holds --min such
//   triples (default 6), which keeps a stray printf("%s", fnptr) from posing as
//   one. --apply writes each name into the annotation store, after which every
//   verb prints it and `callpath <module> object_create <x>` works by name.
// ---------------------------------------------------------------------------
static int RunRegistrations(int argc, char** argv) {
    std::string dll; std::vector<std::string> pos; bool apply = false, json = false; int minReg = 6;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dll = argv[++i];
        else if (a == "--min" && i + 1 < argc) minReg = atoi(argv[++i]);
        else if (a == "--apply") apply = true; else if (a == "--json") json = true;
        else pos.push_back(a); }
    if (pos.empty()) { std::cerr << "usage: reverseme registrations <module> [--min N=6] [--apply] [--json] [--dll <path>]\n"; return rmhelp::UsageHint("registrations"); }
    std::string modName, sha, path; uint64_t base = 0;
    if (!AnnotTarget(pos[0], dll, modName, path, base, sha)) return 2;
    std::vector<uint8_t> img; std::vector<ExSec> secs;
    if (!LoadPeImage(path, img, secs)) { std::cerr << "[ERROR] couldn't load PE image\n"; return 2; }
    std::string pe = WideToUtf8(path), err;
    NativeAnalyze::Report rep; if (!NativeAnalyze::Analyze(pe, rep, err)) { std::cerr << "[ERROR] analyze failed: " << err << "\n"; return 3; }
    std::map<uint32_t, std::string> strAt; for (auto& se : rep.strings) if (se.value.size() >= 2) strAt[se.rva] = se.value;
    std::set<uint32_t> fnStarts; for (auto& fe : rep.functions) fnStarts.insert(fe.beginRva);
    auto isExecRva = [&](uint32_t r) { for (auto& s2 : secs) { uint32_t vs = s2.vs > s2.rs ? s2.vs : s2.rs;
        if (r >= s2.va && r < s2.va + vs) return (s2.ch & 0x20000000u) != 0; } return false; };
    csh h = 0; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) { std::cerr << "[ERROR] capstone init\n"; return 4; }
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);

    struct Reg { uint32_t site, handler; std::string name, desc; };
    std::map<uint32_t, std::vector<Reg>> byRegistrar;           // registrar fn -> triples  (bit 31 set: a data table, key = first slot)
    std::map<uint32_t, std::pair<uint32_t, int>> tableMeta;     // first slot -> (stride, handler delta)
    std::map<uint32_t, int> tableRuns;                          // first slot -> how many separate clusters were merged
    int tableOrphans = 0;                                       // lone entries adopted into a table by layout
    auto identLike = [](const std::string& s) { if (s.empty() || s.size() > 96) return false;
        if (!(isalpha((unsigned char)s[0]) || s[0] == '_')) return false;
        for (unsigned char c : s) if (!(isalnum(c) || c == '_' || c == '-' || c == '.' || c == ':')) return false; return true; };

    for (auto& fe : rep.functions) {
        if (fe.endRva <= fe.beginRva || fe.endRva - fe.beginRva > 0x100000) continue;
        const ExSec* sec = nullptr;
        for (auto& s : secs) { uint32_t vs = s.vs > s.rs ? s.vs : s.rs; if (fe.beginRva >= s.va && fe.beginRva < s.va + vs) { sec = &s; break; } }
        if (!sec || !(sec->ch & 0x20000000u)) continue;
        uint32_t off = fe.beginRva - sec->va; if (off >= sec->rs) continue;
        size_t fo = (size_t)sec->rp + off, clen = (std::min)((size_t)(fe.endRva - fe.beginRva), (size_t)(sec->rs - off));
        if (fo + clen > img.size() || !clen) continue;
        cs_insn* ins = nullptr; size_t n = cs_disasm(h, img.data() + fo, clen, base + fe.beginRva, 0, &ins);
        std::map<int, uint32_t> lea;                              // gp reg index -> rip-relative target rva
        std::vector<Reg> found;
        for (size_t i = 0; i < n; ++i) {
            cs_insn& in = ins[i]; if (!in.detail) continue; cs_x86& d = in.detail->x86;
            if (in.id == X86_INS_LEA && d.op_count == 2 && d.operands[1].type == X86_OP_MEM && d.operands[1].mem.base == X86_REG_RIP) {
                int r = fieldpp::gpIndex(d.operands[0].reg);
                if (r >= 0) lea[r] = (uint32_t)((in.address + in.size + (int64_t)d.operands[1].mem.disp) - base);
                continue;
            }
            // A register overwritten by anything else no longer carries its lea.
            if (in.id != X86_INS_CALL && d.op_count >= 1 && d.operands[0].type == X86_OP_REG && in.id != X86_INS_CMP && in.id != X86_INS_TEST) {
                int r = fieldpp::gpIndex(d.operands[0].reg); if (r >= 0 && in.id != X86_INS_PUSH) lea.erase(r);
            }
            bool isCall = (in.id == X86_INS_CALL);
            bool isTail = (in.id == X86_INS_JMP && d.op_count >= 1 && d.operands[0].type == X86_OP_IMM &&
                           ((uint64_t)d.operands[0].imm < base + fe.beginRva || (uint64_t)d.operands[0].imm >= base + fe.endRva));
            if (!isCall && !isTail) continue;
            std::vector<std::string> strs; std::vector<uint32_t> fns;
            for (int r : { 1, 2, 8, 9 }) {                          // rcx rdx r8 r9 -- the Win64 register args
                auto it = lea.find(r); if (it == lea.end()) continue;
                auto sit = strAt.find(it->second);
                if (sit != strAt.end()) strs.push_back(sit->second);
                else if (fnStarts.count(it->second)) fns.push_back(it->second);
            }
            lea.clear();
            if (strs.empty() || fns.empty()) continue;
            Reg rg; rg.site = (uint32_t)(in.address - base); rg.handler = fns[0];
            for (auto& s : strs) { if (rg.name.empty() && identLike(s)) rg.name = s; else { if (!rg.desc.empty()) rg.desc += " | "; rg.desc += s; } }
            if (rg.name.empty()) continue;                         // a printf("%s", fn) shape, not a registration
            found.push_back(rg);
        }
        if (n) cs_free(ins, n);
        // The same (handler, name) pair registered twice in a row -- one call per
        // argument-type variant is a common shape -- is one fact, printed once.
        { std::vector<Reg> uniq; std::set<std::pair<uint32_t, std::string>> seen;
          for (auto& r : found) if (seen.insert({ r.handler, r.name }).second) uniq.push_back(r);
          found.swap(uniq); }
        if ((int)found.size() >= minReg) byRegistrar[fe.beginRva] = std::move(found);
    }
    cs_close(&h);

    // ---- second shape: a DATA table ------------------------------------------
    // Reach registers nothing in code: its HaloScript functions are a static
    // array of 0x38-byte definitions in .rdata, name pointer at +8, evaluate
    // pointer at +0x18, and `bytesearch <name VA>` lands in the middle of one.
    //
    // No layout is assumed; it is INFERRED, and the inference has to resist one
    // trap. Every data qword that points at an identifier-shaped string is a
    // candidate name slot. A code pointer at a fixed delta from many such slots
    // is a table -- but in a packed array the NEXT entry's pointers also sit at
    // fixed deltas, so a naive histogram pairs `object_create` with its
    // neighbour's handler at a dozen deltas. So: the table's STRIDE is read off
    // the gaps between consecutive name slots first, only deltas INSIDE one
    // entry (|d| < stride) count, and a delta must hit nearly every slot of a
    // run to be believed. What survives is the entry layout, printed with it.
    {
        auto rd = [&](uint32_t rva, uint64_t& v) -> bool {
            for (auto& s2 : secs) if (!(s2.ch & 0x20000000u) && rva >= s2.va && rva + 8 <= s2.va + s2.rs) {
                std::memcpy(&v, &img[s2.rp + (rva - s2.va)], 8); return true; }
            return false; };
        const uint64_t imgHi = base + (uint64_t)img.size() + 0x1000000;
        std::vector<uint32_t> nameSlots;
        for (auto& sec : secs) {
            if (sec.ch & 0x20000000u) continue;
            size_t lo = sec.rp, hi = (std::min)((size_t)(sec.rp + sec.rs), img.size());
            for (size_t o = lo & ~(size_t)7; o + 8 <= hi; o += 8) {
                uint64_t v; std::memcpy(&v, &img[o], 8);
                if (v < base || v >= imgHi) continue;
                auto sit = strAt.find((uint32_t)(v - base));
                if (sit != strAt.end() && identLike(sit->second)) nameSlots.push_back(sec.va + (uint32_t)(o - sec.rp));
            }
        }
        std::sort(nameSlots.begin(), nameSlots.end());
        // Runs of slots at one stride. A run is a cluster of one entry TYPE; the
        // type's layout is decided once, over every cluster with that stride.
        struct Run { uint32_t stride; std::vector<uint32_t> slots; };
        std::vector<Run> runs;
        size_t i = 0;
        while (i + 1 < nameSlots.size()) {
            size_t j = i + 1;
            uint32_t stride = nameSlots[j] - nameSlots[i];
            if (stride == 0 || stride > 0x100 || (stride & 7)) { i = j; continue; }
            Run run; run.stride = stride; run.slots = { nameSlots[i], nameSlots[j] };
            // An entry whose name string was not recognised leaves a gap of k*stride;
            // the cluster continues across it.
            while (j + 1 < nameSlots.size()) { uint32_t g = nameSlots[j + 1] - nameSlots[j];
                if (g == 0 || g % stride != 0 || g > 4 * stride) break; ++j; run.slots.push_back(nameSlots[j]); }
            if ((int)run.slots.size() >= 4) runs.push_back(std::move(run));
            i = j + 1;
        }
        // A cluster's SIGNATURE is its stride plus the set of in-entry deltas that
        // carry a code pointer for >=80% of its slots (bounded to the entry around
        // the name, so the previous entry's pointers at -stride cannot pair a name
        // with its neighbour's handler). Two struct types can share a stride --
        // Reach's function and global definitions both use 0x50 -- but not a
        // column set, so clusters are grouped by signature, and ONE handler column
        // is chosen per group: the one whose values are most DISTINCT over every
        // cluster in it. Reach's hs_function_definition carries a generic
        // `evaluate` thunk shared by hundreds of entries and the real per-function
        // pointer; per-cluster votes let the thunk win in small clusters and split
        // the table, and a stride-only vote let the globals table skew it.
        auto colsOf = [&](const Run& run, std::vector<int>& fnDeltas, int& descDelta) {
            std::map<int, int> fnHits, strHits;
            for (uint32_t slot : run.slots)
                for (int d = -((int)run.stride / 2) + 8; d < (int)run.stride; d += 8) { if (!d) continue;
                    uint64_t w; if (!rd((uint32_t)((int64_t)slot + d), w) || w < base || w >= imgHi) continue;
                    if (fnStarts.count((uint32_t)(w - base))) ++fnHits[d];
                    else { auto sit = strAt.find((uint32_t)(w - base)); if (sit != strAt.end() && !identLike(sit->second)) ++strHits[d]; } }
            fnDeltas.clear(); for (auto& kv : fnHits) if (kv.second * 10 >= (int)run.slots.size() * 8) fnDeltas.push_back(kv.first);
            descDelta = 0; int best = 0; for (auto& kv : strHits) if (kv.second > best) { best = kv.second; descDelta = kv.first; }
            if (best * 2 < (int)run.slots.size()) descDelta = 0;
        };
        struct Sig { uint32_t stride; std::vector<int> fnDeltas; bool operator<(const Sig& o) const { return stride != o.stride ? stride < o.stride : fnDeltas < o.fnDeltas; } };
        struct Adopt { uint32_t key; std::vector<int> fnDeltas; int primary; }; std::vector<Adopt> adopted;
        std::map<Sig, std::vector<size_t>> groups; std::vector<int> runDesc(runs.size(), 0);
        for (size_t r = 0; r < runs.size(); ++r) { Sig sg; sg.stride = runs[r].stride; colsOf(runs[r], sg.fnDeltas, runDesc[r]);
            if (!sg.fnDeltas.empty()) groups[sg].push_back(r); }
        for (auto& gk : groups) {
            const Sig& sg = gk.first; size_t nSlots = 0; for (size_t r : gk.second) nSlots += runs[r].slots.size();
            if ((int)nSlots < (std::max)(minReg, 12)) continue;
            std::map<int, std::set<uint32_t>> distinct;
            for (size_t r : gk.second) for (uint32_t slot : runs[r].slots) for (int d : sg.fnDeltas) {
                uint64_t w; if (rd((uint32_t)((int64_t)slot + d), w) && w >= base && fnStarts.count((uint32_t)(w - base))) distinct[d].insert((uint32_t)(w - base)); }
            int primary = sg.fnDeltas[0]; size_t bestDistinct = 0;
            for (int d : sg.fnDeltas) { size_t n = distinct[d].size(); if (n > bestDistinct || (n == bestDistinct && d > 0 && primary < 0)) { bestDistinct = n; primary = d; } }
            std::vector<Reg> rows; uint32_t firstSlot = 0xFFFFFFFFu;
            for (size_t r : gk.second) { int descDelta = runDesc[r];
                for (uint32_t slot : runs[r].slots) {
                    uint64_t nv, hv; if (!rd(slot, nv) || !rd((uint32_t)((int64_t)slot + primary), hv)) continue;
                    // The column was qualified on known function starts; a row is kept
                    // for any pointer into executable bytes. reach_tag_test's
                    // `object_create` points at code the analyzer has no record for,
                    // and dropping it lost the one name this verb exists to recover.
                    if (hv < base || !isExecRva((uint32_t)(hv - base))) continue;
                    Reg rg; rg.site = slot; rg.handler = (uint32_t)(hv - base); rg.name = strAt[(uint32_t)(nv - base)];
                    if (descDelta) { uint64_t w; if (rd((uint32_t)((int64_t)slot + descDelta), w) && w >= base) { auto sit = strAt.find((uint32_t)(w - base)); if (sit != strAt.end()) rg.desc = sit->second; } }
                    for (int d : sg.fnDeltas) if (d != primary) { uint64_t w; if (rd((uint32_t)((int64_t)slot + d), w) && w >= base && fnStarts.count((uint32_t)(w - base))) {
                        char eb[48]; snprintf(eb, sizeof eb, "%s[%s%d] 0x%X", rg.desc.empty() ? "" : "  ", d >= 0 ? "+" : "", d, (uint32_t)(w - base)); rg.desc += eb; } }
                    if (slot < firstSlot) firstSlot = slot;
                    rows.push_back(rg);
                } }
            if (rows.empty()) continue;
            uint32_t key = firstSlot & 0x7FFFFFFFu;
            byRegistrar[0x80000000u | key] = std::move(rows);
            tableMeta[key] = { sg.stride, primary }; tableRuns[key] = (int)gk.second.size();
            adopted.push_back({ key, sg.fnDeltas, primary });
        }
        // ORPHANS. An entry whose neighbours' names are not identifier-shaped (or
        // whose neighbours are other data) never joins a run of 4, and the layout
        // inference above cannot see it -- reach_tag_test's `object_create` sits in
        // exactly such a spot and was the one name this verb was written to find.
        // Once the layouts are known, a lone name slot that carries a code pointer
        // in EVERY column of a layout belongs to that table.
        {
            std::set<uint32_t> inRun; for (auto& run : runs) for (uint32_t sl : run.slots) inRun.insert(sl);
            std::sort(adopted.begin(), adopted.end(), [&](const Adopt& a, const Adopt& b) { return byRegistrar[0x80000000u | a.key].size() > byRegistrar[0x80000000u | b.key].size(); });
            int adoptedN = 0;
            for (uint32_t slot : nameSlots) {
                if (inRun.count(slot)) continue;
                for (auto& ad : adopted) {
                    bool fits = true; uint64_t hv = 0;
                    for (int d : ad.fnDeltas) { uint64_t w; if (!rd((uint32_t)((int64_t)slot + d), w) || w < base || !fnStarts.count((uint32_t)(w - base))) { fits = false; break; } if (d == ad.primary) hv = w; }
                    if (!fits || !hv) continue;
                    uint64_t nv; if (!rd(slot, nv)) break;
                    Reg rg; rg.site = slot; rg.handler = (uint32_t)(hv - base); rg.name = strAt[(uint32_t)(nv - base)];
                    for (int d : ad.fnDeltas) if (d != ad.primary) { uint64_t w; if (rd((uint32_t)((int64_t)slot + d), w) && w >= base) {
                        char eb[48]; snprintf(eb, sizeof eb, "%s[%s%d] 0x%X", rg.desc.empty() ? "" : "  ", d >= 0 ? "+" : "", d, (uint32_t)(w - base)); rg.desc += eb; } }
                    byRegistrar[0x80000000u | ad.key].push_back(rg); ++adoptedN; break;
                }
            }
            if (adoptedN) tableOrphans = adoptedN;
        }
    }

    size_t total = 0; for (auto& kv : byRegistrar) total += kv.second.size();
    if (json) {
        std::cout << "{\"module\":\"" << JsonEsc(modName) << "\",\"registrars\":[";
        bool f1 = true;
        for (auto& kv : byRegistrar) { std::cout << (f1 ? "" : ","); f1 = false;
            char b[24]; if (kv.first & 0x80000000u) snprintf(b, 24, "table@0x%X", kv.first & 0x7FFFFFFFu); else snprintf(b, 24, "0x%X", kv.first);
            std::cout << "{\"rva\":\"" << b << "\",\"registrations\":[";
            for (size_t i = 0; i < kv.second.size(); ++i) { auto& r = kv.second[i]; char hb[20], sb[20]; snprintf(hb, 20, "0x%X", r.handler); snprintf(sb, 20, "0x%X", r.site);
                std::cout << (i ? "," : "") << "{\"name\":\"" << JsonEsc(r.name) << "\",\"handler\":\"" << hb << "\",\"site\":\"" << sb << "\",\"desc\":\"" << JsonEsc(r.desc) << "\"}"; }
            std::cout << "]}"; }
        std::cout << "],\"total\":" << total << "}\n";
        return byRegistrar.empty() ? 3 : 0;
    }
    printf("// registrations %s: %zu registrar(s), %zu name->handler pair(s)  [--min %d per registrar]%s\n", modName.c_str(), byRegistrar.size(), total, minReg,
           tableOrphans ? ("  (" + std::to_string(tableOrphans) + " isolated table entries adopted by layout)").c_str() : "");
    if (byRegistrar.empty()) { printf("// none found: no function holds %d+ call sites with a string AND a code pointer in its argument registers.\n", minReg); return 3; }
    for (auto& kv : byRegistrar) {
        if (kv.first & 0x80000000u) { auto m = tableMeta[kv.first & 0x7FFFFFFFu];
            printf("\n// DATA TABLE (first entry %s+0x%X): %zu entries in %d cluster(s), entry stride 0x%X, handler pointer %+d bytes from the name pointer  ([+n] = other code pointers in the entry)\n",
                   modName.c_str(), kv.first & 0x7FFFFFFFu, kv.second.size(), tableRuns[kv.first & 0x7FFFFFFFu], m.first, m.second); }
        else printf("\n// registrar %s+0x%X  (%zu registration(s))\n", modName.c_str(), kv.first, kv.second.size());
        for (auto& r : kv.second) { size_t sh = 0; for (auto& kv2 : byRegistrar) for (auto& r2 : kv2.second) if (r2.handler == r.handler) ++sh;
            printf("  %s+0x%-9X %-40s %s%s\n", modName.c_str(), r.handler, r.name.c_str(), r.desc.empty() ? "" : ("\"" + r.desc + "\"").c_str(),
                   sh >= 3 ? ("   [SHARED by " + std::to_string(sh) + " names]").c_str() : ""); }
    }
    if (!apply) { printf("\n// dry run. --apply writes each name into the annotation store (by=registrations), after which\n"
                         "// every verb prints it and `callpath %s <name> <x>` resolves it.\n", modName.c_str()); return 0; }
    auto cur = annot::Load(sha); int written = 0, kept = 0, sharedStubs = 0;
    // A handler that several names point at is a SHARED STUB, not any one of
    // them: in reach_tag_test.exe (the tool) the gameplay script functions all
    // resolve to one "not available here" routine, and naming it `object_create`
    // would send every later `func object_create` to a function that creates
    // nothing. Such a handler gets no name -- a note listing what points at it,
    // and a tag -- so a by-name lookup fails loudly instead of succeeding wrongly.
    std::map<uint32_t, std::vector<std::string>> namesOf;
    for (auto& kv : byRegistrar) for (auto& r : kv.second) namesOf[r.handler].push_back(r.name);
    std::set<uint32_t> done;
    for (auto& kv : byRegistrar) for (auto& r : kv.second) {
        if (!done.insert(r.handler).second) continue;                 // one record per handler
        annot::Record rec; auto it = cur.find(r.handler); if (it != cur.end()) rec = it->second;
        rec.rva = r.handler; rec.module = modName;
        // A human-given name is never overwritten.
        const bool humanNamed = !rec.name.empty() && rec.by != "registrations" && !clf::IsModelBy(rec.by) && rec.by.compare(0, 4, "sig:") != 0;
        if (humanNamed) { ++kept; continue; }
        const auto& names = namesOf[r.handler];
        if (names.size() >= 3) {
            ++sharedStubs; rec.name.clear();
            std::string list; for (size_t i = 0; i < names.size() && i < 12; ++i) list += (i ? ", " : "") + names[i];
            if (names.size() > 12) list += ", … (+" + std::to_string(names.size() - 12) + " more)";
            rec.note = "shared handler for " + std::to_string(names.size()) + " registered names: " + list;
            if (!rec.hasTag("shared-handler")) rec.tags.push_back("shared-handler");
        } else {
            rec.name = names[0];
            if (names.size() == 2) rec.note = (rec.note.empty() ? "" : rec.note + "  ||  ") + "alias: " + names[1];
        }
        if (!rec.hasTag("registered")) rec.tags.push_back("registered");
        if (names.size() < 3 && !r.desc.empty() && rec.note.find(r.desc) == std::string::npos) rec.note = rec.note.empty() ? r.desc : rec.note + "  ||  " + r.desc;
        char eb[160];
        if (kv.first & 0x80000000u) snprintf(eb, sizeof eb, "name pointer in a data table at %s+0x%X, handler %+d bytes from it", modName.c_str(), r.site, tableMeta[kv.first & 0x7FFFFFFFu].second);
        else snprintf(eb, sizeof eb, "registered by name at %s+0x%X (registrar +0x%X)", modName.c_str(), r.site, kv.first);
        rec.evidence = eb; rec.confidence = "high"; rec.by = "registrations"; rec.ts = annot::NowStamp();
        std::string werr; if (!annot::Append(sha, rec, werr)) { std::cerr << "[ERROR] " << werr << "\n"; return 2; }
        ++written;
    }
    printf("\n// wrote %d record(s) to the annotation store for build %s… (%d named; %d shared stubs noted but NOT named; %d left alone: named by a person)\n",
           written, sha.substr(0, 16).c_str(), written - sharedStubs, sharedStubs, kept);
    return 0;
}


// ---------------------------------------------------------------------------
// tagdefs -- every tag group / block / field with names, types and offsets,
// read out of a Blam TOOL build's own reflection data. See TagDefs.h.
// ---------------------------------------------------------------------------
static int RunTagDefs(int argc, char** argv) {
    std::string dll, oneSet; std::vector<std::string> pos; bool json = false, all = false, sizesOnly = false;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dll = argv[++i];
        else if (a == "--fieldset" && i + 1 < argc) oneSet = argv[++i];    // debug: print one field set by rva
        else if (a == "--json") json = true; else if (a == "--all") all = true; else if (a == "--sizes") sizesOnly = true;
        else pos.push_back(a); }
    if (pos.empty()) { std::cerr << "usage: reverseme tagdefs <module> [<group fourcc|name>] [--all] [--sizes] [--json] [--dll <path>]\n"; return rmhelp::UsageHint("tagdefs"); }
    std::string modName, sha, path; uint64_t base = 0;
    if (!AnnotTarget(pos[0], dll, modName, path, base, sha)) return 2;
    std::vector<uint8_t> img; std::vector<ExSec> secs;
    if (!LoadPeImage(path, img, secs)) { std::cerr << "[ERROR] couldn't load PE image\n"; return 2; }
    std::string pe = WideToUtf8(path), err;
    NativeAnalyze::Report rep; if (!NativeAnalyze::Analyze(pe, rep, err)) { std::cerr << "[ERROR] analyze failed: " << err << "\n"; return 3; }
    std::map<uint32_t, std::string> strAt; for (auto& se : rep.strings) if (!se.value.empty()) strAt[se.rva] = se.value;

    tagdefs::Reader R(img, secs, base, strAt); tagdefs::Model M; uint32_t typeTable = 0;
    if (!tagdefs::FindTypeNames(R, M, typeTable)) {
        std::cerr << "[ERROR] no tag field-type name table in " << modName << ". This reads the reflection data a TOOL build\n"
                     "        links (tag_test / sapien / tool); a shipping cache build carries none of it.\n"; return 3; }
    uint32_t sizeTable = 0; const bool haveTable = tagdefs::FindSizeTable(R, M, sizeTable);
    tagdefs::FindGroups(R, M);
    if (M.groups.empty()) { std::cerr << "[ERROR] type table found at +0x" << std::hex << typeTable << std::dec << " but no tag_group structs matched the expected shape\n"; return 3; }
    std::sort(M.groups.begin(), M.groups.end(), [](const tagdefs::Group& a, const tagdefs::Group& b) { return a.name < b.name; });
    tagdefs::LoadReachable(R, M); tagdefs::Solve(R, M);

    // Every field set is re-summed after the solve; the verdict is printed up front.
    size_t sets = 0, exact = 0, unknown = 0, mismatch = 0;
    for (auto& kv : M.fieldSets) { auto& fs = kv.second; if (!fs.size) continue; ++sets; uint32_t sum = 0; bool ok = true;
        for (auto& f : fs.f) { if (f.type == tagdefs::T_TERMINATOR) break; uint32_t sz; if (!tagdefs::FieldSize(R, M, f, sz)) { ok = false; break; } sum += sz; }
        if (!ok) ++unknown; else if (sum == fs.size) ++exact; else ++mismatch; }

    if (json) {
        std::ostringstream o; o << "{\"module\":\"" << JsonEsc(modName) << "\",\"typeTable\":\"0x" << std::hex << typeTable << std::dec << "\",\"sizes\":{";
        bool f1 = true; for (uint32_t t = 0; t < tagdefs::T_COUNT; ++t) { if (!f1) o << ","; f1 = false;
            o << "\"" << JsonEsc(M.typeNames[t]) << "\":" << M.solved[t]; }
        o << "},\"fieldSets\":{\"total\":" << sets << ",\"exact\":" << exact << ",\"mismatch\":" << mismatch << ",\"unsized\":" << unknown << "},\"groups\":[";
        bool g1 = true;
        std::function<void(uint32_t, int)> emitFs = [&](uint32_t fsRva, int depth) {
            auto& fs = M.fieldSets[fsRva]; o << "{\"name\":\"" << JsonEsc(fs.name) << "\",\"size\":" << fs.size << ",\"rva\":\"0x" << std::hex << fs.rva << std::dec << "\",\"fields\":[";
            uint32_t off = 0; bool exactOff = true; bool c1 = true;
            for (auto& f : fs.f) { if (f.type == tagdefs::T_TERMINATOR) break; uint32_t sz = 0; bool ok = tagdefs::FieldSize(R, M, f, sz);
                if (!c1) o << ","; c1 = false;
                o << "{\"type\":\"" << JsonEsc(M.typeNames[f.type]) << "\",\"typeId\":" << f.type << ",\"name\":\"" << JsonEsc(f.name) << "\",\"offset\":" << (exactOff ? (long)off : -1L) << ",\"size\":" << (ok ? (long)sz : -1L);
                if (f.type == tagdefs::T_BLOCK) { auto it = M.blocks.find(f.def); if (it != M.blocks.end() && depth < 12) { o << ",\"maxCount\":" << it->second.maxCount << ",\"block\":"; emitFs(it->second.fieldSet, depth + 1); } }
                else if ((f.type == tagdefs::T_STRUCT || f.type == tagdefs::T_ARRAY) && depth < 12) { uint32_t p, d; if (tagdefs::StructFieldSet(R, f, p, d)) { tagdefs::LoadFieldSet(R, M, p); o << ",\"struct\":"; emitFs(p, depth + 1); } }
                else if (f.type >= 10 && f.type <= 15 && f.def) { std::string en; uint32_t cnt, names; if (R.strp(f.def, en) && R.d(f.def + 8, cnt) && R.ptr(f.def + 0x10, names)) { o << ",\"enum\":\"" << JsonEsc(en) << "\",\"values\":[";
                        for (uint32_t k = 0; k < cnt && k < 512; ++k) { std::string v; R.strp(names + 8 * k, v); o << (k ? "," : "") << "\"" << JsonEsc(v) << "\""; } o << "]"; } }
                o << "}"; if (!ok) exactOff = false; else off += sz; }
            o << "]}"; };
        for (auto& g : M.groups) { if (!all && pos.size() > 1 && LowerCopy(pos[1]) != LowerCopy(g.name) && LowerCopy(pos[1]) != LowerCopy(tagdefs::Fourcc(g.tag))) continue;
            if (!g1) o << ","; g1 = false;
            o << "{\"name\":\"" << JsonEsc(g.name) << "\",\"tag\":\"" << JsonEsc(tagdefs::Fourcc(g.tag)) << "\",\"parent\":\"" << (g.parent == 0xFFFFFFFFu ? "" : JsonEsc(tagdefs::Fourcc(g.parent))) << "\",\"version\":" << g.version
              << ",\"maxCount\":" << M.blocks[g.blockDef].maxCount;
            { auto chain = tagdefs::Chain(M, g); uint32_t base = 0; bool okAll = true;
              o << ",\"chain\":["; for (size_t i = 0; i < chain.size(); ++i) o << (i ? "," : "") << "\"" << JsonEsc(chain[i]->name) << "\""; o << "]";
              o << ",\"segments\":[";
              for (size_t i = 0; i < chain.size(); ++i) { const tagdefs::FieldSet& fs = M.fieldSets[tagdefs::OwnFields(R, M, *chain[i])]; uint32_t sz; bool ok = tagdefs::SetSize(R, M, fs, sz);
                  o << (i ? "," : "") << "{\"group\":\"" << JsonEsc(chain[i]->name) << "\",\"base\":" << (okAll ? (long)base : -1L) << ",\"struct\":"; emitFs(fs.rva, 0); o << "}";
                  if (!ok) okAll = false; else base += sz; }
              o << "],\"totalSize\":" << (okAll ? (long)base : -1L);
              o << ",\"block\":"; emitFs(tagdefs::OwnFields(R, M, g), 0); }
            o << "}"; }
        o << "]}\n"; std::cout << o.str(); return 0;
    }

    printf("// tagdefs %s: %zu tag group(s), %zu field set(s) reachable; type table at +0x%X\n", modName.c_str(), M.groups.size(), M.fieldSets.size(), typeTable);
    printf("// field sets re-summed against their own element size: %zu exact, %zu mismatch, %zu with an unsized type\n", exact, mismatch, unknown);
    if (haveTable) { printf("// pointer-type sizes READ from tag_field_definitions at +0x%X (the table the engine's own size function indexes):", sizeTable);
        for (uint32_t t = 0; t < tagdefs::T_COUNT; ++t) if (tagdefs::KnownSize(t) < 0) printf("  %s=%d%s", M.typeNames[t].c_str(), M.solved[t], M.solvedBy[t] ? ("(solver agrees x" + std::to_string(M.solvedBy[t]) + ")").c_str() : "");
        printf("\n"); }
    else { printf("// sizes SOLVED from the field sets (no tag_field_definitions table found):");
        for (uint32_t t = 0; t < tagdefs::T_COUNT; ++t) if (tagdefs::KnownSize(t) < 0) printf("  %s=%d(x%d)", M.typeNames[t].c_str(), M.solved[t], M.solvedBy[t]);
        printf("\n"); }
    for (auto& n : M.notes) printf("// !! %s\n", n.c_str());
    if (!oneSet.empty()) {
        uint32_t r = 0; if (!AnnotParseRva(oneSet, base, r)) { std::cerr << "[ERROR] bad --fieldset address\n"; return 1; }
        if (!tagdefs::LooksLikeFieldSet(R, r)) printf("// +0x%X does not look like a field set (name / fields* / size probe failed); printing anyway\n", r);
        std::set<uint32_t> shown; tagdefs::PrintFieldSet(R, M, tagdefs::LoadFieldSet(R, M, r), 0, shown, 0, stdout); return 0;
    }
    if (sizesOnly) {
        tagdefs::Diag D = tagdefs::Diagnose(R, M);
        if (!D.unsizedByType.empty()) { printf("// unsized fields by type:"); for (auto& kv : D.unsizedByType) printf("  %s x%d", M.typeNames[kv.first].c_str(), kv.second); printf("\n"); }
        for (auto& e : D.unsizedExamples) printf("//   e.g. %s\n", e.c_str());
        for (auto& m : D.mismatches) printf("// MISMATCH %s\n", m.c_str());
        return 0;
    }
    if (pos.size() < 2 && !all) {
        printf("//\n// groups (name  tag  parent  version  max):\n");
        for (auto& g : M.groups) printf("  %-40s '%s'  %-6s v%-4u max %u\n", g.name.c_str(), tagdefs::Fourcc(g.tag).c_str(),
            g.parent == 0xFFFFFFFFu ? "-" : ("'" + tagdefs::Fourcc(g.parent) + "'").c_str(), g.version, M.blocks[g.blockDef].maxCount);
        printf("// tagdefs %s <fourcc|name> prints one group's block tree; --all prints every one; --json for tooling.\n", modName.c_str());
        return 0;
    }
    bool any = false;
    for (auto& g : M.groups) {
        if (!all && LowerCopy(pos[1]) != LowerCopy(g.name) && LowerCopy(pos[1]) != LowerCopy(tagdefs::Fourcc(g.tag))) continue;
        any = true;
        printf("\n// tag_group '%s' %s  parent %s  version %u  (group struct at +0x%X)\n", tagdefs::Fourcc(g.tag).c_str(), g.name.c_str(),
               g.parent == 0xFFFFFFFFu ? "none" : tagdefs::Fourcc(g.parent).c_str(), g.version, g.rva);
        // The tag's layout = own fields of every group on the parent chain, root
        // first. Each segment prints with the running base offset.
        auto chain = tagdefs::Chain(M, g);
        if (chain.size() > 1) { printf("// layout = "); uint32_t tot = 0; bool ok = true;
            for (size_t i = 0; i < chain.size(); ++i) { uint32_t sz = 0; bool s1 = tagdefs::SetSize(R, M, M.fieldSets[tagdefs::OwnFields(R, M, *chain[i])], sz); ok = ok && s1; tot += sz;
                printf("%s%s(%s)", i ? " + " : "", chain[i]->name.c_str(), s1 ? std::to_string(sz).c_str() : "?"); }
            printf(" = %s bytes\n", ok ? std::to_string(tot).c_str() : "?"); }
        std::set<uint32_t> shown; uint32_t base = 0;
        for (const tagdefs::Group* cg : chain) {
            const tagdefs::FieldSet& fs = M.fieldSets[tagdefs::OwnFields(R, M, *cg)];
            if (chain.size() > 1) printf("// ---- %s fields ('%s') from +0x%X ----\n", cg->name.c_str(), tagdefs::Fourcc(cg->tag).c_str(), base);
            if (!fs.fields || fs.f.empty()) { printf("// %s's own fields were NOT found statically (root field set has no list and no inline array follows its block definition)\n", cg->name.c_str()); break; }
            tagdefs::PrintFieldSet(R, M, fs, 0, shown, 0, stdout, base);
            uint32_t sz; if (!tagdefs::SetSize(R, M, fs, sz)) { printf("// (offsets after this segment cannot be computed: a field above is unsized)\n"); break; } base += sz;
        }
    }
    if (!any) { std::cerr << "[ERROR] no tag group named or tagged '" << pos[1] << "'. `tagdefs " << modName << "` lists them.\n"; return 3; }
    return 0;
}


// ---------------------------------------------------------------------------
// builddiff <module> --a <dll> --b <dll> [--port] [--json] [--changed] [--top N]
// Match functions between two builds from their indexes; see BuildDiff.h.
// ---------------------------------------------------------------------------
static bool OpenIndexFor(const std::string& modName, const std::string& dllPath, bincache::View& view, std::string& sha, uint64_t& base) {
    std::string path = WidenUtf8(dllPath); if (!ReadPeImageBase(path, base)) { std::cerr << "[ERROR] can't read " << dllPath << "\n"; return false; }
    sha = annot::Sha256File(path); if (sha.empty()) { std::cerr << "[ERROR] can't hash " << dllPath << "\n"; return false; }
    std::error_code ec; uint64_t sz = (uint64_t)std::filesystem::file_size(std::filesystem::path(path), ec); if (ec) sz = 0;
    if (!view.Open(sha, sz)) {
        fprintf(stderr, "// index for %s: %s -- building (~1s)\n", dllPath.c_str(), view.why.c_str());
        std::vector<std::string> ia = { "rm", "index", modName, "--dll", dllPath };
        std::vector<char*> iv; for (auto& s : ia) iv.push_back(const_cast<char*>(s.c_str()));
        { struct Quiet { int saved; Quiet() { fflush(stdout); saved = dup(1); dup2(2, 1); } ~Quiet() { fflush(stdout); dup2(saved, 1); close(saved); } } q; DllRecordGuard once; RunIndex((int)iv.size(), iv.data()); }
        if (!view.Open(sha, sz)) { std::cerr << "[ERROR] no usable index for " << dllPath << ": " << view.why << "\n"; return false; }
    }
    return true;
}

#include "XMatch.h"       // xdiff: cross-architecture matching from fingerprints
#include "rm_dc_stamp.h"   // RM_DC_STAMP: the decompiler's content hash -- a fingerprint cache key
#ifndef _WIN32
#include <sys/wait.h>
#endif
// Runs cmds in parallel (at most `jobs`), stdout+stderr of each to logs[i]. Exit codes (127 = could not start).
static std::vector<int> XdRunAll(const std::vector<std::vector<std::string>>& cmds, const std::vector<std::string>& logs, int jobs) {
#ifdef _WIN32
    return rmwin::RunAllRedirected(cmds, logs, jobs);
#else
    std::vector<int> rc(cmds.size(), -1); std::map<pid_t, size_t> live; size_t next = 0;
    fflush(stdout); fflush(stderr);
    while (next < cmds.size() || !live.empty()) {
        while (next < cmds.size() && (int)live.size() < jobs) {
            pid_t p = fork();
            if (p == 0) {
                int fd = open(logs[next].c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
                if (fd >= 0) { dup2(fd, 2); dup2(fd, 1); close(fd); }
                std::vector<char*> av; for (auto& a : cmds[next]) av.push_back(const_cast<char*>(a.c_str())); av.push_back(nullptr);
                execvp(av[0], av.data()); _exit(127);
            }
            if (p > 0) live[p] = next; else rc[next] = 127;
            ++next;
        }
        int st = 0; pid_t p = wait(&st);
        if (p < 0) break;
        auto it = live.find(p);
        if (it != live.end()) { rc[it->second] = WIFEXITED(st) ? WEXITSTATUS(st) : 128; live.erase(it); }
    }
    return rc;
#endif
}

// One `fingerprint` JSON line -> xmatch::Fp (false for an error line or a line that is not a fingerprint).
static bool XdParseFpLine(const std::string& line, xmatch::Fp& f) {
    rmjson::Value v; std::string err;
    if (line.empty() || !rmjson::Parse(line, v, err) || v["err"].isStr() || !v.has("blocks")) return false;
    auto nums = [](const rmjson::Value& a, std::vector<int64_t>& o) { for (size_t i = 0; i < a.size(); ++i) o.push_back((int64_t)a[i].num()); };
    auto strs = [](const rmjson::Value& a, std::vector<std::string>& o) { for (size_t i = 0; i < a.size(); ++i) o.push_back(a[i].str()); };
    f = xmatch::Fp{};
    f.rva = (uint32_t)v["rva"].num(); f.blocks = (int)v["blocks"].num(); f.br = (int)v["br"].num(); f.back = (int)v["back"].num();
    f.params = (int)v["params"].num(); f.stores = (int)v["stores"].num();
    std::vector<int64_t> c, calls, vs; std::vector<std::string> ro, s, sw;
    nums(v["c"], c); nums(v["calls"], calls); nums(v["vs"], vs); strs(v["ro"], ro); strs(v["s"], s); strs(v["sw"], sw);
    for (int64_t x : calls) f.calls.push_back((uint32_t)x);
    xmatch::AddTokens(f, s, c, ro, sw, vs);
    return true;
}
// Where one build's fingerprints are cached.
static std::string XdFpFile(const std::string& sha) { return bincache::CacheRoot() + "/" + sha.substr(0, 16) + "/fp-" + std::string(RM_DC_STAMP) + ".jsonl"; }

// One build's fingerprints: <cache>/<sha16>/fp-<dc stamp>.jsonl, made once (N worker processes) and reused.
static bool XdFingerprints(const std::string& modName, const std::string& pe, const std::string& sha, const bincache::View& view,
                           int jobs, std::vector<xmatch::Fp>& out) {
    std::string dir = bincache::CacheRoot() + "/" + sha.substr(0, 16);
    std::error_code ec; std::filesystem::create_directories(dir, ec);
    std::string file = XdFpFile(sha);
    if (!std::filesystem::exists(file)) {
        std::vector<uint32_t> rvas;
        for (uint32_t i = 0; i < view.hdr->fnCount; ++i) if (!(view.fns[i].flags & bincache::FF_THUNK)) rvas.push_back(view.fns[i].begin);
        std::string list = dir + "/fp-list.txt";
        { std::ofstream l(list); for (uint32_t r : rvas) { char b[16]; snprintf(b, sizeof b, "0x%X\n", r); l << b; } }
        std::string self = hybridverb::SelfExePath();
        if (self.empty()) { std::cerr << "[ERROR] xdiff: cannot find this program's own path\n"; return false; }
        fprintf(stderr, "// xdiff: fingerprinting %s: %zu function(s) in %d process(es) -- once per build (cached in %s)\n", pe.c_str(), rvas.size(), jobs, dir.c_str());
        std::vector<std::vector<std::string>> cmds; std::vector<std::string> logs, parts;
        for (int i = 0; i < jobs; ++i) {
            parts.push_back(dir + "/fp-part" + std::to_string(i) + ".jsonl"); logs.push_back(dir + "/fp-part" + std::to_string(i) + ".log");
            cmds.push_back({ self, "fingerprint", modName, "--dll", pe, "--list", list, "--out", parts.back(), "--shard", std::to_string(i) + "/" + std::to_string(jobs) });
        }
        auto t0 = std::chrono::steady_clock::now();
        std::vector<int> rc = XdRunAll(cmds, logs, jobs);
        for (int i = 0; i < jobs; ++i) if (rc[i] != 0) { std::cerr << "[ERROR] xdiff: fingerprint worker " << i << " failed (exit " << rc[i] << "); see " << logs[i] << "\n"; return false; }
        std::string tmp = file + ".tmp";
        { std::ofstream o(tmp, std::ios::binary); for (auto& p : parts) { std::ifstream in(p, std::ios::binary); o << in.rdbuf(); } }
        (std::filesystem::rename)(tmp, file, ec);   // (parenthesised: the Windows shim defines a rename(a, b) macro)
        if (ec) { std::cerr << "[ERROR] xdiff: cannot write " << file << "\n"; return false; }
        for (int i = 0; i < jobs; ++i) { std::filesystem::remove(parts[i], ec); std::filesystem::remove(logs[i], ec); }
        std::filesystem::remove(list, ec);
        fprintf(stderr, "// xdiff: fingerprinted in %.0f s\n", std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
    }
    std::ifstream in(file);
    std::string line; xmatch::Fp f;
    while (std::getline(in, line)) if (XdParseFpLine(line, f)) out.push_back(std::move(f));
    return !out.empty();
}

// `xdiff <module> --a <old> --b <new> [--json] [--jobs N]`: match functions across architectures (an Xbox 360 .xex
// against an x64 build, or any two builds) from IR fingerprints (src/XMatch.h). --json is builddiff's shape.
static int RunXDiff(int argc, char** argv) {
    std::string dllA, dllB; std::vector<std::string> pos; bool json = false;
    int jobs = (int)std::max(1u, std::min(8u, std::thread::hardware_concurrency() / 2));
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--a" && i + 1 < argc) dllA = argv[++i]; else if (a == "--b" && i + 1 < argc) dllB = argv[++i];
        else if (a == "--json") json = true; else if (a == "--jobs" && i + 1 < argc) jobs = std::max(1, atoi(argv[++i]));
        else pos.push_back(a); }
    if (pos.empty() || dllA.empty() || dllB.empty()) { std::cerr << "usage: reverseme xdiff <module> --a <old build> --b <new build> [--json] [--jobs N]\n"; return rmhelp::UsageHint("xdiff"); }
    std::string modName = ResolveModuleName(TrimCopy(pos[0]));
    auto side = [&](const std::string& in, std::string& pe, bincache::View& view, std::string& sha, uint64_t& base) {
        pe = in;
        std::error_code fe;
        if (!std::filesystem::exists(std::filesystem::path(in), fe)) {
            // a module NAME (the xex front end rewrites a .xex path argument to its registered name)
            std::string xp, p2; uint64_t b2 = 0;
            if (xexcache::ResolveModule(in, p2, xp) && !p2.empty()) pe = p2;
            else if (FindModulePath(ResolveModuleName(in), p2, b2)) pe = WideToUtf8(p2);
            else { std::cerr << "[ERROR] xdiff: no file or module " << in << "\n"; return false; }
        } else if (xexcache::IsXexFile(in)) { std::string err; if (!xexcache::Materialize(in, pe, err)) { std::cerr << "[ERROR] xdiff: " << in << ": " << err << "\n"; return false; } }
        std::string nm = std::filesystem::path(in).filename().string();
        return OpenIndexFor(nm, pe, view, sha, base);
    };
    bincache::View vA, vB; std::string peA, peB, shaA, shaB; uint64_t baseA = 0, baseB = 0;
    if (!side(dllA, peA, vA, shaA, baseA) || !side(dllB, peB, vB, shaB, baseB)) return 2;
    std::vector<xmatch::Fp> A, B;
    if (!XdFingerprints(std::filesystem::path(dllA).filename().string(), peA, shaA, vA, jobs, A) ||
        !XdFingerprints(std::filesystem::path(dllB).filename().string(), peB, shaB, vB, jobs, B)) return 2;
    xmatch::Matcher M;
    std::vector<xmatch::Match> R = M.Run(A, B);
    size_t nA = 0, nP = 0; for (auto& m : R) (m.tier == 'A' ? nA : nP)++;
    std::unordered_map<uint32_t, uint32_t> insA, insB;
    for (uint32_t i = 0; i < vA.hdr->fnCount; ++i) insA[vA.fns[i].begin] = vA.fns[i].insns;
    for (uint32_t i = 0; i < vB.hdr->fnCount; ++i) insB[vB.fns[i].begin] = vB.fns[i].insns;
    if (json) {
        printf("{\"module\":\"%s\",\"a\":\"%s\",\"b\":\"%s\",\"fnA\":%zu,\"fnB\":%zu,\"matched\":%zu,\"tierA\":%zu,\"tierP\":%zu,\"matches\":[",
               modName.c_str(), shaA.substr(0, 16).c_str(), shaB.substr(0, 16).c_str(), A.size(), B.size(), R.size(), nA, nP);
        for (size_t i = 0; i < R.size(); ++i)
            printf("%s{\"a\":\"0x%X\",\"b\":\"0x%X\",\"tier\":\"%c\",\"score\":%.3f,\"changed\":false,\"suspect\":false,\"insnsA\":%u,\"insnsB\":%u}",
                   i ? "," : "", R[i].a, R[i].b, R[i].tier, R[i].score, insA[R[i].a], insB[R[i].b]);
        printf("]}\n");
    } else {
        printf("// xdiff %s: A=%s... (%zu fns)  B=%s... (%zu fns)\n", modName.c_str(), shaA.substr(0, 16).c_str(), A.size(), shaB.substr(0, 16).c_str(), B.size());
        printf("// matched %zu: anchors %zu (rare shared features), aligned %zu (call order)\n", R.size(), nA, nP);
    }
    return 0;
}

static int RunBuildDiff(int argc, char** argv) {
    std::string dllA, dllB; std::vector<std::string> pos; bool json = false, port = false, showChanged = false, noNames = false; int top = 40;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--a" && i + 1 < argc) dllA = argv[++i]; else if (a == "--b" && i + 1 < argc) dllB = argv[++i];
        else if (a == "--port") port = true; else if (a == "--json") json = true; else if (a == "--changed") showChanged = true; else if (a == "--no-names") noNames = true;
        else if (a == "--top" && i + 1 < argc) top = atoi(argv[++i]); else pos.push_back(a); }
    if (pos.empty() || dllA.empty() || dllB.empty()) { std::cerr << "usage: reverseme builddiff <module> --a <old.dll> --b <new.dll> [--port] [--changed] [--json]\n"; return rmhelp::UsageHint("builddiff"); }
    std::string modName = ResolveModuleName(TrimCopy(pos[0]));
    bincache::View vA, vB; std::string shaA, shaB; uint64_t baseA = 0, baseB = 0;
    if (!OpenIndexFor(modName, dllA, vA, shaA, baseA) || !OpenIndexFor(modName, dllB, vB, shaB, baseB)) return 2;
    bdiff::Build A, B; A.Load(vA); B.Load(vB);
    std::map<uint32_t, std::string> namesA, namesB; LoadProjectLabels(modName, WidenUtf8(dllA), baseA, namesA); LoadProjectLabels(modName, WidenUtf8(dllB), baseB, namesB);
    bdiff::Result R = bdiff::Diff(A, B, noNames ? nullptr : &namesA, noNames ? nullptr : &namesB);
    auto nm = [&](uint32_t r) { auto it = namesA.find(r); if (it != namesA.end() && !it->second.empty()) return it->second; char b[24]; snprintf(b, 24, "sub_%llX", (unsigned long long)(baseA + r)); return std::string(b); };

    if (json) {
        std::cout << "{\"module\":\"" << JsonEsc(modName) << "\",\"a\":\"" << shaA.substr(0, 16) << "\",\"b\":\"" << shaB.substr(0, 16)
                  << "\",\"fnA\":" << A.fns.size() << ",\"fnB\":" << B.fns.size() << ",\"matched\":" << R.matches.size()
                  << ",\"tierN\":" << R.tierN << ",\"tierS\":" << R.tierS << ",\"tierH\":" << R.tierH << ",\"tierP\":" << R.tierP << ",\"tierT\":" << R.tierT << ",\"tierC\":" << R.tierC << ",\"changed\":" << R.changed << ",\"suspect\":" << R.suspect
                  << ",\"onlyA\":" << R.onlyA.size() << ",\"onlyB\":" << R.onlyB.size() << ",\"matches\":[";
        for (size_t i = 0; i < R.matches.size(); ++i) { auto& m = R.matches[i]; char a[16], b[16]; snprintf(a, 16, "0x%X", A.fns[m.a].rva); snprintf(b, 16, "0x%X", B.fns[m.b].rva);
            std::cout << (i ? "," : "") << "{\"a\":\"" << a << "\",\"b\":\"" << b << "\",\"tier\":\"" << m.tier << "\",\"changed\":" << (m.changed ? "true" : "false") << ",\"suspect\":" << (m.suspect ? "true" : "false") << ",\"insnsA\":" << A.fns[m.a].insns << ",\"insnsB\":" << B.fns[m.b].insns << "}"; }
        std::cout << "]}\n"; return 0;
    }
    printf("// builddiff %s: A=%s… (%zu fns)  B=%s… (%zu fns)\n", modName.c_str(), shaA.substr(0, 16).c_str(), A.fns.size(), shaB.substr(0, 16).c_str(), B.fns.size());
    printf("// matched %zu (%.1f%% of A): names %zu, strings %zu, structure %zu, propagated %zu, callee-tuple %zu, thunks %zu; %zu CHANGED structurally, %zu SUSPECT (body size differs >2x)\n",
           R.matches.size(), 100.0 * R.matches.size() / (A.fns.size() ? A.fns.size() : 1), R.tierN, R.tierS, R.tierH, R.tierP, R.tierC, R.tierT, R.changed, R.suspect);
    printf("// only in A (removed or unmatched): %zu   only in B (added or unmatched): %zu\n", R.onlyA.size(), R.onlyB.size());
    if (showChanged) { printf("// CHANGED functions (A -> B), largest first:\n"); std::vector<const bdiff::Match*> ch; for (auto& m : R.matches) if (m.changed) ch.push_back(&m);
        std::sort(ch.begin(), ch.end(), [&](const bdiff::Match* x, const bdiff::Match* y) { return A.fns[x->a].size > A.fns[y->a].size; });
        for (size_t i = 0; i < ch.size() && (int)i < top; ++i) { auto& m = *ch[i]; const auto& fa = A.fns[m.a]; const auto& fb = B.fns[m.b];
            printf("  %s+0x%-8X -> +0x%-8X %-40s insns %u->%u  calls %u->%u  disps %zu->%zu  [tier %c]\n", modName.c_str(), fa.rva, fb.rva, nm(fa.rva).c_str(), fa.insns, fb.insns, fa.nCalls, fb.nCalls, fa.disps.size(), fb.disps.size(), m.tier); } }
    if (!port) { printf("// --port copies A's annotation records (names, tags, notes) onto their matches in B's store (by=builddiff).\n"); return 0; }
    auto recA = annot::Load(shaA); auto recB = annot::Load(shaB); int ported = 0, kept = 0, unmatched = 0;
    std::unordered_map<uint32_t, const bdiff::Match*> byA; for (auto& m : R.matches) byA[A.fns[m.a].rva] = &m;
    for (auto& kv : recA) {
        auto it = byA.find(kv.first); if (it == byA.end()) { ++unmatched; continue; }
        uint32_t rvaB = B.fns[it->second->b].rva; annot::Record r = kv.second; auto ex = recB.find(rvaB);
        if (ex != recB.end() && !ex->second.name.empty() && ex->second.by != "builddiff" && ex->second.by.compare(0, 4, "sig:") != 0) { ++kept; continue; }   // B already has its own verdict
        r.rva = rvaB; r.module = modName; r.by = "builddiff";
        char eb[200]; snprintf(eb, sizeof eb, "ported from build %s… (+0x%X) by builddiff tier %c%s", shaA.substr(0, 16).c_str(), kv.first, it->second->tier, it->second->changed ? ", function CHANGED between builds" : "");
        r.evidence = r.evidence.empty() ? eb : r.evidence + "  ||  " + eb;
        if (it->second->suspect) { ++kept; continue; }                                // a match this shaky is not a fact worth carrying
        if (it->second->changed && r.confidence == "high") r.confidence = "med";   // the code moved under the claim
        r.ts = annot::NowStamp(); std::string werr; if (!annot::Append(shaB, r, werr)) { std::cerr << "[ERROR] " << werr << "\n"; return 2; } ++ported;
    }
    printf("// ported %d record(s) into build %s… (%d left alone: B already had a verdict; %d had no match)\n", ported, shaB.substr(0, 16).c_str(), kept, unmatched);
    return 0;
}

#include "DevirtVerb.h"   // `devirt`: virtual-call resolution table (docs/release/DEVIRT.md)
#include "InlinesVerb.h"   // `inlines`: inlined bodies (docs/DECOMPILER.md)
#include "SigsVerb.h"   // `sigs`: library function signatures (docs/SIGS.md)
#include "GoVerb.h"     // `go`: Go binaries -- names from the runtime's pclntab (docs/release/GO.md)
#include "EmulateVerb.h"   // `emulate`: run one function's original bytes under Unicorn (dc/Sem.h)
#include "SweepVerb.h"     // `probe`: automatic input exploration and fault discovery (dc/Sweep.h, docs/PROBE.md)
#include "CommentsVerb.h"  // `comment` / `comments`: comments on any address
#include "PatchVerb.h"     // `patch` / `patches`: recorded byte patches, written to a copy by `patch apply`
#include "crypto/CryptoVerb.h"   // `crypto`: crypto / hash constants and the functions that use them
#include "TeamVerb.h"      // `team`: share the store through a self-hosted team-server (src/team)
#include "PoolVerb.h"   // `pool`: shared names across builds and people (docs/release/POOL.md); --team uses TeamVerb
#include "ai/AiVerb.h"   // `ai`: explain / name / chat with your own model key or a local model
#include "ClassifierVerb.h"   // `classifier`: which model answers ask / locate / classify (Classifier.h)
namespace rmteam { int ServerMain(int argc, char** argv); }
#include "NumFmtVerb.h"    // `numfmt` / `numfmts`: how a number is shown at an instruction
#include "rpc/Run.h"      // `rpc`: RPC / ALPC / COM-RPC interface recovery (docs/RPC.md)
#include "winapp/Run.h"   // `inventory`, `reg`, `winmd`, `com`, `appx`, `token` (docs/WINAPP.md)
#include "hermes/Run.h"   // `hermes`: Hermes bytecode bundles (docs/HERMES.md)
namespace lua { int RunLua(int argc, char** argv); }   // `lua`: compiled Lua bytecode (src/lua/LuaDis.cpp)
namespace wasmv { int RunWasm(int argc, char** argv); } // `wasm`: WebAssembly modules (src/wasm/WasmDis.cpp)
// ARM and Mach-O use the same profile and result formats as the PE tools.
namespace armpe {
std::string ProfilePath(const std::string& module) {
    for (const auto& file : ProfileDllPaths()) {
        if (LowerCopy(file.substr(file.find_last_of("/\\") + 1)) == LowerCopy(module))
            return file;
    }
    return {};
}

}
namespace armpe { int Dispatch(const std::string& cmd, int argc, char** argv); }
namespace elfv { int RunElf(int argc, char** argv); }
namespace liveserver {
int Run(int argc, char** argv);   // `live-server`: reverseme-live's engine (src/live/Server.cpp)
using DecompFn = std::function<bool(const std::string& module, const std::string& path, uint32_t rva, std::string& json, std::string& err)>;
void SetDecompiler(DecompFn f);
}
#include "live/StoreHook.h"

// reverseme-live's decompiler view: the function around `rva` of a module file, as `func --linemap` prints it (names from
// the store, the line map with the sub-line spans). json: "\"rva\":..,\"name\":..,\"image_base\":..,\"jsonl\":\"...\"".
// reverseme-live's labels / comments / bookmarks: the same store `tag --name`, `comment` and the static GUI use.
// The live server calls these from several threads (its own, the debugger's, the decompile worker): the names cache
// (rmnames) and the store files are shared, so one at a time. The decompiler itself runs outside the lock.
static std::recursive_mutex g_liveMu;
static bool LiveStoreLoad(const std::string& modName, const std::string& path, bool light, liveserver::StoreData& out, std::string& err) {
    std::lock_guard<std::recursive_mutex> lk(g_liveMu);
    uint64_t base = 0;
    if (!ReadPeImageBase(path, base)) { err = "not a PE file: " + path; return false; }
    out.sha = annot::Sha256File(path);
    if (out.sha.empty()) { err = "cannot hash " + path; return false; }
    auto recs = annot::Load(out.sha);
    if (light) { for (auto& [r, rec] : recs) if (!rec.name.empty()) out.names[r] = rec.name; }
    else { rmnames::Invalidate(); out.names = rmnames::For(modName, path, base).asMap(); }
    for (auto& [r, rec] : recs) if (rec.hasTag("bookmark")) out.marks.insert(r);
    for (auto& [r, c] : cmtverb::LoadUser(out.sha)) out.comments[r] = c.text;
    for (auto& [r, c] : cmtverb::LoadImported(out.sha)) if (!out.comments.count(r)) out.comments[r] = c.text;
    return true;
}
static bool LiveStoreSet(const std::string& modName, const std::string& path, uint32_t rva, const std::string& kind, const std::string& text0, std::string& err) {
    std::lock_guard<std::recursive_mutex> lk(g_liveMu);
    std::string sha = annot::Sha256File(path);
    if (sha.empty()) { err = "cannot hash " + path; return false; }
    std::string text = TrimCopy(text0);
    if (kind == "comment") {
        char b[32]; snprintf(b, sizeof b, "0x%X", rva);
        std::string line = std::string("{\"rva\":\"") + b + "\",\"text\":\"" + JsonEsc(text) + "\",\"by\":\"user\",\"ts\":\"" + annot::NowStamp() + "\"}\n";
        annot::EnsureDir(annot::StoreRoot() + "/comments");
        std::ofstream f(cmtverb::StorePath(sha), std::ios::app | std::ios::binary);
        f.write(line.data(), (std::streamsize)line.size());
        if (!f) { err = "cannot write " + cmtverb::StorePath(sha); return false; }
        return true;
    }
    auto recs = annot::Load(sha);
    annot::Record r; auto it = recs.find(rva); if (it != recs.end()) r = it->second;
    r.rva = rva; r.module = modName;
    if (kind == "label") {
        if (!text.empty() && text.find_first_of(" \t\r\n") != std::string::npos) { err = "a label is one word (no spaces)"; return false; }
        if (text != r.name) { std::string prior = r.name; r.name = text; r.confidence = text.empty() ? "" : "med"; r.evidence = text.empty() ? "" : prior.empty() ? "named in reverseme-live" : "renamed from '" + prior + "' in reverseme-live"; }
    } else if (kind == "bookmark") {
        r.tags.erase(std::remove(r.tags.begin(), r.tags.end(), std::string("bookmark")), r.tags.end());
        if (!text.empty()) { r.tags.push_back("bookmark"); std::sort(r.tags.begin(), r.tags.end()); }
    } else { err = "unknown kind " + kind; return false; }
    r.by = "user"; r.ts = annot::NowStamp();
    if (!annot::Append(sha, r, err)) return false;
    rmnames::Invalidate();   // the C view's next decompile names it
    return true;
}

// reverseme-live's breakpoints per module file: <annotations>/live/<sha16>.breakpoints.json
static std::string LiveSessionPath(const std::string& path) {
    std::string sha = annot::Sha256File(path);
    return sha.empty() ? std::string() : annot::StoreRoot() + "/live/" + sha.substr(0, 16) + ".breakpoints.json";
}
static std::string LiveSessionLoad(const std::string&, const std::string& path) {
    std::lock_guard<std::recursive_mutex> lk(g_liveMu);
    std::string f = LiveSessionPath(path); if (f.empty()) return "";
    std::ifstream in(f, std::ios::binary); return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}
static bool LiveSessionSave(const std::string&, const std::string& path, const std::string& json) {
    std::lock_guard<std::recursive_mutex> lk(g_liveMu);
    std::string f = LiveSessionPath(path); if (f.empty()) return false;
    annot::EnsureDir(annot::StoreRoot() + "/live");
    std::string tmp = f + ".tmp";
    { std::ofstream o(tmp, std::ios::binary | std::ios::trunc); o << json; if (!o) return false; }
    return std::rename(tmp.c_str(), f.c_str()) == 0;
}

static bool LiveDecompile(const std::string& modName, const std::string& path, uint32_t rva, std::string& json, std::string& err) {
    bincache::View v; std::string sha; uint64_t base = 0;
    if (!OpenIndexFor(modName, path, v, sha, base)) { err = "cannot index " + path; return false; }
    uint32_t start = 0; bool found = false;
    for (uint32_t i = 0; i < v.hdr->fnCount; ++i) if (v.fns[i].begin <= rva && rva < v.fns[i].end) { if (!found || v.fns[i].begin > start) start = v.fns[i].begin; found = true; }
    if (!found) { char b[64]; snprintf(b, sizeof b, "no function contains +0x%X", rva); err = b; return false; }
    // the names as a copy (another thread may refresh the names cache while this decompiles)
    std::map<uint32_t, std::string> names; std::string display;
    { std::lock_guard<std::recursive_mutex> lk(g_liveMu); const rmnames::Provider& P = rmnames::For(modName, path, base); names = P.asMap(); display = P.display(start); }
    dcbridge::NameFn fnName = [&names](uint32_t r) { auto it = names.find(r); return it == names.end() ? std::string() : it->second; };
    // Shared decompile cache (D2): the live debugger is a separate program, but it reads/writes the SAME
    // bucket the static GUI uses (keyed by the exe's PeId + the emitter format-version/stamp + the
    // names StoreStamp). Live needs text PLUS a line map, which a plain `.txt` entry can't hold, so it
    // caches that artifact (the `--linemap` jsonl) under the `_lm` side variant. Repeat opens of the
    // same function are then instant instead of re-decompiling on every reopen, and the entry invalidates
    // automatically when the emitter changes or names are ported (same guards as the static cache).
    std::string cachePeId = DecompCache::PeId(path);
    std::string jl;
    if (!DecompCache::GetSide(cachePeId, start, "lm", jl)) {
        std::string out; dc::LineMap lm;
        if (!dcbridge::DecompileLineMap(path, start, fnName, fnName, out, err, lm)) return false;
        if (!out.empty() && out.back() != '\n') out += "\n";
        jl = dcbridge::LineMapJsonl(path, modName, start, out, 0, lm);
        DecompCache::PutSide(cachePeId, start, "lm", jl);
    }
    char b[160]; snprintf(b, sizeof b, "\"rva\":\"0x%X\",\"image_base\":\"0x%llX\",\"name\":\"", start, (unsigned long long)base);
    json = std::string(b) + JsonEsc(display) + "\",\"jsonl\":\"" + JsonEsc(jl) + "\"";
    return true;
}   // `elf`: ELF reader + ARM/MIPS disasm (src/elf/ElfDis.cpp)
namespace rmpdb { int RunPdb(int argc, char** argv); }  // `pdb`: Microsoft PDB reader (src/pdb/PdbNative.cpp)
#include "SymbolizeVerb.h"   // `symbolize` (PE+PDB addr2line with inline frames), `symstore` (keep old builds)
#include "driver/Run.h"   // `driver`: kernel-mode driver analysis (docs/DRIVER.md)
#include "etw/Run.h"   // `etw`: ETW provider manifests and TraceLogging (docs/ETW.md)
#include "sdk/Run.h"   // `sdk`: embedded third-party SDK detection / naming / extraction (docs/SDK.md)
static bool SdkSelect(const std::string& mod, bool dropUnknown, std::string& residualFile, std::string& libsFile, std::string& err, const std::string& game) { return sdkverb::SelectionFiles(mod, dropUnknown, residualFile, libsFile, err, game); }
#include "ppc/PpcCli.h"   // Xbox 360 (PowerPC) modules: separate decoder / analysis stack (docs/PPC.md)
#include "ResourcesVerb.h"   // `resources`: PE resource directory (docs/RESOURCES.md)
#include "triage/TriageVerb.h"   // `triage`: hashes, entropy, signature, packer id, overlay, anomalies
#include "yarascan/YaraVerb.h"   // `yara`: scan with YARA rules (third_party/yara) and generate rules

#ifdef REVERSEME_HAVE_NATIVE
// Native replacements for the Windows build's Ghidra-bridge verbs
// (xref/entry/xrefdata/exports/findstr/funcs/label). See NativeBridge.h.
#include "NativeBridge.h"
#include "TableVerb.h"      // table: decode a run of function pointers in data
#include "ClassModel.h"     // classes / class: the RTTI class model (R9)
#include "types/CliHook.h"   // types: the whole-program type DB (src/types, docs/TYPES.md)
#include "cls/VerbEntry.h"   // class association layer: classes --members, class --methods/define/assign/infer/... (docs/CLASSES.md)
#include "templ/TemplVerb.h" // templates: template families, clusters, name transfer (src/templ, docs/NAMES.md)
#include "sql/SqlDb.h"       // db / sql: the analysis as a read-only SQLite database (docs/SQL.md)
namespace armpe {
std::string IndexPath(const std::string& path) {
    auto sha = annot::Sha256File(path);
    if (sha.empty()) return {};
    return bincache::CacheRoot() + "/arm-v1-" + sha + ".sqlite";
}

int Query(rmsql::Db& db, uint64_t base, const std::string& query, bool json, bool csv, bool raw, long limit) {
    std::string err;
    if (!db.exec("PRAGMA query_only=ON", err)) {
        std::cerr << "[ERROR] sql: " << err << "\n";
        return 1;
    }
    sqlite3_create_function(db.get(), "tohex", 1, SQLITE_UTF8 | SQLITE_DETERMINISTIC, nullptr, sqlq::FnToHex, nullptr, nullptr);
    sqlite3_create_function(db.get(), "fromhex", 1, SQLITE_UTF8 | SQLITE_DETERMINISTIC, nullptr, sqlq::FnFromHex, nullptr, nullptr);
    sqlite3_create_function(db.get(), "rva", 1, SQLITE_UTF8 | SQLITE_DETERMINISTIC, &base, sqlq::FnRva, nullptr, nullptr);
    sqlite3_set_authorizer(db.get(), [](void*, int op, const char* key, const char*, const char*, const char*) {
        if (op == SQLITE_READ || op == SQLITE_SELECT || op == SQLITE_FUNCTION || op == SQLITE_RECURSIVE ||
            (op == SQLITE_PRAGMA && key && !sqlite3_stricmp(key, "table_info"))) return SQLITE_OK;
        return SQLITE_DENY;
    }, nullptr);
    sqlq::OutOpts opts{json ? sqlq::Fmt::Json : csv ? sqlq::Fmt::Csv : sqlq::Fmt::Table, limit, raw};
    std::vector<std::string> results;
    if (!sqlq::RunScript(db, query, opts, results, err)) {
        std::cerr << "[ERROR] sql: " << err << "\n";
        return 1;
    }
    if (json) {
        if (results.size() != 1) printf("[");
        for (size_t i = 0; i < results.size(); ++i) printf("%s%s", i ? "," : "", results[i].c_str());
        puts(results.size() == 1 ? "" : "]");
    }
    return 0;
}
}
#include "code/CodeCmds3.h"   // code: full-text / symbol search over source and decompiled functions (docs/release/SQL.md)
#include "ask/AskMain.h"      // ask <module> "<question>": a question about many functions through the classifier (docs/release/ASK.md)
#include "Locate3.h"         // locate <module> "<question>": a classifier-guided backtracking call-graph crawl (reuses ask's plumbing)
#include "GlobalExplain.h"   // explain <data address>, fieldio --via <global>
#include "instr/CliHook.h"   // instrument / trace: scripted live instrumentation (docs/INSTRUMENT.md)
#endif

// A name on several addresses (Names.h throws AmbiguousName): every match with its size,
// where the name came from, and what the function does, so the caller can pick by address.
static void PrintAmbiguousName(const rmnames::AmbiguousName& a) {
    const rmnames::Provider& P = *a.p;
    bincache::View view; bool idx = false;
    if (!P.sha.empty()) { std::error_code ec; uint64_t sz = (uint64_t)std::filesystem::file_size(std::filesystem::path(P.path), ec);
                          idx = !ec && view.Open(P.sha, sz); }
    fprintf(stderr, "[ERROR] the name '%s' is on %zu addresses in %s -- refusing to guess. Pass the address of the one you mean:\n",
            a.name.c_str(), a.rvas.size(), P.module.c_str());
    auto nameOf = [&](uint32_t r) { return P.display(r); };
    for (uint32_t r : a.rvas) {
        const rmnames::Entry* e = P.find(r);
        std::string src = e ? std::string(rmnames::SrcName(e->src)) + (e->by.empty() ? "" : ":" + e->by) : "?";
        auto ss = P.sharedStubs.find(r);
        if (ss != P.sharedStubs.end()) src += " (shared stub, " + std::to_string(ss->second) + " names)";
        else if (e && rmnames::Lower(e->name) != rmnames::Lower(a.name)) src += " (shown as " + P.display(r) + ")";
        const bincache::FnEntry* fe = idx ? view.find(r) : nullptr;
        char sz[24]; if (fe) snprintf(sz, sizeof sz, "%u b", fe->size); else snprintf(sz, sizeof sz, "? b");
        fprintf(stderr, "  0x%llX  %s+0x%-8X %8s  %-28s  %s\n", (unsigned long long)(P.base + r), P.module.c_str(), r, sz, src.c_str(),
                idx ? fngist::Gist(view, r, nameOf).c_str() : "(no index yet: `reverseme index` adds sizes and hints)");
    }
    fprintf(stderr, "  `names %s audit` lists every duplicated name; rename one with `label`.\n", P.module.c_str());
}

// `callargs <module> <callee>`: classify each argument at every call site of <callee> (abstract values
// over the dc IR; CallArgs.h). Phase-1 of the symbolic-execution work -- answers "which memset/memcpy
// calls take a NON-constant length" (a variable-length write) with provenance, not just a yes/no.
#include "CallArgs.h"
// `fingerprint <module> --list <rvas.txt> [--out f.jsonl] [--shard I/N]`: architecture-neutral IR features per function
// (dcbridge::Fingerprint) as JSON lines, for cross-architecture matching (tools/xmatch). x64 and Xbox 360 PPC alike.
static int RunFingerprint(int argc, char** argv) {
    std::vector<std::string> pos; std::string listFile, outFile, dllOverride; int shardI = 0, shardN = 1;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--list" && i + 1 < argc) listFile = argv[++i];
        else if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i];
        else if (a == "--out" && i + 1 < argc) outFile = argv[++i];
        else if (a == "--shard" && i + 1 < argc) { if (sscanf(argv[++i], "%d/%d", &shardI, &shardN) != 2 || shardN < 1 || shardI < 0 || shardI >= shardN) { std::cerr << "[ERROR] --shard I/N\n"; return 1; } }
        else pos.push_back(a); }
    if (pos.empty() || (listFile.empty() && pos.size() < 2)) { std::cerr << "usage: reverseme fingerprint <module> (--list <rvas.txt> | <fn>...) [--out f.jsonl] [--shard I/N]\n"; return rmhelp::UsageHint("fingerprint"); }
    std::string moduleName = ResolveModuleName(pos[0]);
    std::string path; uint64_t base = 0;
    if (!dllOverride.empty()) { path = WidenUtf8(dllOverride); if (!ReadPeImageBase(path, base)) { std::cerr << "[ERROR] can't read --dll path\n"; return 2; } }
    else if (!FindModulePath(moduleName, path, base)) { std::cerr << "[ERROR] couldn't find " << moduleName << " on disk. Pass --dll <path>.\n"; return 2; }
    std::string pe = WideToUtf8(path);
    std::vector<uint32_t> rvas;
    if (!listFile.empty()) {
        std::ifstream f(listFile);
        if (!f) { std::cerr << "[ERROR] can't read " << listFile << "\n"; return 2; }
        std::string l;
        while (std::getline(f, l)) { l = TrimCopy(l); if (l.empty() || l[0] == '#') continue; uint32_t r = 0; if (ResolveFnArg(moduleName, path, base, l, r)) rvas.push_back(r); }
    } else for (size_t i = 1; i < pos.size(); ++i) { uint32_t r = 0; if (ResolveFnArg(moduleName, path, base, pos[i], r)) rvas.push_back(r); }
    std::ofstream of; std::ostream* out = &std::cout;
    if (!outFile.empty()) { of.open(outFile); if (!of) { std::cerr << "[ERROR] can't write " << outFile << "\n"; return 2; } out = &of; }
    size_t done = 0, failed = 0, mine = 0;
    for (size_t i = 0; i < rvas.size(); ++i) {
        if ((int)(i % shardN) != shardI) continue;
        ++mine;
        std::string line, err;
        if (dcbridge::Fingerprint(pe, rvas[i], line, err)) { *out << line << "\n"; ++done; }
        else { *out << "{\"rva\":" << rvas[i] << ",\"err\":\"" << (err.empty() ? "failed" : "analyze failed") << "\"}\n"; ++failed; }
        if (mine % 2000 == 0) { out->flush(); std::cerr << "[fingerprint] " << mine << " / ~" << rvas.size() / shardN << " (" << failed << " failed)\n"; }
    }
    std::cerr << "[fingerprint] " << moduleName << ": " << done << " function(s), " << failed << " failed\n";
    return 0;
}
static int RunCallArgs(int argc, char** argv) {
    bool json = false, onlyVar = false, onlyConst = false; int argSel = -1; long limit = 200, maxFns = 400;
    std::string dllOverride; std::vector<std::string> pos;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--json") json = true;
        else if (a == "--variable" || a == "--var") onlyVar = true;
        else if (a == "--const") onlyConst = true;
        else if (a == "--arg" && i + 1 < argc) argSel = atoi(argv[++i]);
        else if (a == "--limit" && i + 1 < argc) limit = atol(argv[++i]);
        else if (a == "--max" && i + 1 < argc) maxFns = atol(argv[++i]);
        else if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i];
        else pos.push_back(a); }
    if (pos.empty()) { std::cerr << "usage: reverseme callargs <module> <callee> [--arg N] [--variable|--const] [--limit N] [--max N] [--json]\n"; return rmhelp::UsageHint("callargs"); }

    std::string moduleName, calleeTok;
    { std::string first = pos[0]; size_t plus = first.find('+');
      if (plus != std::string::npos) { moduleName = ResolveModuleName(TrimCopy(first.substr(0, plus))); calleeTok = TrimCopy(first.substr(plus + 1)); }
      else { moduleName = ResolveModuleName(first); if (pos.size() >= 2) calleeTok = TrimCopy(pos[1]); } }
    if (calleeTok.empty()) { std::cerr << "[ERROR] callargs: no callee address or name given\n"; return 1; }
    std::string path; uint64_t base = 0;
    if (!dllOverride.empty()) { path = WidenUtf8(dllOverride); if (!ReadPeImageBase(path, base)) { std::cerr << "[ERROR] can't read --dll path\n"; return 2; } NoteResolvedDll(path); }
    else if (!FindModulePath(moduleName, path, base)) { std::cerr << "[ERROR] couldn't find " << moduleName << " on disk. Pass --dll <path>.\n"; return 2; }
    std::string pe = WideToUtf8(path);
    uint32_t calleeRva = 0;
    if (!ResolveFnArg(moduleName, path, base, calleeTok, calleeRva)) return 1;
    std::vector<uint32_t> callers;
    if (ImageIsPowerPc(pe)) {
        // Xbox 360: the call-graph index has no PPC call edges; enumerate from the PowerPC analysis (the
        // same source `callers`/`xref` use) -- refsTo(callee) gives the call sites, ownerAt() the caller.
        std::string e3; std::shared_ptr<const ppc::Analysis> A = ppc::GetAnalysis(pe, e3);
        if (!A) { std::cerr << "[ERROR] callargs: PowerPC analysis failed: " << e3 << "\n"; return 2; }
        std::set<uint32_t> seen;
        auto rg = A->refsTo(calleeRva);
        for (const ppc::Ref* r = rg.first; r != rg.second; ++r) {
            if (r->kind != ppc::RK_CALL && r->kind != ppc::RK_TAIL) continue;
            if (const ppc::Fn* f = A->ownerAt(r->site)) seen.insert(f->b);
        }
        callers.assign(seen.begin(), seen.end());
        if (callers.empty()) { std::cerr << "// callargs: no PowerPC call sites to " << calleeTok << "\n"; return 1; }
    } else if (!IndexCallersOf(moduleName, pe, calleeRva, callers) || callers.empty()) {
        std::cerr << "// callargs: no indexed callers of " << calleeTok << " (run `reverseme index " << moduleName << "` first, or the callee has none)\n"; return 1;
    }
    std::string err; dc::Decompiler* d = dc::ForPath(pe, err);
    if (!d) { std::cerr << "[ERROR] callargs: " << err << "\n"; return 2; }
    const rmnames::Provider& PN = rmnames::For(moduleName, pe, base);

    struct Row { uint64_t site; std::string caller; std::vector<callargs::AbsVal> args; };
    std::vector<Row> rows; long analyzed = 0; bool capped = callers.size() > (size_t)maxFns;
    for (uint32_t c : callers) {
        if (analyzed >= maxFns) break;
        ++analyzed;
        dc::Function fn; std::string e2;
        // Full depth (as decompileImpl uses maxDepth): ResolveCalls needs callee summaries to settle each
        // call's target + argument arity. Summaries are cached across callers, so only the first is costly.
        if (!d->analyze(c, fn, e2, 100000, true)) continue;
        std::map<int, int> varParam;
        for (auto& p : fn.params) if (p.var >= 0) { varParam[p.var] = p.slot; if (p.var < (int)fn.vars.size()) { int w = fn.vars[p.var].web >= 0 ? fn.vars[p.var].web : p.var; varParam[w] = p.slot; } }
        // After ResolveCalls a call is an Op::Call EXPRESSION (k=targetRva, a[0]=target, a[1..]=args, ip=site),
        // not an SK::Call statement -- so walk every expression for Op::Call nodes targeting the callee.
        std::function<void(const dc::EP&)> visit = [&](const dc::EP& e) {
            if (!e) return;
            if (e->op == dc::Op::Call) {
                bool hit = (uint32_t)e->k == calleeRva ||
                           (!e->a.empty() && e->a[0] && e->a[0]->op == dc::Op::Global && (uint32_t)e->a[0]->k == calleeRva);
                if (hit) {
                    Row r; r.site = e->ip; r.caller = PN.display(c);
                    for (size_t ai = 1; ai < e->a.size(); ++ai) r.args.push_back(callargs::Classify(e->a[ai], fn, varParam));
                    bool keep = true;
                    if (argSel >= 1) {
                        if ((size_t)argSel > r.args.size()) keep = false;
                        else { const callargs::AbsVal& v = r.args[argSel - 1]; if ((onlyVar && v.isConst()) || (onlyConst && !v.isConst())) keep = false; }
                    } else if (onlyVar || onlyConst) {
                        bool anyConst = false, anyVar = false; for (auto& v : r.args) { if (v.isConst()) anyConst = true; else anyVar = true; }
                        if ((onlyVar && !anyVar) || (onlyConst && !anyConst)) keep = false;
                    }
                    if (keep) rows.push_back(std::move(r));
                }
            }
            for (auto& k : e->a) visit(k);
        };
        for (auto& blk : fn.b) {
            for (auto& st : blk.st) { visit(st.val); visit(st.addr); for (auto& u : st.uses) visit(u); }
            visit(blk.t.cond); visit(blk.t.idx); visit(blk.t.retVal); visit(blk.t.retXmm);
        }
    }

    if (json) {
        std::cout << "{\"callee\":\"" << JsonEsc(calleeTok) << "\",\"rva\":" << calleeRva << ",\"analyzed\":" << analyzed
                  << ",\"callers\":" << callers.size() << ",\"sites\":[";
        long n = 0;
        for (auto& r : rows) { if (n++) std::cout << ","; if (n > limit) break;
            std::cout << "{\"site\":" << r.site << ",\"caller\":\"" << JsonEsc(r.caller) << "\",\"args\":[";
            for (size_t i = 0; i < r.args.size(); ++i) { if (i) std::cout << ","; std::cout << "{\"kind\":\"" << (r.args[i].isConst() ? "const" : "var")
                << "\",\"val\":\"" << JsonEsc(callargs::Render(r.args[i])) << "\"}"; }
            std::cout << "]}"; }
        std::cout << "]}\n";
    } else {
        std::cout << "// callargs " << PN.display(calleeRva) << "  (" << callers.size() << " caller function(s)"
                  << (capped ? (", analyzed " + std::to_string(analyzed) + " -- raise --max") : "") << ")\n";
        long shown = 0;
        for (auto& r : rows) { if (shown++ >= limit) { std::cout << "// ... (" << (rows.size() - limit) << " more; raise --limit)\n"; break; }
            std::cout << "  0x" << std::hex << r.site << std::dec << "  " << r.caller << "  (";
            for (size_t i = 0; i < r.args.size(); ++i) { if (i) std::cout << ", "; std::cout << callargs::Render(r.args[i]); }
            std::cout << ")\n"; }
        std::cout << "// " << rows.size() << " matching call site(s)\n";
    }
    return 0;
}

// Parse an lld/MSVC-style linker map of a recompiled module into a rebuild-rva -> original-rva table.
// Each `<rva> <size> <align> <symbol>` row whose symbol encodes the original VA (sub_<VA> / byte_<VA> /
// ...) gives one correspondence: the row's address is the rebuild rva, the VA after the last '_' (minus
// the 0x180000000 image base) is the original rva. Section/object rows (symbol has . / : or path) are
// skipped. Lets symeq compare a recompiled DLL against the original even though every rva moved.
static std::unordered_map<uint32_t, uint32_t> LoadRebuildRvaMap(
    const std::string& path, const std::function<uint32_t(const std::string&)>& nameToRva, size_t& n) {
    std::unordered_map<uint32_t, uint32_t> m; n = 0;
    std::ifstream f(path);
    if (!f) return m;
    std::string line;
    while (std::getline(f, line)) {
        std::istringstream ss(line);
        std::string addrTok, sz, al, sym;
        if (!(ss >> addrTok >> sz >> al >> sym)) continue;
        if (sym.find_first_of("./:()") != std::string::npos) continue;   // section / object row, not a symbol
        char* e2 = nullptr;
        unsigned long long rebRva = strtoull(addrTok.c_str(), &e2, 16);
        if (!e2 || *e2 != 0) continue;
        uint32_t origRva = 0;
        // 1) a VA-encoded auto name (sub_<VA> / byte_<VA> / ...): the original rva is in the name itself.
        size_t us = sym.find_last_of('_');
        if (us != std::string::npos && us + 1 < sym.size()) {
            char* e = nullptr;
            unsigned long long va = strtoull(sym.c_str() + us + 1, &e, 16);
            if (e && *e == 0 && va > 0x180000000ull && va < 0x200000000ull) origRva = (uint32_t)(va - 0x180000000ull);
        }
        // 2) a user / export name: resolve it through the reference build's name store.
        if (origRva == 0 && nameToRva) origRva = nameToRva(sym);
        if (origRva == 0) continue;
        m.emplace((uint32_t)rebRva, origRva);   // first symbol at an address wins
        ++n;
    }
    return m;
}

// symeq: sound symbolic equivalence of two functions. Summarise both (dc/SymSum.h), canonicalise
// their inputs, compare formulas per matched path. Exit: 0 equivalent, 7 divergent, 8 inconclusive.
static int RunSymEq(int argc, char** argv) {
    std::string dllA, dllB, mapA, mapB; bool effects = false; std::vector<std::string> pos;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--dllA" && i + 1 < argc) dllA = argv[++i];
        else if (a == "--dllB" && i + 1 < argc) dllB = argv[++i];
        else if (a == "--mapA" && i + 1 < argc) mapA = argv[++i];
        else if ((a == "--mapB" || a == "--map") && i + 1 < argc) mapB = argv[++i];   // --map is an alias for the B (rebuild) side
        else if (a == "--effects") effects = true;   // loop-robust: compare the set of effect shapes, not per-path
        else pos.push_back(a); }
    std::string modA, fnA, modB, fnB;
    if (pos.size() >= 4) { modA = pos[0]; fnA = pos[1]; modB = pos[2]; fnB = pos[3]; }
    else if (pos.size() == 3) { modA = pos[0]; fnA = pos[1]; modB = pos[0]; fnB = pos[2]; }   // same module, two fns
    else if (pos.size() == 2) { modA = pos[0]; fnA = pos[1]; modB = pos[0]; fnB = pos[1]; }   // self-check
    else {
        std::cerr << "usage: reverseme symeq <modA> <fnA> <modB> <fnB>   (cross-module)\n"
                     "       reverseme symeq <module> <fnA> <fnB>        (same module)\n"
                     "       [--dllA <path>] [--dllB <path>]   point a module at a specific file\n"
                     "       [--map <rebuild.map>]             linker map of the B-side build: compare across\n"
                     "                                         differing layouts (also --mapA/--mapB)\n";
        return rmhelp::UsageHint("symeq");
    }
    std::string nmA = ResolveModuleName(modA), nmB = ResolveModuleName(modB);
    uint64_t baseA = 0, baseB = 0; std::string peWA, peWB;   // wide (filesystem) paths, for the name provider
    auto resolve = [](const std::string& moduleName, const std::string& dllOverride, const std::string& tok,
                      std::string& pe, std::string& wpath, uint64_t& base, uint32_t& rva) -> bool {
        std::string path;
        if (!dllOverride.empty()) { path = WidenUtf8(dllOverride); if (!ReadPeImageBase(path, base)) { std::cerr << "[ERROR] symeq: can't read dll path " << dllOverride << "\n"; return false; } NoteResolvedDll(path); }
        else if (!FindModulePath(moduleName, path, base)) { std::cerr << "[ERROR] symeq: couldn't find " << moduleName << " on disk. Pass --dllA/--dllB <path>.\n"; return false; }
        pe = WideToUtf8(path); wpath = path;
        return ResolveFnArg(moduleName, path, base, tok, rva);
    };
    std::string peA, peB; uint32_t rvaA = 0, rvaB = 0;
    if (!resolve(nmA, dllA, fnA, peA, peWA, baseA, rvaA)) return 1;
    if (!resolve(nmB, dllB, fnB, peB, peWB, baseB, rvaB)) return 1;
    // A map's named (non-VA) symbols are resolved through the OTHER side's name store -- the build that
    // carries the user's names -- so a recompiled DLL's `Bitstream_ReadFlag` maps to the original's rva.
    auto nameResolver = [](const std::string& moduleName, const std::string& wpath, uint64_t base) {
        const rmnames::Provider& P = rmnames::For(moduleName, WideToUtf8(wpath), base);
        return [&P](const std::string& nm) -> uint32_t {
            std::string low = nm; for (char& c : low) c = (char)tolower((unsigned char)c);
            auto it = P.byLower.find(low);
            return (it != P.byLower.end() && !it->second.empty()) ? it->second.front() : 0u;
        };
    };
    std::function<uint32_t(uint32_t)> remapA, remapB;
    std::unordered_map<uint32_t, uint32_t> tA, tB;
    if (!mapA.empty()) { size_t n = 0; tA = LoadRebuildRvaMap(mapA, nameResolver(nmB, peWB, baseB), n); std::cerr << "// symeq: --mapA " << n << " correspondence(s)\n";
        remapA = [&tA](uint32_t r) { auto it = tA.find(r); return it != tA.end() ? it->second : r; }; }
    if (!mapB.empty()) { size_t n = 0; tB = LoadRebuildRvaMap(mapB, nameResolver(nmA, peWA, baseA), n); std::cerr << "// symeq: --map(B) " << n << " correspondence(s)\n";
        remapB = [&tB](uint32_t r) { auto it = tB.find(r); return it != tB.end() ? it->second : r; }; }
    std::string report, err;
    int v = dcbridge::SymEquiv(peA, rvaA, peB, rvaB, report, err, remapA, remapB, effects);
    if (v < 0) { std::cerr << "[ERROR] symeq: " << err << "\n"; return 2; }
    std::cout << report << std::flush;
    return v == 1 ? 7 : (v == 2 ? 8 : 0);
}

static int RunCliImpl(int argc, char** argv);
int RunCli(int argc, char** argv) {
    try { return RunCliImpl(argc, argv); }
    catch (const rmnames::AmbiguousName& a) { fflush(stdout); PrintAmbiguousName(a); return 2; }
}

static int RunCliImpl(int argc, char** argv) {
    // --full-names (any position): print template names as stored, not compacted (src/templ/TCompact.h)
    { int w = 1; bool fn = false;
      for (int i = 1; i < argc; ++i) { if (!strcmp(argv[i], "--full-names")) { fn = true; continue; } argv[w++] = argv[i]; }
      if (fn) { rmtempl::SetNameMode(rmtempl::NameMode::Full); argv[w] = nullptr; argc = w; } }
    if (argc < 2) { rmhelp::PrintOverview(); return 1; }
    // .xex arguments (Xbox 360): `--dll X.xex` becomes the cached extracted PE; a path to a .xex becomes its file name,
    // which FindModulePath resolves through the same cache (src/xex/XexCache.h).
    std::vector<std::string> xexArgs; std::vector<char*> xexPtrs;
    if (argc >= 3 && xexcache::RewriteArgs(argc, argv, xexArgs)) {
        for (auto& a : xexArgs) xexPtrs.push_back(const_cast<char*>(a.c_str()));
        xexPtrs.push_back(nullptr); argv = xexPtrs.data();
    }
    const std::string cmd = argv[1];
#ifndef _WIN32
    rm_sha256_memo_dir = [] { return bincache::CacheRoot(); };   // the digest of a binary is remembered per (size, mtime, ctime, inode) in the cache directory
#endif

    // Self-documentation (src/help): nothing below loads a module or touches a cache.
    if (cmd == "help" || cmd == "--help" || cmd == "-h") return rmhelp::RunHelp(argc, argv);
    // `<verb> --help` / `<verb> -h`: the verb's full entry, before its parser sees the flag.
    { int rc = 0; if (rmhelp::MaybeVerbHelp(argc, argv, rc)) return rc; }
    if (cmd == "howto")   return rmhelp::RunHowto(argc, argv);
    if (cmd == "apropos") return rmhelp::RunApropos(argc, argv);
    if (cmd == "docs")    return rmhelp::RunDocs(argc, argv);
    // MCP server for agents without a shell: each tool call re-runs this binary (src/mcp).
    if (cmd == "mcp")     return rmmcp::RunMcp(argc, argv);
    if (cmd == "gui")     return RunGui(argc, argv);
    if (cmd == "version" || cmd == "--version") {   // main() answers this too; here for script/repl lines
        std::printf("reverseme %s (git %s, %s) %s-x64\n", RM_VERSION_STR, RM_GIT_STR, RM_DATE_STR, RM_TARGET_STR);
        return 0;
    }

    // Batch / interactive drivers. These re-enter RunCli per line, which is the
    // entire point: whatever verbs and flags exist here work in a script the
    // moment they work on the command line - nothing is enumerated twice.
    if (cmd == "script" || cmd == "rms") return rmscript::RunScript(argc, argv);
    if (cmd == "repl")                   return rmscript::RunRepl(argc, argv);

    if (argc >= 3) {
        // Java classes and universal Mach-O files share the first four bytes.
        if (cmd == "func" || cmd == "decomp" || cmd == "decompile" || cmd == "dec") {
            int status = wa::TryBytecode(argc, argv);
            if (status >= 0) return status;
        }
        int rc = armpe::Dispatch(cmd, argc, argv);
        if (rc >= 0) return rc;
    }

    // Xbox 360 (PowerPC) images: their own decoder and analysis (src/ppc). x64 modules fall straight through.
    if (cmd == "ppc" || argc >= 3) {
        int prc = 0;
        if (ppc::cli::Dispatch(argc, argv, [](const std::string& tok, std::string& path) {
                uint64_t b = 0; return FindModulePath(ResolveModuleName(TrimCopy(tok)), path, b); }, prc)) return prc;
    }

    // Annotation store: what we LEARN, written where the tool can query it.
    if (cmd == "xex" && argc >= 3) return xexverb::Run(argc, argv);
    if (cmd == "names" && argc >= 3) return RunNames(argc, argv);
    if (cmd == "hybrid" && argc >= 3) return RunHybrid(argc, argv);
    if (cmd == "import" && argc >= 3) return RunImport(argc, argv);
    if (cmd == "import-script" && argc >= 3) return RunImportScript(argc, argv);
    if (cmd == "tag"   && argc >= 3) return RunTag(argc, argv);
    if (cmd == "untag" && argc >= 3) return RunUntag(argc, argv);
    if (cmd == "tags"  && argc >= 3) return RunTagsList(argc, argv);
    if (cmd == "find"  && argc >= 3) return RunFindAnnot(argc, argv);
    if (cmd == "show"  && argc >= 3) return RunShowAnnot(argc, argv);
    if (cmd == "ask"   && argc >= 3) return jask::IsQuestionForm(argc, argv) ? RunAskQuestions(argc, argv) : RunAsk(argc, argv);
    if (cmd == "locate" && argc >= 3) return RunLocate(argc, argv);
    if (cmd == "autotag" && argc >= 3) return RunAutotag(argc, argv);
    if ((cmd == "registrations" || cmd == "registry") && argc >= 3) return RunRegistrations(argc, argv);
    if ((cmd == "tagdefs" || cmd == "tagdef" || cmd == "tagstruct") && argc >= 3) return RunTagDefs(argc, argv);
    if ((cmd == "builddiff" || cmd == "bdiff") && argc >= 3) return RunBuildDiff(argc, argv);
    if ((cmd == "sigs" || cmd == "sig") && argc >= 3) return RunSigs(argc, argv);
    if (cmd == "pool" && argc >= 3) return poolverb::Run(argc, argv);
    if (cmd == "ai") return aiverb::Run(argc, argv);
    if (cmd == "classifier") return clfverb::Run(argc, argv);
    if (cmd == "go" && argc >= 3) return goverb::Run(argc, argv);
    if (cmd == "live-server") { liveserver::SetDecompiler(LiveDecompile); liveserver::SetStore(LiveStoreLoad, LiveStoreSet); liveserver::SetSessions(LiveSessionLoad, LiveSessionSave); return liveserver::Run(argc, argv); }
    if ((cmd == "emulate" || cmd == "emu") && argc >= 3) return emuverb::Run(argc, argv);
    if ((cmd == "probe" || cmd == "sweep" || cmd == "explore") && argc >= 3) return probeverb::Run(argc, argv);
    if (cmd == "comment" && argc >= 3) return cmtverb::Comment(argc, argv);
    if (cmd == "comments" && argc >= 3) return cmtverb::List(argc, argv);
    if (cmd == "patch" && argc >= 3) return patchverb::Run(argc, argv);
    if (cmd == "patches" && argc >= 3) return patchverb::List(argc, argv);
    if ((cmd == "crypto" || cmd == "findcrypt") && argc >= 3) return cryptoverb::Run(argc, argv);
    if (cmd == "numfmt" && argc >= 3) return numfmtverb::Set(argc, argv);
    if (cmd == "numfmts" && argc >= 3) return numfmtverb::List(argc, argv);
    if (cmd == "inlines" && argc >= 3) return RunInlines(argc, argv);
    if (cmd == "sdk") return sdkverb::Run(argc, argv);
    if (cmd == "team-server") return rmteam::ServerMain(argc, argv);
    if (cmd == "team" && argc >= 3) return teamverb::Run(argc, argv);
    if ((cmd == "inventory" || cmd == "inv") && argc >= 3) return wa::RunInventory(argc, argv);
    if (cmd == "reg" && argc >= 3) return wa::RunReg(argc, argv);
    if (cmd == "winmd" && argc >= 3) return wa::RunWinmd(argc, argv);
    if (cmd == "cil" && argc >= 3) return wa::RunCil(argc, argv);
    if (cmd == "com" && argc >= 3) return wa::RunCom(argc, argv);
    if (cmd == "appx" && argc >= 3) return wa::RunAppx(argc, argv);
    if (cmd == "uwp" && argc >= 2) return wa::RunUwp(argc, argv);
    if (cmd == "token" && argc >= 3) return wa::RunToken(argc, argv);
    if (cmd == "hermes" && argc >= 3) return hbc::RunHermes(argc, argv);
    if (cmd == "lua" && argc >= 3) return lua::RunLua(argc, argv);
    if (cmd == "wasm" && argc >= 3) return wasmv::RunWasm(argc, argv);
    if (cmd == "elf" && argc >= 3) return elfv::RunElf(argc, argv);
    if (cmd == "pdb" && argc >= 3) return rmpdb::RunPdb(argc, argv);
    if (cmd == "rpc" && argc >= 3) {
        rpcx::SetModuleResolver([](const std::string& name, std::string& path) { uint64_t b = 0; return FindModulePath(ResolveModuleName(name), path, b); });
        return rpcx::RunRpc(argc, argv);
    }
    if (cmd == "etw" && argc >= 3) return etw::Run(argc, argv, [](const std::string& tok, std::string& path) {
        std::string mod = ResolveModuleName(TrimCopy(tok)); uint64_t base = 0;
        if (!FindModulePath(mod, path, base)) { std::cerr << "[ERROR] couldn't find " << mod << " on disk (give a path, or set REVERSEME_DLL_ROOTS).\n"; return false; }
        return true; });
    if (cmd == "driver" && argc >= 3) return drv::Run(argc, argv, [](const std::string& tok, std::string& path) {
        std::string mod = tok; { size_t d = mod.rfind('.'); if (d == std::string::npos) mod += ".sys"; }
        uint64_t base = 0;
        if (!FindModulePath(mod, path, base)) { std::cerr << "[ERROR] couldn't find " << mod << " on disk (give a path, or set REVERSEME_DLL_ROOTS).\n"; return false; }
        return true; });
    if (cmd == "devirt" && argc >= 3) return devirtverb::Run(argc, argv);
    if ((cmd == "resources" || cmd == "rsrc") && argc >= 3) return resverb::Run(argc, argv);
    if ((cmd == "triage" || cmd == "peinfo") && argc >= 3) return triage::Run(argc, argv);
    if (cmd == "yara" && argc >= 3) return yaraverb::Run(argc, argv);
    if ((cmd == "classify" || cmd == "jev") && argc >= 3) return RunClassify(argc, argv);

    // Pre-analyzed symbol corpora (E:\HaloSourceCorpora\*.jsonl). No PE, no bridge,
    // no attach - pure offline name/string/call-graph lookup. See Symbols.cpp.
    if (cmd == "symbols" || cmd == "sym") return RunSymbols(argc, argv);

#ifdef REVERSEME_HAVE_NATIVE
    if (cmd == "__prefetch") return RunPrefetchWorker(argc, argv);   // hidden background decompile worker
#ifdef _WIN32
    // hidden: decompile-all's worker process on Windows (emit/EmitDecompile.cpp Spawn; no fork there)
    if (cmd == "__emitworker" && argc >= 6) {
        int proto = _dup(1); _dup2(2, 1);   // replies go to the real stdout; anything else to stderr
        for (int i = 6; i < argc; ++i) if (std::string(argv[i]) == "--no-user-types") typescli::g_skipUserTypes = true;
        if (argc >= 7 && std::string(argv[6]) == "--types" && !UseTypes(argv[4], argv[2], strtoull(argv[5], nullptr, 16))) return 2;
        if (argc >= 7 && std::string(argv[6]) == "--user-types") UseUserTypes(argv[4], argv[2]);
        return emitall::WorkerMain(argv[2], argv[3], proto);
    }
#endif
    if (cmd == "cachegc") return RunCacheGc(argc, argv);             // reclaim unreachable cache buckets
    if (cmd == "explain") return RunExplain(argc, argv);
    if (cmd == "digest")  return RunDigest(argc, argv);
#ifdef REVERSEME_HAVE_NATIVE
    if (cmd == "types" && argc >= 3) return typescli::Run(argc, argv);
    if (cmd == "localname" && argc >= 3) return typescli::RunLocalName(argc, argv);
    if (cmd == "db" && argc >= 3)  return RunDb(argc, argv);
    if (cmd == "sql" && argc >= 3) return RunSql(argc, argv);
    if (cmd == "code") return RunCode(argc, argv);
#endif
    if (cmd == "callargs" && argc >= 3) return RunCallArgs(argc, argv);
    if (cmd == "fingerprint" && argc >= 3) return RunFingerprint(argc, argv);
    if (cmd == "xdiff" && argc >= 3) return RunXDiff(argc, argv);   // cross-architecture builddiff (XMatch.h)   // cross-architecture IR features (dcbridge::Fingerprint)   // classify call-site argument values (CallArgs.h)
    if (cmd == "symeq" && argc >= 3) return RunSymEq(argc, argv);   // sound symbolic equivalence of two functions (dc/SymSum.h)
    if ((cmd == "callers" || cmd == "callees" || cmd == "calltree" || cmd == "callpath") && argc >= 3) {
        int rc = RunCallGraph(cmd, argc, argv);        // native, from the index
        if (rc != -1) return rc;                       // -1: module not on disk -> Ghidra bridge below
#if RM_NO_LIVE
        return 2;                                      // no bridge in this build; RunCallGraph printed why
#endif
    }
    // The Windows build's Ghidra-bridge verbs, answered natively (NativeBridge.h). `--ghidra`
    // is accepted and ignored: there is no bridge to route to, and native is the default.
    if ((cmd == "xref" || cmd == "entry") && argc >= 3) return nbridge::RunXrefEntry(cmd, argc, argv);
    if (cmd == "xrefdata" && argc >= 3) return nbridge::RunXrefData(argc, argv);
    if (cmd == "table" && argc >= 3) return nbridge::RunTable(argc, argv);
    if (cmd == "instrument") return instrcli::RunInstrumentVerb(argc, argv);
    if (cmd == "trace")      return instrcli::RunTraceVerb(argc, argv);
    if (cmd == "exports" && argc >= 3) return nbridge::RunExports(argc, argv);
    if (cmd == "findstr" && argc >= 3) return nbridge::RunFindStr(argc, argv);
    if (cmd == "funcs" && argc >= 3) return nbridge::RunFuncs(argc, argv);
    if (cmd == "label" && argc >= 3) return nbridge::RunLabel(argc, argv);
    if (cmd == "imports" && argc >= 3) return RunImports(argc, argv);
    // C.1: build/refresh the persistent trait index that backs `digest --where`.
    if ((cmd == "index" || cmd == "reindex") && argc >= 3) return RunIndex(argc, argv);
    // dbghelp-backed on Windows, MiniDump.h (portable MDMP parser) elsewhere.
    if (cmd == "crash" || cmd == "analyze") return RunCrash(argc, argv);
    if (cmd == "dumpread") return RunDumpRead(argc, argv);
    if (cmd == "symbolize") return symverb::RunSymbolize(argc, argv);
    if (cmd == "symstore") return symverb::RunSymStore(argc, argv);
    // Decompile in-process via the native decompiler (no Ghidra bridge needed). `func` is the
    // canonical verb; `decomp`/`decompile` are aliases so whatever an LLM reaches for just works.
    if ((cmd == "func" || cmd == "decomp" || cmd == "decompile" || cmd == "dec") && argc >= 3)
        return RunFuncNative(argc, argv);
    // Native store-dump + byte scan (no bridge, no attach). funcwrites turns a registry/vtable-init
    // function into a flat `dest <- value` table; bytesearch finds a qword/byte pattern in the file.
    if ((cmd == "funcwrites" || cmd == "funcstores") && argc >= 3) return RunFuncWrites(argc, argv);
    if ((cmd == "strsearch" || cmd == "strfind") && argc >= 3) return RunStrSearch(argc, argv);
    // Native ASCII+UTF-16 literal dump / substring search — the offline backend `findstr` needs.
    if ((cmd == "strings" || cmd == "strdump") && argc >= 3) return RunStrings(argc, argv);
    if ((cmd == "bytesearch" || cmd == "findbytes") && argc >= 4) return RunByteSearch(argc, argv);
    // Static read: bytes at a VA/RVA straight from the on-disk PE (no attach). `read` (below) is LIVE.
    if ((cmd == "readstatic" || cmd == "staticread" || cmd == "peek" || cmd == "sread") && argc >= 3) return RunReadStatic(argc, argv);
    if ((cmd == "vcalls" || cmd == "vcall" || cmd == "vresolve") && argc >= 3) return RunVCalls(argc, argv);
    // Pseudo-C text search (in-process, parallel): grep the decompile output of every function, or of a
    // call subtree. Literal substring by default (so "|= 0x20" just works); --regex for ECMAScript.
    if ((cmd == "decompilegrep" || cmd == "decompgrep" || cmd == "dgrep") && argc >= 4) return RunDecompileGrep(argc, argv);
    if ((cmd == "callchain" || cmd == "callgrep") && argc >= 4) return RunCallChain(argc, argv);
    if ((cmd == "ripxref" || cmd == "xrefcode") && argc >= 3) return RunRipXref(argc, argv);
    // Native IAT dump + one-pass IAT call-site bucketing (ordinal-export DLLs).
    if ((cmd == "iatxref" || cmd == "xrefiat") && argc >= 3) return RunIatXref(argc, argv);
    if (cmd == "reach" && argc >= 3) return RunReach(argc, argv);
    if ((cmd == "guards" || cmd == "whynot" || cmd == "guard") && argc >= 3) return RunGuards(argc, argv);
    // The per-INSTRUCTION dual of `guards`: what must hold for control to reach THIS address.
    if ((cmd == "whyreached" || cmd == "whyhere" || cmd == "reachedwhen") && argc >= 3) return RunWhyReached(argc, argv);
    // Direct call sites WITH their recovered argument values ("who passes 1 in r8?").
    if ((cmd == "callsites" || cmd == "callswith" || cmd == "argsites") && argc >= 3) return RunCallSites(argc, argv);
    // Dispatcher map: case value -> arm range -> the calls that arm makes.
    if ((cmd == "cases" || cmd == "switch" || cmd == "arms") && argc >= 3) return RunCases(argc, argv);
    if (cmd == "diffreach" && argc >= 4) return RunDiffReach(argc, argv);
    if (cmd == "dataxref" && argc >= 3) return RunDataXref(argc, argv);
    if (cmd == "rtti" && argc >= 3) return RunRtti(argc, argv);
    if (cmd == "classes" && argc >= 3) return clsv::RunClassesEx(argc, argv);
    if ((cmd == "templates" || cmd == "template") && argc >= 3) return templverb::Run(argc, argv);
    if (cmd == "class" && argc >= 3) return clsv::RunClassEx(argc, argv);
    if (cmd == "whichvt" && argc >= 3) return clsv::RunWhichVt(argc, argv);
    // Unreal Engine static reflection recovery (UHT tables in .rdata/.data).
    if ((cmd == "ueclasses" || cmd == "ueclass" || cmd == "uestructs" || cmd == "uestruct"
        || cmd == "ueenums" || cmd == "ueenum" || cmd == "ueglobals" || cmd == "uesdk" || cmd == "uevtable" || cmd == "uestaticclass") && argc >= 3) {
#if !RM_NO_UNREAL
        return RunUnrealReflect(argc, argv);
#else
        std::cerr << "not supported in this build\n"; return 2;
#endif
    }
    // fieldwrite keeps its original implementation; --both routes it through the combined engine so
    // the two verbs stay one code path for the shared view.
    if ((cmd == "fieldwrite" || cmd == "xfieldw") && argc >= 3) {
        for (int i = 2; i < argc; ++i) {
            std::string a = argv[i];
            if (a == "--both") return RunFieldIo(argc, argv, true, true);
            // --materialised lives in the shared field engine (it needs the decoded instruction
            // stream to follow `mov reg,imm` to its use). Route there rather than reimplement it
            // in fieldwrite's own scanner, where the two copies would eventually disagree.
            if (a == "--materialised" || a == "--materialized" || a == "--mat")
                return RunFieldIo(argc, argv, /*reads*/false, /*writes*/true);
        }
        return RunFieldWrite(argc, argv);
    }
    // The dual of fieldwrite: who READS the field, and what happens to the value.
    if ((cmd == "fieldread" || cmd == "xfieldr") && argc >= 3) return RunFieldIo(argc, argv, /*reads*/true, /*writes*/false);
    // Producers + consumers of one field, ordered by address — the "who writes AND who reads" view.
    if ((cmd == "fieldio" || cmd == "xfieldio" || cmd == "fieldrw") && argc >= 3) return RunFieldIo(argc, argv, true, true);
    // PE geometry (no attach): section table with the rva->file delta, and free RVA/VA/file conversion.
    if ((cmd == "sections" || cmd == "sect" || cmd == "secs") && argc >= 3) return RunSections(argc, argv);
    // Static TLS / thread-local resolution. All three are native + offline.
    if ((cmd == "tls" || cmd == "tlsdir") && argc >= 3) return RunTls(argc, argv);
    if ((cmd == "tlsslot" || cmd == "tlsindex") && argc >= 4) return RunTlsSlot(argc, argv);
    if ((cmd == "ptrchain" || cmd == "chainstatic") && argc >= 4) return RunPtrChain(argc, argv);
    if ((cmd == "addr" || cmd == "convert" || cmd == "rva2file") && argc >= 4) return RunAddrConvert(argc, argv);
    // STATIC vtable dump: `vtable <module> <rva|va> [count]`. The LIVE form (`vtable <address> <count>`,
    // handled further down) needs an attach; we take the static path whenever the first argument is a
    // module name rather than an address, or when an explicit --dll is given.
    if (cmd == "vtable" && argc >= 4) {
        bool hasDll = false;
        for (int i = 2; i < argc; ++i) if (std::string(argv[i]) == "--dll") hasDll = true;
        if (hasDll || !IsAddress(TrimCopy(argv[2]))) return RunVtableStatic(argc, argv);
    }
    // Bare `func`/`decomp` with no target -> print the native-decompile usage, not a session error.
    if (cmd == "compare") return RunCompare(argc, argv);
    static std::vector<char*> wholeArgs;
    for (const char* w : { "decompile-all", "decompall", "emit", "bytecmp", "behavecmp", "recomp1", "ptrfeat", "rebuild" }) {
        if (cmd != w) continue;
        for (int i = 0; i < argc; ++i) {
            if (i > 2 && std::string(argv[i]) == "--dll" && i + 1 < argc) g_wholeDll = argv[++i];
            else wholeArgs.push_back(argv[i]);
        }
        argc = (int)wholeArgs.size(); wholeArgs.push_back(nullptr); argv = wholeArgs.data();
        break;
    }
    if (cmd == "decompile-all" || cmd == "decompall") return RunEmitVerbs(argc, argv, true);
    if (cmd == "emit") return RunEmitVerbs(argc, argv, false);
    if (cmd == "rebuild") {   // the whole loop: decompile, emit, compile, compare, behaviour (src/emit/EmitWork.cpp)
        if (argc < 4) { std::cerr << "usage: reverseme rebuild <module> <dir> [--decompile] [--link] [--fresh] [--jobs N]\n"; return rmhelp::UsageHint("rebuild"); }
        return emitall::RunRebuildVerb(TrimCopy(argv[2]), g_wholeDll, argc, argv);
    }
    if (cmd == "todo") return emitall::RunTodoVerb(argc, argv);   // what to fix next in a rebuild folder
    if (cmd == "msvcbuild") return emitall::RunMsvcBuildVerb(argc, argv);
    if (cmd == "project") return emitall::RunProjectVerb(argc, argv);   // a Visual Studio solution for an MSVC emit tree (src/emit/EmitProject.cpp)
    if (cmd == "bytecmp") {   // the native port of tools/emit/bytecmp.py (src/emit/EmitRecompile.cpp)
        if (argc < 5) { std::cerr << "usage: reverseme bytecmp <module> <emit dir> <obj dir> [--rows rows.json]\n"; return rmhelp::UsageHint("bytecmp"); }
        std::string module = ResolveModuleName(TrimCopy(argv[2])), path; uint64_t base = 0;
        if (!FindModulePath(module, path, base)) { std::cerr << "[ERROR] couldn't find " << module << " on disk.\n"; return 2; }
        NativeAnalyze::Report rep; std::string e;
        std::vector<std::pair<uint32_t, uint32_t>> fns;
        if (NativeAnalyze::Analyze(path, rep, e)) for (auto& f : rep.functions) fns.push_back({ (uint32_t)f.beginRva, (uint32_t)f.endRva });
        return emitall::RunByteCmpVerb(WideToUtf8(path), module, fns, argc, argv);
    }
    // static / runtime checks of a relinked or hybrid image (src/emit/EmitVerify.cpp; were tools/emit/*.py)
    if (cmd == "relocverify") return emitall::RunRelocVerifyVerb(argc, argv);
    if (cmd == "initcmp") return emitall::RunInitCmpVerb(argc, argv);
    if (cmd == "bytesverify") return emitall::RunBytesVerifyVerb(argc, argv);
    if (cmd == "recomp1" && argc == 4 && std::string(argv[3]) == "--serve") {
        // a warm recomp1: one request per stdin line (the usual arguments after <module>, tab-separated), answered on
        // stdout and closed by a line "\x1e<exit code>" on stdout and "\x1e" on stderr. The module, its function list and
        // the original's callee summaries (the behaviour check's warm-up, seconds per function) stay loaded between
        // requests. Ends at EOF on stdin.
        std::string module = ResolveModuleName(TrimCopy(argv[2])), path; uint64_t base = 0;
        if (!FindModulePath(module, path, base)) { std::cerr << "[ERROR] couldn't find " << module << " on disk.\n"; return 2; }
        NativeAnalyze::Report rep; std::string e;
        std::vector<std::pair<uint32_t, uint32_t>> fns;
        if (NativeAnalyze::Analyze(path, rep, e)) for (auto& f : rep.functions) fns.push_back({ (uint32_t)f.beginRva, (uint32_t)f.endRva });
        const std::string pePath = WideToUtf8(path);
        printf("\x1eready\n"); fflush(stdout);
        std::string line;
        while (std::getline(std::cin, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.empty()) continue;
            std::vector<std::string> args = { argv[0], "recomp1", argv[2] };
            size_t a = 0;
            for (;;) { size_t t = line.find('\t', a); args.push_back(line.substr(a, t == std::string::npos ? t : t - a)); if (t == std::string::npos) break; a = t + 1; }
            std::vector<char*> av; for (auto& x : args) av.push_back(x.data()); av.push_back(nullptr);
            int rc = emitall::RunRecomp1Verb(pePath, module, fns, (int)args.size(), av.data());
            fflush(stdout); fprintf(stderr, "\x1e\n"); fflush(stderr);
            printf("\x1e%d\n", rc); fflush(stdout);
        }
        return 0;
    }
    if (cmd == "recomp1") {   // one function, candidate C bodies, one cl run, scored against the original (src/emit/EmitRecompile.cpp)
        if (argc < 5) { std::cerr << "usage: reverseme recomp1 <module> <emit dir> <rva|va> [--cand F.c]... [--explain] [--json] [--no-pch]\n"; return rmhelp::UsageHint("recomp1"); }
        std::string module = ResolveModuleName(TrimCopy(argv[2])), path; uint64_t base = 0;
        if (!FindModulePath(module, path, base)) { std::cerr << "[ERROR] couldn't find " << module << " on disk.\n"; return 2; }
        NativeAnalyze::Report rep; std::string e;
        std::vector<std::pair<uint32_t, uint32_t>> fns;
        if (NativeAnalyze::Analyze(path, rep, e)) for (auto& f : rep.functions) fns.push_back({ (uint32_t)f.beginRva, (uint32_t)f.endRva });
        return emitall::RunRecomp1Verb(WideToUtf8(path), module, fns, argc, argv);
    }
    if (cmd == "ptrfeat") {   // data-section pointer candidates + features + labels (src/emit/PtrFeat.cpp)
        if (argc < 3) { std::cerr << "usage: reverseme ptrfeat <module> [--out F.tsv] [--rebase B]\n"; return rmhelp::UsageHint("ptrfeat"); }
        std::string module = ResolveModuleName(TrimCopy(argv[2])), path; uint64_t base = 0;
        if (!FindModulePath(module, path, base)) { std::cerr << "[ERROR] couldn't find " << module << " on disk.\n"; return 2; }
        return emitall::RunPtrFeatVerb(WideToUtf8(path), module, argc, argv);
    }
    if (cmd == "behavecmp") {   // rebuilt functions run against the original (src/emit/EmitBehave.cpp)
        if (argc < 5) { std::cerr << "usage: reverseme behavecmp <module> <emit dir> <obj dir> [--rows rows.json] [--jobs N] [--seeds N] [--all]\n"; return rmhelp::UsageHint("behavecmp"); }
        std::string module = ResolveModuleName(TrimCopy(argv[2])), path; uint64_t base = 0;
        if (!FindModulePath(module, path, base)) { std::cerr << "[ERROR] couldn't find " << module << " on disk.\n"; return 2; }
        return emitall::RunBehaveVerb(WideToUtf8(path), module, argc, argv);
    }
    if (cmd == "func" || cmd == "decomp" || cmd == "decompile" || cmd == "dec") {
        return rmhelp::UsageError("func");
    }
#endif

#if RM_LIVE
    // ---- LIVE verbs (Linux: ptrace, LiveLinux.cpp; Windows: DLL+pipe, win/LiveWin.cpp) ----
    if (cmd == "attach"  && argc == 3) return live::Attach(argv[2]);
    if (cmd == "detach"  && argc == 2) return live::Detach();
    if (cmd == "status"  && argc == 2) return live::Status();
    if (cmd == "read"    && argc == 4) return live::Read(argv[2], argv[3]);
    if (cmd == "write"   && argc == 4) return live::Write(argv[2], argv[3]);
    if (cmd == "deref"   && argc == 4) return live::Deref(argv[2], argv[3]);
    if (cmd == "chain"   && argc == 5) return live::Chain(argv[2], argv[3], argv[4]);
    // LIVE vtable form: `vtable <address> <count>` (the STATIC `vtable <module> <rva>`
    // form was already taken above when arg2 is a module name / --dll is present).
    if (cmd == "vtable"  && argc == 4) return live::Vtable(argv[2], argv[3]);
    if (cmd == "bp"      && argc >= 3) { std::vector<std::string> a; for (int i = 2; i < argc; i++) a.push_back(argv[i]); return live::Bp(a); }
    if (cmd == "bpclear" && argc == 3) return live::BpClear(argv[2]);
    if (cmd == "resume"  && argc == 2) return live::Resume();
    if (cmd == "getlogs" && argc == 2) return live::GetLogs();
    if (cmd == "watch") { int ms = 500; if (argc >= 3 && atoi(argv[2]) > 0) ms = atoi(argv[2]); return live::Watch(ms); }
    if (cmd == "hook"    && argc == 3) return live::Hook(argv[2]);
    if (cmd == "unhook"  && argc == 3) return live::Unhook(argv[2]);
    if (cmd == "callnow" && argc == 3) return live::CallNow(argv[2]);
    if (cmd == "call"    && argc == 4) return live::Call(argv[2], argv[3]);
    if (cmd == "calljson") { if (argc == 3) return live::CallJson(argv[2], ""); if (argc == 4) return live::CallJson(argv[2], argv[3]); }
    if (cmd == "setmax"  && argc == 3) return live::SetMax(argv[2]);
    if (cmd == "dump") { std::vector<std::string> a; for (int i = 2; i < argc; i++) a.push_back(argv[i]); return live::Dump(a); }
    if (cmd == "profile") { std::vector<std::string> a; for (int i = 2; i < argc; i++) a.push_back(argv[i]); return live::Profile(a); }
    if (cmd == "whowrites") { std::vector<std::string> a; for (int i = 2; i < argc; i++) a.push_back(argv[i]); return live::WhoWrites(a); }
#if !defined(_WIN32)
    if (cmd == "clr") { std::vector<std::string> a; for (int i = 2; i < argc; i++) a.push_back(argv[i]); return live::Clr(a); }
    if (cmd == "calllog") { std::vector<std::string> a; for (int i = 2; i < argc; i++) a.push_back(argv[i]); return live::CallLog(a); }
#else
    if (cmd == "clr" || cmd == "calllog") { fprintf(stderr, "reverseme %s: not available on Windows yet; it works on Linux, also for Wine and Proton programs\n", cmd.c_str()); return 2; }
#endif
    if (cmd == "join"    && argc == 6) return live::Join(argv[2], argv[3], argv[4], argv[5]);
    {
        // A live verb typed with the wrong arity, or a dropped Ghidra-bridge verb.
        static const char* kLiveVerbs[] = {
            "attach","detach","status","read","write","deref","chain","vtable","bp","bpclear",
            "resume","getlogs","watch","hook","unhook","callnow","call","calljson","setmax","join", nullptr };
        static const char* kBridgeVerbs[] = {
            "xref","entry","imports","exports","callees","findstr","funcs","calltree","callpath","label", nullptr };
        for (int i = 0; kLiveVerbs[i]; ++i) if (cmd == kLiveVerbs[i]) {
            return rmhelp::UsageError(cmd.c_str()); }
        for (int i = 0; kBridgeVerbs[i]; ++i) if (cmd == kBridgeVerbs[i]) {
            std::cerr << "'" << cmd << "' (Ghidra bridge) is not available on Linux; use the native verbs "
                         "(func/xrefdata/callees/imports/exports/findstr/funcs are offline).\n"; return 2; }
    }
#endif // RM_LIVE

#if !RM_LIVE
    {
        // No live backend compiled in (neither the Linux ptrace agent nor the Windows
        // DLL injector). Name the live verbs so a wrong invocation gets a clear message.
        static const char* kLiveVerbs[] = {
            "attach","detach","status","read","write","deref","chain","vtable","bp","bpclear",
            "resume","getlogs","watch","hook","unhook","callnow","call","calljson","setmax","join", nullptr };
        for (int i = 0; kLiveVerbs[i]; ++i) if (cmd == kLiveVerbs[i]) {
            std::cerr << "'" << cmd << "' is a live-process verb, which is not available in this build.\n";
            return 2; }
    }
#endif

#if !RM_NO_LIVE
    // ---- LIVE / Ghidra-bridge verb tail ----
    // Everything from here to the final usage-error return is either a live-session verb
    // (attach/detach/hook/.../watch, needing the injector + named pipe) or a
    // Ghidra-bridge fallback (xref/entry/imports/exports/callees/findstr/funcs/
    // calltree/callpath/label). None have a Linux target, so the whole tail is
    // compiled out under RM_NO_LIVE. The native func/decompile/reach/etc. verbs
    // were already dispatched above, inside REVERSEME_HAVE_NATIVE.
    if (cmd == "attach" && argc == 3) {
        DWORD pid = 0;
        if (!Injector::Attach(argv[2], pid)) { std::cerr << "Attach failed\n"; ExitProcess(1); }
        if (!Session::WritePid(pid)) { std::cerr << "Failed to write session file.\n"; ExitProcess(1); }
        std::cout << "Attached to PID " << pid << "\n"; 
        ExitProcess(0);
    }

    if (cmd == "detach") {
        DWORD pid = 0;
        if (!Session::ReadPid(pid)) { std::cerr << "Not attached.\n"; ExitProcess(1); }
        if (!PipeClient::SendNoReply(Session::PipeName(pid), "DETACH\n")) {
            std::cerr << "Detach failed.\n"; ExitProcess(1);
        }
        Session::Clear(); std::cout << "Detached\n"; 
        ExitProcess(0);
    }

    // func / xref / entry: accept <module+offset>, <module> <addr1> <addr2> ..., or <module> <name1> <name2> ...
    if ((cmd == "func" || cmd == "xref" || cmd == "entry") && argc >= 3) {
        std::string modeUpper = cmd == "func" ? "FUNC" : cmd == "xref" ? "XREF" : "ENTRY";
        // Collect positional tokens; tolerate func/ripxref-style flags (`--dll <path>`) even though this
        // Ghidra path resolves on-disk itself — users copy the grammar across verbs. Drop them (with a note)
        // instead of gluing them into a bogus "module+0xRVA.dll" program name.
        std::vector<std::string> pos;
        for (int i = 2; i < argc; ++i) { std::string a = TrimCopy(argv[i]);
            if (a == "--dll" && i + 1 < argc) { std::cerr << "// note: " << cmd << " resolves the module on disk itself; ignoring --dll (use ripxref/xrefdata for a native xref).\n"; ++i; continue; }
            if (a.size() > 2 && a[0] == '-' && a[1] == '-') continue;   // ignore other --flags
            pos.push_back(a); }
        if (pos.empty()) { std::cerr << "[ERROR] " << cmd << " needs <module>+<rva> or <module> <addr|name>...\n"; return 1; }
        // Single module+offset token (possibly the only positional after flags were stripped).
        if (pos.size() == 1 && pos[0].find('+') != std::string::npos) {
            size_t plus = pos[0].find('+');
            std::string moduleName = ResolveModuleName(TrimCopy(pos[0].substr(0, plus)));
            std::string va = ResolveGhidraVA(moduleName, TrimCopy(pos[0].substr(plus + 1)));
            return RunGhidraQuery(moduleName, va, modeUpper);
        }

        // <module> <addr1_or_name1> <addr2_or_name2> ...
        std::string moduleName = ResolveModuleName(pos[0]);
        int exitCode = 0;

        for (size_t i = 1; i < pos.size(); i++) {
            std::string arg = pos[i];
            int res = 0;
            if (IsAddress(arg)) {
                res = RunGhidraQuery(moduleName, NormaliseHex(arg), modeUpper);
            } else {
                // name-based — bridge only
                res = RunBridgeOnlyQuery(modeUpper + "NAME " + moduleName + " " + arg);
            }
            if (res != 0) exitCode = res;

            // Add a newline separator between multiple queries if successful
            if (i < pos.size() - 1 && res == 0) {
                std::cout << "\n";
            }
        }
        return exitCode;
    }

    // imports / exports
    if (cmd == "imports" && argc >= 3) {
        // Prefer the native IAT parser (slot RVAs + ordinal/name + optional xref
        // count) whenever the module is on disk or an explicit --dll is given; the
        // bridge form stays as the fallback for an in-project-only module.
        std::string moduleName = ResolveModuleName(TrimCopy(argv[2]));
        bool hasDll = false; for (int i = 3; i < argc; ++i) if (std::string(argv[i]) == "--dll") hasDll = true;
        std::wstring pp; uint64_t pb = 0;
        if (hasDll || FindModulePath(moduleName, pp, pb)) return RunImports(argc, argv);
        return RunBridgeOnlyQuery("IMPORTS " + moduleName);
    }
    if (cmd == "exports" && argc >= 3) {
        return RunBridgeOnlyQuery("EXPORTS " + ResolveModuleName(TrimCopy(argv[2])));
    }

    // xrefdata <module> <addr|name>
    if (cmd == "xrefdata" && argc >= 4) {
        std::string moduleName = ResolveModuleName(TrimCopy(argv[2]));
        std::string arg        = TrimCopy(argv[3]);
        if (IsAddress(arg)) arg = NormaliseHex(arg);
        return RunBridgeOnlyQuery("XREFDATA " + moduleName + " " + arg);
    }

    // callees <module> <addr|name>
    if (cmd == "callees" && argc >= 4) {
        std::string moduleName = ResolveModuleName(TrimCopy(argv[2]));
        std::string arg        = TrimCopy(argv[3]);
        if (IsAddress(arg)) arg = NormaliseHex(arg);
        return RunBridgeOnlyQuery("CALLEES " + moduleName + " " + arg);
    }

    // findstr <module> <pattern>  (pattern may contain spaces — join remaining args)
    if (cmd == "findstr" && argc >= 4) {
        std::string moduleName = ResolveModuleName(TrimCopy(argv[2]));
        // Separate flags from the pattern FIRST. Previously `--dll <path>` was
        // appended verbatim into the search text (pattern became "Unreal --dll
        // C:/…"), so a real query against an out-of-project module silently found
        // nothing. Flags are stripped here and never reach the pattern.
        std::string dllOverride, pattern; int minLen = 3; long maxHits = 0;
        for (int i = 3; i < argc; i++) {
            std::string a = TrimCopy(argv[i]);
            if (a == "--dll" && i + 1 < argc) { dllOverride = argv[++i]; continue; }
            if (a == "--min" && i + 1 < argc) { minLen = atoi(argv[++i]); continue; }
            if ((a == "--max" || a == "--limit") && i + 1 < argc) { maxHits = atol(argv[++i]); continue; }
            if (!pattern.empty()) pattern += " ";
            pattern += a;
        }
        // With an explicit --dll (or when the module isn't in the Ghidra project but
        // IS on disk), answer from the native ASCII+UTF-16 scan instead of returning
        // an empty bridge result that reads as "absent".
        std::wstring probePath; uint64_t probeBase = 0;
        bool onDisk = !dllOverride.empty() || FindModulePath(moduleName, probePath, probeBase);
        if (!dllOverride.empty() || onDisk) {
            if (minLen < 1) minLen = 1;
            long n = RunStringsCore(argv[2], dllOverride, pattern, minLen,
                                    /*ascii*/true, /*utf16*/true, /*code*/false, maxHits);
            if (n >= 0) return 0;
            // Could not load the PE — fall through to the bridge as a last resort.
        }
        return RunBridgeOnlyQuery("FINDSTR " + moduleName + " " + pattern);
    }

    // funcs <module> [pattern]
    if (cmd == "funcs" && argc >= 3) {
        std::string moduleName = ResolveModuleName(TrimCopy(argv[2]));
        std::string pattern;
        for (int i = 3; i < argc; i++) {
            if (!pattern.empty()) pattern += " ";
            pattern += TrimCopy(argv[i]);
        }
        std::string bridgeCmd = "FUNCS " + moduleName;
        if (!pattern.empty()) bridgeCmd += " " + pattern;
        return RunBridgeOnlyQuery(bridgeCmd);
    }

    // calltree <module> <addr|name> [depth] [in|out]
    if (cmd == "calltree" && argc >= 4) {
        std::string moduleName = ResolveModuleName(TrimCopy(argv[2]));
        std::string target     = TrimCopy(argv[3]);
        if (IsAddress(target)) target = NormaliseHex(target);

        std::string bridgeCmd = "CALLTREE " + moduleName + " " + target;
        for (int i = 4; i < argc; i++) {
            bridgeCmd += " ";
            bridgeCmd += argv[i];
        }
        return RunBridgeOnlyQuery(bridgeCmd);
    }

    // callpath <module> <from> <to> [decompile]
    if (cmd == "callpath" && argc >= 5) {
        std::string moduleName = ResolveModuleName(TrimCopy(argv[2]));
        std::string fromTarget = TrimCopy(argv[3]);
        std::string toTarget   = TrimCopy(argv[4]);

        if (IsAddress(fromTarget)) fromTarget = NormaliseHex(fromTarget);
        if (IsAddress(toTarget)) toTarget = NormaliseHex(toTarget);

        std::string bridgeCmd = "CALLPATH " + moduleName + " " + fromTarget + " " + toTarget;
        for (int i = 5; i < argc; i++) {
            bridgeCmd += " ";
            bridgeCmd += argv[i];
        }
        return RunBridgeOnlyQuery(bridgeCmd);
    }

    // label <module> <addr|name> <label>
    if (cmd == "label" && argc >= 4) {
        std::string labelName = TrimCopy(argv[argc - 1]);
        std::string moduleName, target;
        if (!ParseGhidraAddress(argc - 1, argv, 2, moduleName, target)) return 1;

        // Mirror the label into the GUI's project file so the GUI's watcher shows it live.
        WriteProjectLabel(moduleName, target, labelName);

        // Try bridge first
        std::string bridgeCmd = "LABEL " + moduleName + " " + target + " " + labelName;
        std::string resp;
        if (BridgeQuery(bridgeCmd, resp)) {
            std::cout << resp << "\n";
            return 0;
        }
        
        // Fallback to bat
        return RunGhidraHeadless(moduleName, "LABEL", target, labelName);
    }

    // All remaining commands require an active session
    DWORD pid = 0; std::string pipe;
    if (!RequireAttached(pid, pipe)) return 1;

    if (cmd == "hook" && argc == 3)   return SendCmdExpectReply(pipe, "HOOK " + std::string(argv[2]) + "\n");
    if (cmd == "unhook" && argc == 3) return SendCmdExpectReply(pipe, "UNHOOK " + std::string(argv[2]) + "\n");
    if (cmd == "callnow" && argc == 3) return SendCmdExpectReply(pipe, "CALLNOW " + std::string(argv[2]) + "\n");
    if (cmd == "call" && argc == 4)   return SendCmdExpectReply(pipe, "CALL " + std::string(argv[2]) + " " + std::string(argv[3]) + "\n");
    if (cmd == "calljson") {
        if (argc == 3) return SendCmdExpectReply(pipe, "CALLJSON  " + std::string(argv[2]) + "\n");
        if (argc == 4) return SendCmdExpectReply(pipe, "CALLJSON " + std::string(argv[2]) + " " + std::string(argv[3]) + "\n");
    }
    if (cmd == "setmax" && argc == 3)  return SendCmdExpectReply(pipe, "SETMAX " + std::string(argv[2]) + "\n");
    if (cmd == "read" && argc == 4)   return SendCmdExpectReply(pipe, "READ " + std::string(argv[2]) + " " + std::string(argv[3]) + "\n");
    if (cmd == "write" && argc == 4)  return SendCmdExpectReply(pipe, "WRITE " + std::string(argv[2]) + " " + std::string(argv[3]) + "\n");
    if (cmd == "deref" && argc == 4)   return SendCmdExpectReply(pipe, "DEREF " + std::string(argv[2]) + " " + std::string(argv[3]) + "\n");
    if (cmd == "chain" && argc == 5)   return SendCmdExpectReply(pipe, "CHAIN " + std::string(argv[2]) + " " + std::string(argv[3]) + " " + std::string(argv[4]) + "\n");
    if (cmd == "vtable" && argc == 4)  return SendCmdExpectReply(pipe, "VTABLE " + std::string(argv[2]) + " " + std::string(argv[3]) + "\n");

    if (cmd == "bp" && argc >= 3) {
        std::string line = "BP";
        for (int i = 2; i < argc; i++) { line += " "; line += argv[i]; }
        return SendCmdExpectReply(pipe, line + "\n");
    }
    if (cmd == "bpclear" && argc == 3) return SendCmdExpectReply(pipe, "BPCLEAR " + std::string(argv[2]) + "\n");
    if (cmd == "resume")               return SendCmdExpectReply(pipe, "RESUME\n");
    if (cmd == "status")               return SendCmdExpectReply(pipe, "STATUS\n");
    if (cmd == "join" && argc == 6)    return SendCmdExpectReply(pipe, "SIMJOIN " + std::string(argv[2]) + " " + std::string(argv[3]) + " " + std::string(argv[4]) + " " + std::string(argv[5]) + "\n");

    if (cmd == "getlogs") {
        return DoGetLogs(pipe) ? 0 : 1;
    }

    if (cmd == "watch") {
        int intervalMs = 500;
        if (argc >= 3) {
            int v = atoi(argv[2]);
            if (v > 0) intervalMs = v;
        }
        return DoWatch(pipe, intervalMs);
    }
#else
    // Live-session + Ghidra-bridge verbs are dropped in this build. Give them an
    // explicit "not supported" rather than a bare usage dump so a script can tell
    // an unavailable feature from a typo.
    {
        static const char* kLiveVerbs[] = {
            "attach", "detach", "hook", "unhook", "callnow", "call", "calljson",
            "setmax", "read", "write", "deref", "chain", "vtable", "bp", "bpclear",
            "resume", "status", "join", "getlogs", "watch",
            "xref", "entry", "imports", "exports", "callees", "findstr", "funcs",
            "calltree", "callpath", "label", nullptr };
        for (int i = 0; kLiveVerbs[i]; ++i)
            if (cmd == kLiveVerbs[i]) { std::cerr << "not supported in this build\n"; return 2; }
    }
#endif // !RM_NO_LIVE (live / bridge verb tail)

    // A known verb that fell through (too few arguments), or an unknown word.
    return rmhelp::IsKnownVerb(cmd.c_str()) ? rmhelp::UsageError(cmd.c_str()) : rmhelp::UnknownVerb(cmd.c_str());
}
