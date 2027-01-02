// win_process.cpp -- rm_win_extra.h: process spawning, pipes, named mutex, WinHTTP.
// Compiled WITHOUT the rm_win_posix.h force-include (it includes <windows.h>).
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winhttp.h>
#include <io.h>
#include <fcntl.h>
#include <string>
#include <vector>
#include <map>
#include <thread>
#include "rm_win_extra.h"
#include "mem/Mem.h"

namespace rmwin {

static std::wstring Wide(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}
static std::string Utf8(const wchar_t* w, int n) {
    int len = WideCharToMultiByte(CP_UTF8, 0, w, n, nullptr, 0, nullptr, nullptr);
    std::string s((size_t)(len > 0 ? len : 0), '\0');
    if (len > 0) WideCharToMultiByte(CP_UTF8, 0, w, n, &s[0], len, nullptr, nullptr);
    return s;
}

// MSVCRT argv quoting (CommandLineToArgvW rules): backslashes are literal unless
// they precede a quote; quote any arg with whitespace/quotes or that is empty.
static std::wstring QuoteArg(const std::wstring& a, bool always = false) {
    if (!always && !a.empty() && a.find_first_of(L" \t\n\v\"") == std::wstring::npos) return a;
    std::wstring r = L"\"";
    for (size_t i = 0;; ++i) {
        size_t bs = 0;
        while (i < a.size() && a[i] == L'\\') { ++bs; ++i; }
        if (i == a.size()) { r.append(bs * 2, L'\\'); break; }
        if (a[i] == L'"') { r.append(bs * 2 + 1, L'\\'); r += L'"'; }
        else { r.append(bs, L'\\'); r += a[i]; }
    }
    return r + L"\"";
}
// A bare program or library name -> its full path: this program's folder, the system folders, then the absolute entries of PATH.
// CreateProcess and LoadLibrary would also look in the current folder (and before PATH), where a folder somebody sent can hold a
// clang.exe or a unicorn.dll. "" = in none of them.
std::wstring FindTrusted(const std::wstring& name, const wchar_t* ext) {
    std::wstring dirs; wchar_t b[MAX_PATH + 1];
    { std::wstring x = Wide(ExePath()); const size_t s = x.find_last_of(L"\\/"); if (s != std::wstring::npos) dirs = x.substr(0, s) + L";"; }
    if (UINT n = GetSystemDirectoryW(b, MAX_PATH); n && n < MAX_PATH) dirs += std::wstring(b, n) + L";";
    if (UINT n = GetWindowsDirectoryW(b, MAX_PATH); n && n < MAX_PATH) dirs += std::wstring(b, n) + L";";
    std::vector<wchar_t> path(32768); const DWORD pn = GetEnvironmentVariableW(L"PATH", path.data(), (DWORD)path.size());
    std::wstring all(path.data(), pn < path.size() ? pn : 0), one;
    for (size_t i = 0; i <= all.size(); ++i) {
        if (i < all.size() && all[i] != L';') { if (all[i] != L'"') one += all[i]; continue; }
        const bool sep0 = one.size() > 1 && (one[0] == L'\\' || one[0] == L'/'), sep1 = one.size() > 1 && (one[1] == L'\\' || one[1] == L'/');
        if ((one.size() > 2 && one[1] == L':' && (one[2] == L'\\' || one[2] == L'/')) || (sep0 && sep1)) dirs += one + L";";
        one.clear();
    }
    std::vector<wchar_t> out(32768); const DWORD n = SearchPathW(dirs.c_str(), name.c_str(), ext, (DWORD)out.size(), out.data(), nullptr);
    return n && n < out.size() ? std::wstring(out.data(), n) : std::wstring();
}
// The command line, its program resolved by FindTrusted. Empty (and the last error set) when it cannot be started safely.
static std::vector<wchar_t> CmdLine(const std::vector<std::string>& argv) {
    if (argv.empty()) { SetLastError(ERROR_INVALID_PARAMETER); return {}; }
    std::wstring prog = Wide(argv[0]);
    if (prog.find_first_of(L"\\/:") == std::wstring::npos) prog = FindTrusted(prog, L".exe");
    if (prog.empty()) { SetLastError(ERROR_FILE_NOT_FOUND); return {}; }
    std::wstring low = prog; for (auto& ch : low) ch = towlower(ch);
    while (!low.empty() && (low.back() == L'.' || low.back() == L' ')) low.pop_back();
    const bool batch = low.size() > 4 && (low.compare(low.size() - 4, 4, L".bat") == 0 || low.compare(low.size() - 4, 4, L".cmd") == 0);
    std::wstring c = QuoteArg(prog, batch);
    for (size_t i = 1; i < argv.size(); ++i) {
        const std::wstring a = Wide(argv[i]);
        // cmd.exe reads a batch file's arguments as shell text: quoted, only these still mean something to it
        if (batch && a.find_first_of(L"\"%\r\n") != std::wstring::npos) { SetLastError(ERROR_BAD_ARGUMENTS); return {}; }
        c += L' '; c += QuoteArg(a, batch);
    }
    std::vector<wchar_t> v(c.begin(), c.end()); v.push_back(0);
    return v;
}
// Current environment + overrides, as a CREATE_UNICODE_ENVIRONMENT block.
static std::vector<wchar_t> EnvBlock(const std::vector<std::pair<std::string, std::string>>& env) {
    std::map<std::wstring, std::wstring> m;   // key upper-cased for override matching
    std::map<std::wstring, std::wstring> orig;
    wchar_t* e = GetEnvironmentStringsW();
    for (wchar_t* p = e; p && *p; p += wcslen(p) + 1) {
        std::wstring kv = p; size_t eq = kv.find(L'=', 1);
        if (eq == std::wstring::npos) continue;
        std::wstring k = kv.substr(0, eq), K = k; for (auto& ch : K) ch = towupper(ch);
        m[K] = kv; orig[K] = k;
    }
    if (e) FreeEnvironmentStringsW(e);
    for (auto& kv : env) {
        std::wstring k = Wide(kv.first), K = k; for (auto& ch : K) ch = towupper(ch);
        m[K] = k + L"=" + Wide(kv.second);
    }
    std::vector<wchar_t> b;
    for (auto& x : m) { b.insert(b.end(), x.second.begin(), x.second.end()); b.push_back(0); }
    b.push_back(0);
    return b;
}

std::string MachineGuid() {
    char buf[128] = {0}; DWORD n = sizeof buf;
    if (RegGetValueA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography", "MachineGuid", RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
                     nullptr, buf, &n) == ERROR_SUCCESS) return buf;
    return "";
}

std::string ExePath() {
    std::vector<wchar_t> b(32768);
    DWORD n = GetModuleFileNameW(nullptr, b.data(), (DWORD)b.size());
    std::string s = Utf8(b.data(), (int)n);
    for (auto& c : s) if (c == '\\') c = '/';
    return s;
}

bool PidAlive(long pid) {
    HANDLE p = OpenProcess(SYNCHRONIZE, FALSE, (DWORD)pid);
    if (!p) return GetLastError() == ERROR_ACCESS_DENIED;
    DWORD w = WaitForSingleObject(p, 0); CloseHandle(p);
    return w == WAIT_TIMEOUT;
}

void* NamedMutexLock(const char* name, unsigned waitMs) {
    HANDLE h = CreateMutexW(nullptr, FALSE, Wide(name).c_str());
    if (h) WaitForSingleObject(h, waitMs);
    return h;
}
void NamedMutexUnlock(void* h) { if (h) { ReleaseMutex((HANDLE)h); CloseHandle((HANDLE)h); } }

static HANDLE NulHandle(bool write) {
    SECURITY_ATTRIBUTES sa{ sizeof sa, nullptr, TRUE };
    return CreateFileW(L"NUL", write ? GENERIC_WRITE : GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                       OPEN_EXISTING, 0, nullptr);
}

bool SpawnDetached(const std::vector<std::string>& argv, bool idlePriority) {
    STARTUPINFOW si{}; si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = NulHandle(false); si.hStdOutput = NulHandle(true); si.hStdError = NulHandle(true);
    PROCESS_INFORMATION pi{};
    auto cmd = CmdLine(argv);
    DWORD fl = CREATE_NO_WINDOW | DETACHED_PROCESS | (idlePriority ? IDLE_PRIORITY_CLASS : 0);
    BOOL ok = !cmd.empty() && CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, TRUE, fl, nullptr, nullptr, &si, &pi);
    CloseHandle(si.hStdInput); CloseHandle(si.hStdOutput); CloseHandle(si.hStdError);
    if (!ok) return false;
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return true;
}

static HANDLE Dup(HANDLE h) {
    HANDLE d = nullptr;
    if (!h || h == INVALID_HANDLE_VALUE) return nullptr;
    DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &d, 0, TRUE, DUPLICATE_SAME_ACCESS);
    return d;
}

int RunWait(const std::vector<std::string>& argv, const std::vector<std::pair<std::string, std::string>>& env,
            bool stdoutToStderr) {
    fflush(stdout); fflush(stderr);
    STARTUPINFOW si{}; si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES;
    HANDLE err = GetStdHandle(STD_ERROR_HANDLE);
    si.hStdInput = Dup(GetStdHandle(STD_INPUT_HANDLE));
    si.hStdOutput = Dup(stdoutToStderr ? err : GetStdHandle(STD_OUTPUT_HANDLE));
    si.hStdError = Dup(err);
    PROCESS_INFORMATION pi{};
    auto cmd = CmdLine(argv);
    auto envb = EnvBlock(env);
    BOOL ok = !cmd.empty() && CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, TRUE, CREATE_UNICODE_ENVIRONMENT,
                             envb.data(), nullptr, &si, &pi);
    for (HANDLE h : { si.hStdInput, si.hStdOutput, si.hStdError }) if (h) CloseHandle(h);
    if (!ok) { fprintf(stderr, "[ERROR] cannot run %s (error %lu)\n", argv.empty() ? "?" : argv[0].c_str(), GetLastError()); return -1; }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 0; GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return (code & 0xC0000000u) == 0xC0000000u ? 128 : (int)code;
}

int RunFiles(const std::vector<std::string>& argv, const std::string& inFile, const std::string& outFile) {
    SECURITY_ATTRIBUTES sa{ sizeof sa, nullptr, TRUE };
    HANDLE in = CreateFileW(Wide(inFile).c_str(), GENERIC_READ, FILE_SHARE_READ, &sa, OPEN_EXISTING, 0, nullptr);
    HANDLE out = CreateFileW(Wide(outFile).c_str(), GENERIC_WRITE, FILE_SHARE_READ, &sa, CREATE_ALWAYS, 0, nullptr);
    if (in == INVALID_HANDLE_VALUE || out == INVALID_HANDLE_VALUE) {
        if (in != INVALID_HANDLE_VALUE) CloseHandle(in);
        if (out != INVALID_HANDLE_VALUE) CloseHandle(out);
        return -1;
    }
    STARTUPINFOW si{}; si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = in; si.hStdOutput = out; si.hStdError = NulHandle(true);
    PROCESS_INFORMATION pi{};
    auto cmd = CmdLine(argv);
    BOOL ok = !cmd.empty() && CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(in); CloseHandle(out); CloseHandle(si.hStdError);
    if (!ok) return -1;
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 0; GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return (code & 0xC0000000u) == 0xC0000000u ? 128 : (int)code;
}

std::vector<int> RunAllRedirected(const std::vector<std::vector<std::string>>& cmds,
                                  const std::vector<std::string>& files, int jobs) {
    std::vector<int> rc(cmds.size(), -1);
    if (jobs < 1) jobs = 1;
    if (jobs > 64) jobs = 64;                   // WaitForMultipleObjects limit
    std::vector<std::pair<HANDLE, size_t>> live;
    size_t next = 0;
    while (next < cmds.size() || !live.empty()) {
        while (next < cmds.size() && (int)live.size() < jobs && (live.empty() || mem::Fits(0))) {
            SECURITY_ATTRIBUTES sa{ sizeof sa, nullptr, TRUE };
            HANDLE out = CreateFileW(Wide(files[next]).c_str(), GENERIC_WRITE, FILE_SHARE_READ, &sa, CREATE_ALWAYS, 0, nullptr);
            STARTUPINFOW si{}; si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES;
            si.hStdInput = NulHandle(false); si.hStdOutput = out; si.hStdError = out;
            PROCESS_INFORMATION pi{};
            auto cmd = CmdLine(cmds[next]);
            BOOL ok = !cmd.empty() && CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
            CloseHandle(si.hStdInput); if (out != INVALID_HANDLE_VALUE) CloseHandle(out);
            if (ok) { CloseHandle(pi.hThread); live.push_back({ pi.hProcess, next }); }
            else rc[next] = 127;
            ++next;
        }
        if (live.empty()) continue;
        std::vector<HANDLE> hs; for (auto& l : live) hs.push_back(l.first);
        DWORD w = WaitForMultipleObjects((DWORD)hs.size(), hs.data(), FALSE, INFINITE);
        if (w >= WAIT_OBJECT_0 + hs.size()) break;
        size_t i = w - WAIT_OBJECT_0;
        DWORD code = 0; GetExitCodeProcess(live[i].first, &code);
        rc[live[i].second] = (code & 0xC0000000u) == 0xC0000000u ? 128 : (int)code;
        CloseHandle(live[i].first); live.erase(live.begin() + (long)i);
    }
    return rc;
}

bool SpawnPiped(const std::vector<std::string>& argv, Child& c, bool quiet) {
    fflush(stdout); fflush(stderr);
    SECURITY_ATTRIBUTES sa{ sizeof sa, nullptr, TRUE };
    HANDLE inR, inW, outR, outW;
    if (!CreatePipe(&inR, &inW, &sa, 1 << 16)) return false;
    if (!CreatePipe(&outR, &outW, &sa, 1 << 16)) { CloseHandle(inR); CloseHandle(inW); return false; }
    SetHandleInformation(inW, HANDLE_FLAG_INHERIT, 0);      // our ends stay ours
    SetHandleInformation(outR, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si{}; si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = inR; si.hStdOutput = outW; si.hStdError = quiet ? NulHandle(true) : Dup(GetStdHandle(STD_ERROR_HANDLE));
    PROCESS_INFORMATION pi{};
    auto cmd = CmdLine(argv);
    BOOL ok = !cmd.empty() && CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, TRUE, 0, nullptr, nullptr, &si, &pi);
    CloseHandle(inR); CloseHandle(outW); if (si.hStdError) CloseHandle(si.hStdError);
    if (!ok) { CloseHandle(inW); CloseHandle(outR); return false; }
    CloseHandle(pi.hThread);
    c.proc = pi.hProcess;
    c.to = _open_osfhandle((intptr_t)inW, _O_WRONLY | _O_BINARY);
    c.from = _open_osfhandle((intptr_t)outR, _O_RDONLY | _O_BINARY);
    return c.to >= 0 && c.from >= 0;
}

long PipeAvailable(int fd) {
    HANDLE h = (HANDLE)_get_osfhandle(fd);
    DWORD avail = 0;
    if (h == INVALID_HANDLE_VALUE || !PeekNamedPipe(h, nullptr, 0, nullptr, &avail, nullptr)) return -1;
    return (long)avail;
}

void KillChild(Child& c) { if (c.proc) TerminateProcess((HANDLE)c.proc, 9); }

int WaitChild(Child& c, bool& crashed) {
    crashed = false;
    if (!c.proc) return -1;
    WaitForSingleObject((HANDLE)c.proc, INFINITE);
    DWORD code = 0; GetExitCodeProcess((HANDLE)c.proc, &code);
    crashed = (code & 0xC0000000u) == 0xC0000000u;
    return (int)code;
}

void CloseChild(Child& c) {
    if (c.to >= 0) _close(c.to);
    if (c.from >= 0) _close(c.from);
    if (c.proc) CloseHandle((HANDLE)c.proc);
    c.to = c.from = -1; c.proc = nullptr;
}

// WinHTTP pools connections per session handle and handles chunked framing and
// keep-alive itself, so the session/connect handles are the only per-thread state.
bool HttpsRequest(const std::string& host, int port, const std::string& path, const std::string& apiKey,
                  const std::string& body, bool isGet, int& status, std::string& respBody,
                  std::string& err, int& retryAfter, bool tls) {
    status = 0; respBody.clear(); err.clear(); retryAfter = 0;
    struct Sess {
        HINTERNET h = nullptr, c = nullptr;
        ~Sess() { if (c) WinHttpCloseHandle(c); if (h) WinHttpCloseHandle(h); }
    };
    static thread_local Sess s;
    static thread_local std::string boundHost;
    if (!s.h) {
        s.h = WinHttpOpen(L"ReverseMe/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                          WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (!s.h) { err = "WinHttpOpen failed (" + std::to_string(GetLastError()) + ")"; return false; }
        WinHttpSetTimeouts(s.h, 15000, 15000, 30000, 30000);
    }
    const std::string bound = host + ":" + std::to_string(port) + (tls ? "s" : "");
    if (!s.c || boundHost != bound) {
        if (s.c) WinHttpCloseHandle(s.c);
        s.c = WinHttpConnect(s.h, Wide(host).c_str(), (INTERNET_PORT)port, 0);
        if (!s.c) { err = "WinHttpConnect failed (" + std::to_string(GetLastError()) + ")"; return false; }
        boundHost = bound;
    }
    HINTERNET req = WinHttpOpenRequest(s.c, isGet ? L"GET" : L"POST", Wide(path).c_str(), nullptr,
                                       WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, tls ? WINHTTP_FLAG_SECURE : 0);
    if (!req) { err = "WinHttpOpenRequest failed (" + std::to_string(GetLastError()) + ")"; return false; }
    // "Header-Name: value" is sent as that header (JevClient.h AuthHeaderLine); anything else is a bearer token
    bool rawHdr = false; { size_t c = apiKey.find(": "); rawHdr = c != std::string::npos && c > 0;
        for (size_t i = 0; rawHdr && i < c; ++i) if (!isalnum((unsigned char)apiKey[i]) && apiKey[i] != '-') rawHdr = false; }
    std::wstring headers = (apiKey.empty() ? std::wstring() : rawHdr ? Wide(apiKey) + L"\r\n" : L"Authorization: Bearer " + Wide(apiKey) + L"\r\n") + L"Accept: application/json\r\n";
    if (!isGet) headers += L"Content-Type: application/json\r\n";
    BOOL ok = WinHttpSendRequest(req, headers.c_str(), (DWORD)-1L,
                                 isGet ? WINHTTP_NO_REQUEST_DATA : (LPVOID)body.data(),
                                 isGet ? 0 : (DWORD)body.size(), isGet ? 0 : (DWORD)body.size(), 0);
    if (ok) ok = WinHttpReceiveResponse(req, nullptr);
    if (!ok) {
        err = "request to " + host + path + " failed (" + std::to_string(GetLastError()) + ")";
        WinHttpCloseHandle(req); return false;
    }
    DWORD code = 0, sz = sizeof code;
    WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX,
                        &code, &sz, WINHTTP_NO_HEADER_INDEX);
    status = (int)code;
    DWORD ra = 0; sz = sizeof ra;
    retryAfter = WinHttpQueryHeaders(req, WINHTTP_QUERY_RETRY_AFTER | WINHTTP_QUERY_FLAG_NUMBER,
                                     WINHTTP_HEADER_NAME_BY_INDEX, &ra, &sz, WINHTTP_NO_HEADER_INDEX) ? (int)ra : 0;
    for (;;) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(req, &avail) || avail == 0) break;
        std::string chunk(avail, '\0');
        DWORD got = 0;
        if (!WinHttpReadData(req, &chunk[0], avail, &got) || got == 0) break;
        respBody.append(chunk, 0, got);
    }
    WinHttpCloseHandle(req);
    return true;
}

// `sdk refbuild`: argv in cwd with extra env vars, stdout and stderr captured separately (one reader
// thread per pipe so a child filling either pipe never blocks). Exit code; -1 = could not start.
int RunCapture(const std::vector<std::string>& argv, const std::string& cwd,
               const std::vector<std::pair<std::string, std::string>>& env, std::string& out, std::string& err) {
    out.clear(); err.clear();
    SECURITY_ATTRIBUTES sa{ sizeof sa, nullptr, TRUE };
    HANDLE r1 = nullptr, w1 = nullptr, r2 = nullptr, w2 = nullptr;
    if (!CreatePipe(&r1, &w1, &sa, 0)) { err = "CreatePipe failed"; return -1; }
    if (!CreatePipe(&r2, &w2, &sa, 0)) { CloseHandle(r1); CloseHandle(w1); err = "CreatePipe failed"; return -1; }
    SetHandleInformation(r1, HANDLE_FLAG_INHERIT, 0); SetHandleInformation(r2, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si{}; si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = NulHandle(false); si.hStdOutput = w1; si.hStdError = w2;
    PROCESS_INFORMATION pi{};
    auto cmd = CmdLine(argv);
    auto envb = EnvBlock(env);
    std::wstring wcwd = Wide(cwd);
    BOOL ok = !cmd.empty() && CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                             envb.data(), cwd.empty() ? nullptr : wcwd.c_str(), &si, &pi);
    CloseHandle(si.hStdInput); CloseHandle(w1); CloseHandle(w2);
    if (!ok) {
        err = "cannot run " + (argv.empty() ? std::string("?") : argv[0]) + " (error " + std::to_string(GetLastError()) + ")";
        CloseHandle(r1); CloseHandle(r2); return -1;
    }
    auto drain = [](HANDLE h, std::string* s) { char b[8192]; DWORD n = 0; while (ReadFile(h, b, sizeof b, &n, nullptr) && n) s->append(b, n); };
    std::thread t1(drain, r1, &out), t2(drain, r2, &err);
    t1.join(); t2.join(); CloseHandle(r1); CloseHandle(r2);
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 0; GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return (code & 0xC0000000u) == 0xC0000000u ? 128 : (int)code;
}

// One GET (WinHTTP follows redirects itself). true = a 200 response, its body in `body`.
bool HttpGet(const std::string& url, const std::string& userAgent, std::string& body, std::string& err) {
    body.clear(); err.clear();
    std::wstring wu = Wide(url);
    URL_COMPONENTS uc{}; uc.dwStructSize = sizeof uc;
    uc.dwHostNameLength = (DWORD)-1; uc.dwUrlPathLength = (DWORD)-1; uc.dwExtraInfoLength = (DWORD)-1;
    if (!WinHttpCrackUrl(wu.c_str(), 0, 0, &uc)) { err = "bad URL"; return false; }
    std::wstring host(uc.lpszHostName, uc.dwHostNameLength), path(uc.lpszUrlPath, uc.dwUrlPathLength);
    if (uc.lpszExtraInfo) path += std::wstring(uc.lpszExtraInfo, uc.dwExtraInfoLength);
    if (path.empty()) path = L"/";
    HINTERNET h = WinHttpOpen(Wide(userAgent).c_str(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!h) { err = "WinHttpOpen failed (" + std::to_string(GetLastError()) + ")"; return false; }
    WinHttpSetTimeouts(h, 60000, 60000, 60000, 60000);
    HINTERNET c = WinHttpConnect(h, host.c_str(), uc.nPort, 0);
    HINTERNET req = c ? WinHttpOpenRequest(c, L"GET", path.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                           uc.nScheme == INTERNET_SCHEME_HTTPS ? WINHTTP_FLAG_SECURE : 0) : nullptr;
    bool ok = req && WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
              WinHttpReceiveResponse(req, nullptr);
    if (!ok) err = "request failed (" + std::to_string(GetLastError()) + ")";
    else {
        DWORD code = 0, sz = sizeof code;
        WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &code, &sz, WINHTTP_NO_HEADER_INDEX);
        for (;;) {
            DWORD avail = 0, got = 0;
            if (!WinHttpQueryDataAvailable(req, &avail) || avail == 0) break;
            std::string chunk(avail, '\0');
            if (!WinHttpReadData(req, &chunk[0], avail, &got) || got == 0) break;
            body.append(chunk, 0, got);
        }
        if (code != 200) { err = "HTTP Error " + std::to_string(code); ok = false; }
    }
    if (req) WinHttpCloseHandle(req);
    if (c) WinHttpCloseHandle(c);
    WinHttpCloseHandle(h);
    return ok;
}

} // namespace rmwin
