// win/OsWin.cpp -- see live/OsWin.h.
#include "live/OsWin.h"
#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <algorithm>
#include <map>
#include <mutex>

namespace liveos {

namespace {
std::string Utf8(const wchar_t* w, int n = -1) {
    if (!w || !n || (n < 0 && !*w)) return "";
    int len = WideCharToMultiByte(CP_UTF8, 0, w, n, nullptr, 0, nullptr, nullptr);
    std::string s((size_t)std::max(len, 0), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w, n, s.data(), len, nullptr, nullptr);
    if (n < 0 && !s.empty()) s.pop_back();
    return s;
}
std::wstring Wide(const std::string& s) {
    if (s.empty()) return L"";
    int len = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w((size_t)len, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), len);
    return w;
}
template <class F> F Proc_(const wchar_t* dll, const char* name) {
    HMODULE m = GetModuleHandleW(dll);
    return m ? (F)(void*)GetProcAddress(m, name) : nullptr;
}

// One open handle per process, kept: the scanner and the freezer read thousands of times a second. Read and write
// rights are opened apart, so a process that only allows reading is still readable.
class Handles {
public:
    HANDLE get(int pid, bool write) {
        if (!pid) return nullptr;
        std::lock_guard<std::mutex> g(mu_);
        auto key = std::make_pair(pid, write);
        auto it = h_.find(key);
        if (it != h_.end()) {
            // an exited process's id can come back as another program: its old handle must not be used for it
            if (WaitForSingleObject(it->second, 0) != WAIT_OBJECT_0) return it->second;
            CloseHandle(it->second); h_.erase(it);
        }
        DWORD want = SYNCHRONIZE | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION;
        if (write) want |= PROCESS_VM_WRITE | PROCESS_VM_OPERATION;
        HANDLE h = OpenProcess(want, FALSE, (DWORD)pid);
        if (h) h_[key] = h;
        return h;
    }
private:
    std::mutex mu_; std::map<std::pair<int, bool>, HANDLE> h_;
};
Handles g_handles;

// \Device\HarddiskVolume3\dir\x.dll -> C:\dir\x.dll
std::string DrivePath(const std::wstring& dev) {
    static std::mutex mu; static std::map<std::wstring, std::string> cache;
    std::lock_guard<std::mutex> g(mu);
    auto it = cache.find(dev); if (it != cache.end()) return it->second;
    std::string out = Utf8(dev.c_str());
    if (dev.compare(0, 12, L"\\Device\\Mup\\") == 0) out = Utf8((L"\\" + dev.substr(11)).c_str());
    for (wchar_t d = L'A'; d <= L'Z'; ++d) {
        wchar_t name[3] = { d, L':', 0 }, t[1024];
        if (!QueryDosDeviceW(name, t, 1024)) continue;
        size_t n = wcslen(t);
        if (n && dev.size() > n && _wcsnicmp(dev.c_str(), t, n) == 0 && dev[n] == L'\\') { out = Utf8((name + dev.substr(n)).c_str()); break; }
    }
    if (out.compare(0, 4, "\\??\\") == 0) out = out.substr(4);
    cache[dev] = out;
    return out;
}

std::string Perm(const MEMORY_BASIC_INFORMATION& m) {
    std::string p = "---";
    DWORD x = m.Protect & 0xFF;
    if (!(m.Protect & PAGE_GUARD)) switch (x) {
        case PAGE_READONLY: p = "r--"; break;
        case PAGE_READWRITE: case PAGE_WRITECOPY: p = "rw-"; break;
        case PAGE_EXECUTE: p = "--x"; break;
        case PAGE_EXECUTE_READ: p = "r-x"; break;
        case PAGE_EXECUTE_READWRITE: case PAGE_EXECUTE_WRITECOPY: p = "rwx"; break;
        default: break;
    }
    return p + (m.Type == MEM_MAPPED ? 's' : 'p');
}

// CommandLineToArgvW's rules, backwards
void Quote(std::wstring& out, const std::wstring& a) {
    if (!out.empty()) out += L' ';
    if (!a.empty() && a.find_first_of(L" \t\n\v\"") == std::wstring::npos) { out += a; return; }
    out += L'"';
    size_t bs = 0;
    for (wchar_t c : a) {
        if (c == L'\\') { ++bs; continue; }
        out.append(c == L'"' ? bs * 2 + 1 : bs, L'\\'); bs = 0;
        out += c;
    }
    out.append(bs * 2, L'\\');
    out += L'"';
}

struct ClientId { HANDLE pid, tid; };
struct BasicInfo { LONG exit; void* teb; ClientId id; ULONG_PTR affinity; LONG prio, base; };
using NtQit = LONG(NTAPI*)(HANDLE, int, void*, ULONG, ULONG*);
}   // namespace

std::string ErrText(unsigned long code) {
    wchar_t b[512]; DWORD n = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, code, 0, b, 512, nullptr);
    while (n && (b[n - 1] == L'\r' || b[n - 1] == L'\n' || b[n - 1] == L'.' || b[n - 1] == L' ')) --n;
    std::string s = Utf8(b, (int)n);
    return (s.empty() ? "error" : s) + " (" + std::to_string(code) + ")";
}

void EnableDebugPrivilege() {
    static std::once_flag once;
    std::call_once(once, [] {
        HANDLE t; if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &t)) return;
        TOKEN_PRIVILEGES p{}; p.PrivilegeCount = 1; p.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        if (LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &p.Privileges[0].Luid)) AdjustTokenPrivileges(t, FALSE, &p, 0, nullptr, nullptr);
        CloseHandle(t);
    });
}

// ---- memory --------------------------------------------------------------------------------------------------------
size_t Read(int pid, uint64_t a, void* dst, size_t n) {
    HANDLE h = g_handles.get(pid, false); if (!h || !n) return 0;
    SIZE_T got = 0;
    if (ReadProcessMemory(h, (void*)a, dst, n, &got)) return got;
    // Part of the range is unreadable: Windows may report nothing at all. Go page by page up to the hole.
    size_t done = 0;
    while (done < n) {
        size_t k = std::min<size_t>(n - done, 0x1000 - ((a + done) & 0xFFF)); got = 0;
        if (!ReadProcessMemory(h, (void*)(a + done), (char*)dst + done, k, &got)) break;
        done += got; if (got < k) break;
    }
    return done;
}

bool Write(int pid, uint64_t a, const void* src, size_t n) {
    HANDLE h = g_handles.get(pid, true); if (!h || !n) return false;
    SIZE_T put = 0;
    bool ok = WriteProcessMemory(h, (void*)a, src, n, &put) && put == n;
    if (!ok) {   // read-only pages: open each run of pages, write, put its rights back
        size_t done = 0; ok = true;
        while (ok && done < n) {
            MEMORY_BASIC_INFORMATION m{};
            if (!VirtualQueryEx(h, (void*)(a + done), &m, sizeof m) || m.State != MEM_COMMIT) { ok = false; break; }
            size_t k = (size_t)std::min<uint64_t>(n - done, (uint64_t)m.BaseAddress + m.RegionSize - (a + done));
            bool x = (m.Protect & 0xF0) != 0, img = m.Type == MEM_IMAGE;
            DWORD open = x ? (img ? PAGE_EXECUTE_WRITECOPY : PAGE_EXECUTE_READWRITE) : (img ? PAGE_WRITECOPY : PAGE_READWRITE), old = 0;
            if (!VirtualProtectEx(h, (void*)(a + done), k, open, &old)) { ok = false; break; }
            ok = WriteProcessMemory(h, (void*)(a + done), (const char*)src + done, k, &put) && put == k;
            DWORD t; VirtualProtectEx(h, (void*)(a + done), k, old, &t);
            done += k;
        }
    }
    if (ok) FlushInstructionCache(h, (void*)a, n);
    return ok;
}

std::vector<Region> Regions(int pid) {
    std::vector<Region> v; HANDLE h = g_handles.get(pid, false); if (!h) return v;
    MEMORY_BASIC_INFORMATION m{}; uint64_t a = 0;
    void* lastAlloc = nullptr; std::string lastPath;
    while (VirtualQueryEx(h, (void*)a, &m, sizeof m) == sizeof m) {
        uint64_t lo = (uint64_t)m.BaseAddress, hi = lo + m.RegionSize;
        if (hi <= a) break;
        if (m.State == MEM_COMMIT) {
            std::string path;
            if (m.Type != MEM_PRIVATE) {
                if (m.AllocationBase != lastAlloc) {
                    wchar_t b[1024]; DWORD n = GetMappedFileNameW(h, m.BaseAddress, b, 1024);
                    lastPath = n ? DrivePath(std::wstring(b, n)) : ""; lastAlloc = m.AllocationBase;
                }
                path = lastPath;
            }
            v.push_back({ lo, hi, Perm(m), path });
        }
        a = hi;
    }
    return v;
}

std::vector<std::pair<uint64_t, uint64_t>> FreeGaps(int pid) {
    std::vector<std::pair<uint64_t, uint64_t>> v; HANDLE h = g_handles.get(pid, false); if (!h) return v;
    MEMORY_BASIC_INFORMATION m{}; uint64_t a = 0x10000;
    while (VirtualQueryEx(h, (void*)a, &m, sizeof m) == sizeof m) {
        uint64_t lo = std::max<uint64_t>((uint64_t)m.BaseAddress, 0x10000), hi = (uint64_t)m.BaseAddress + m.RegionSize;
        if (hi <= a) break;
        if (m.State == MEM_FREE && hi > lo) v.push_back({ lo, hi });
        a = hi;
    }
    return v;
}

std::string OpenProblem(int pid) {
    EnableDebugPrivilege();
    if (g_handles.get(pid, false)) return "";
    DWORD e = GetLastError();
    std::string s = "Windows does not let this program read process " + std::to_string(pid) + ": " + ErrText(e);
    if (e == ERROR_ACCESS_DENIED) s += ". Run this program as administrator (a protected or anti-cheat process stays closed even then)";
    return s;
}

uint64_t Alloc(int pid, uint64_t at, uint64_t size, std::string& err) {
    HANDLE h = g_handles.get(pid, true); if (!h) { err = ErrText(GetLastError()); return 0; }
    void* p = VirtualAllocEx(h, (void*)at, size, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    if (!p) err = "VirtualAllocEx: " + ErrText(GetLastError());
    return (uint64_t)p;
}
bool Free(int pid, uint64_t at, std::string& err) {
    HANDLE h = g_handles.get(pid, true); if (!h) { err = ErrText(GetLastError()); return false; }
    if (VirtualFreeEx(h, (void*)at, 0, MEM_RELEASE)) return true;
    err = "VirtualFreeEx: " + ErrText(GetLastError()); return false;
}
bool Protect(int pid, uint64_t at, uint64_t size, bool r, bool w, bool x, std::string& err) {
    HANDLE h = g_handles.get(pid, true); if (!h) { err = ErrText(GetLastError()); return false; }
    uint64_t end = at + size;
    while (at < end) {   // VirtualProtect takes one allocation at a time
        MEMORY_BASIC_INFORMATION m{};
        if (!VirtualQueryEx(h, (void*)at, &m, sizeof m) || m.State != MEM_COMMIT) { err = "no memory there"; return false; }
        uint64_t k = std::min(end, (uint64_t)m.BaseAddress + m.RegionSize) - at;
        bool cow = m.Type == MEM_IMAGE;   // an image's writable pages are copy-on-write
        DWORD p = x ? (w ? (cow ? PAGE_EXECUTE_WRITECOPY : PAGE_EXECUTE_READWRITE) : r ? PAGE_EXECUTE_READ : PAGE_EXECUTE)
                    : (w ? (cow ? PAGE_WRITECOPY : PAGE_READWRITE) : r ? PAGE_READONLY : PAGE_NOACCESS), old = 0;
        if (!VirtualProtectEx(h, (void*)at, k, p, &old)) { err = "VirtualProtectEx: " + ErrText(GetLastError()); return false; }
        at += k;
    }
    return true;
}

// ---- processes and threads -----------------------------------------------------------------------------------------
std::vector<Proc> Procs() {
    EnableDebugPrivilege();
    std::vector<Proc> v; HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); if (s == INVALID_HANDLE_VALUE) return v;
    PROCESSENTRY32W e{}; e.dwSize = sizeof e;
    for (BOOL ok = Process32FirstW(s, &e); ok; ok = Process32NextW(s, &e)) {
        if (e.th32ProcessID == GetCurrentProcessId()) continue;
        HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, e.th32ProcessID); if (!h) continue;
        wchar_t path[1024]; DWORD n = 1024;
        std::string name = Utf8(e.szExeFile), full = QueryFullProcessImageNameW(h, 0, path, &n) ? Utf8(path, (int)n) : name;
        CloseHandle(h);
        v.push_back({ (int)e.th32ProcessID, name, full });
    }
    CloseHandle(s);
    return v;
}

std::string ThreadName(void* th) {
    using F = HRESULT(WINAPI*)(HANDLE, PWSTR*);
    static F f = [] { F x = Proc_<F>(L"kernel32.dll", "GetThreadDescription"); return x ? x : Proc_<F>(L"kernelbase.dll", "GetThreadDescription"); }();
    PWSTR w = nullptr; if (!f || FAILED(f(th, &w)) || !w) return "";
    std::string s = Utf8(w); LocalFree(w); return s;
}
uint64_t ThreadTeb(void* th) {
    static NtQit q = Proc_<NtQit>(L"ntdll.dll", "NtQueryInformationThread");
    BasicInfo b{}; return q && q(th, 0, &b, sizeof b, nullptr) >= 0 ? (uint64_t)b.teb : 0;
}

std::vector<Thread> Threads(int pid) {
    std::vector<Thread> v; HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0); if (s == INVALID_HANDLE_VALUE) return v;
    THREADENTRY32 e{}; e.dwSize = sizeof e;
    for (BOOL ok = Thread32First(s, &e); ok; ok = Thread32Next(s, &e)) {
        if (e.th32OwnerProcessID != (DWORD)pid) continue;
        Thread t{ (int)e.th32ThreadID, "", "", 0, 0 };
        HANDLE h = OpenThread(THREAD_QUERY_INFORMATION | THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME, FALSE, e.th32ThreadID);
        if (h) {
            t.name = ThreadName(h);
            DWORD prev = SuspendThread(h);   // its count was above 0: somebody keeps it suspended
            if (prev != (DWORD)-1) {
                CONTEXT c; c.ContextFlags = CONTEXT_CONTROL;
                if (GetThreadContext(h, &c)) { t.sp = c.Rsp; t.pc = c.Rip; }
                ResumeThread(h);
                t.state = prev ? "T" : "S";
            }
            CloseHandle(h);
        }
        v.push_back(t);
    }
    CloseHandle(s);
    std::sort(v.begin(), v.end(), [](const Thread& a, const Thread& b) { return a.tid < b.tid; });
    return v;
}

std::string FilePath(void* f) {
    wchar_t b[1024]; DWORD n = GetFinalPathNameByHandleW(f, b, 1024, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (!n || n >= 1024) return "";
    std::string s = Utf8(b, (int)n);
    if (s.compare(0, 8, "\\\\?\\UNC\\") == 0) return "\\" + s.substr(7);
    return s.compare(0, 4, "\\\\?\\") == 0 ? s.substr(4) : s;
}

int FindPid(const std::string& want) {
    if (!want.empty() && want.find_first_not_of("0123456789") == std::string::npos) return atoi(want.c_str());
    auto same = [](const std::string& a, const std::string& b) { return _stricmp(a.c_str(), b.c_str()) == 0; };
    int best = 0; ULONGLONG when = 0;
    for (auto& p : Procs()) {
        if (!same(p.name, want) && !same(p.name, want + ".exe") && !same(p.cmd, want)) continue;
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)p.pid); if (!h) continue;
        FILETIME c{}, x, k, u; GetProcessTimes(h, &c, &x, &k, &u); CloseHandle(h);
        ULONGLONG t = ((ULONGLONG)c.dwHighDateTime << 32) | c.dwLowDateTime;
        if (!best || t >= when) { best = p.pid; when = t; }
    }
    return best;
}
std::string NameOfThread(int tid) {
    HANDLE h = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)tid); if (!h) return "";
    std::string s = ThreadName(h); CloseHandle(h); return s;
}

bool WriteDump(int pid, const std::string& out, std::string& err) {
    using F = BOOL(WINAPI*)(HANDLE, DWORD, HANDLE, int, void*, void*, void*);
    HMODULE m = LoadLibraryExW(L"dbghelp.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    F f = m ? (F)(void*)GetProcAddress(m, "MiniDumpWriteDump") : nullptr;
    if (!f) { err = "dbghelp.dll has no MiniDumpWriteDump"; return false; }
    EnableDebugPrivilege();
    HANDLE p = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_DUP_HANDLE | PROCESS_VM_OPERATION, FALSE, (DWORD)pid);
    if (!p) { err = "cannot open process " + std::to_string(pid) + ": " + ErrText(GetLastError()); return false; }
    HANDLE o = CreateFileW(Wide(out).c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (o == INVALID_HANDLE_VALUE) { err = "cannot write " + out + ": " + ErrText(GetLastError()); CloseHandle(p); return false; }
    // full memory | handles | unloaded modules | memory info | thread info | skip what cannot be read
    const int kind = 0x2 | 0x4 | 0x20 | 0x800 | 0x1000 | 0x20000;
    bool ok = f(p, (DWORD)pid, o, kind, nullptr, nullptr, nullptr); DWORD e = GetLastError();
    CloseHandle(o); CloseHandle(p);
    if (!ok) { err = "MiniDumpWriteDump: " + ErrText(e & 0xFFFF); DeleteFileW(Wide(out).c_str()); }
    return ok;
}

// ---- start a program -----------------------------------------------------------------------------------------------
bool Spawn(const SpawnArgs& a, unsigned long flags, int& pid, std::string& err) {
    std::wstring cl; for (auto& x : a.argv) Quote(cl, Wide(x));
    if (cl.empty()) { err = "no program given"; return false; }
    // our environment with the additions; names are compared without case and the block is sorted that way
    auto less = [](const std::wstring& x, const std::wstring& y) { return _wcsicmp(x.c_str(), y.c_str()) < 0; };
    std::map<std::wstring, std::wstring, decltype(less)> env(less);
    if (wchar_t* e = GetEnvironmentStringsW()) {
        for (wchar_t* p = e; *p; p += wcslen(p) + 1) { std::wstring kv = p; size_t q = kv.find(L'=', 1); if (q != std::wstring::npos) env[kv.substr(0, q)] = kv.substr(q + 1); }
        FreeEnvironmentStringsW(e);
    }
    for (auto& [k, v] : a.env) env[Wide(k)] = Wide(v);
    std::wstring block; for (auto& [k, v] : env) { block += k + L"=" + v; block += L'\0'; }
    block += L'\0';

    STARTUPINFOEXW si{}; si.StartupInfo.cb = sizeof si;
    HANDLE out = INVALID_HANDLE_VALUE, in = INVALID_HANDLE_VALUE; std::vector<char> attrs; HANDLE pass[2];
    flags |= CREATE_UNICODE_ENVIRONMENT;
    if (!a.log.empty()) {
        // only these two handles go to the child: the server's own protocol pipe must not stay open in it
        SECURITY_ATTRIBUTES sa{ sizeof sa, nullptr, TRUE };
        out = CreateFileW(Wide(a.log).c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (out == INVALID_HANDLE_VALUE) { err = "cannot write " + a.log + ": " + ErrText(GetLastError()); return false; }
        in = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES; si.StartupInfo.hStdInput = in; si.StartupInfo.hStdOutput = si.StartupInfo.hStdError = out;
        SIZE_T n = 0; InitializeProcThreadAttributeList(nullptr, 1, 0, &n); attrs.resize(n);
        si.lpAttributeList = (LPPROC_THREAD_ATTRIBUTE_LIST)attrs.data(); pass[0] = out; pass[1] = in;
        if (InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &n)) UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, pass, sizeof pass, nullptr, nullptr);
        flags |= EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW;
    } else { si.StartupInfo.cb = sizeof si.StartupInfo; flags |= CREATE_NEW_CONSOLE; }
    PROCESS_INFORMATION pi{};
    std::wstring cwd = Wide(a.cwd);
    BOOL ok = CreateProcessW(nullptr, cl.data(), nullptr, nullptr, out != INVALID_HANDLE_VALUE, flags, block.data(), cwd.empty() ? nullptr : cwd.c_str(), &si.StartupInfo, &pi);
    DWORD e = GetLastError();
    if (si.lpAttributeList) DeleteProcThreadAttributeList(si.lpAttributeList);
    if (out != INVALID_HANDLE_VALUE) CloseHandle(out);
    if (in != INVALID_HANDLE_VALUE) CloseHandle(in);
    if (!ok) { err = "cannot start " + a.argv[0] + ": " + ErrText(e) + (e == ERROR_ELEVATION_REQUIRED ? ". It needs administrator rights: run this program as administrator" : ""); return false; }
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    pid = (int)pi.dwProcessId;
    return true;
}

} // namespace liveos

// Without this mode the console prints an escape character instead of obeying it (TermSafe.h). The mode belongs to the console, not to
// us, so it is put back at exit.
void rm_win_console_ignore_escapes() {
    static DWORD old[2]; static HANDLE h[2];
    for (int i = 0; i < 2; ++i) {
        h[i] = GetStdHandle(i ? STD_ERROR_HANDLE : STD_OUTPUT_HANDLE);
        if (!h[i] || h[i] == INVALID_HANDLE_VALUE || !GetConsoleMode(h[i], &old[i]) || !(old[i] & 4) || !SetConsoleMode(h[i], old[i] & ~4u)) h[i] = nullptr;
    }
    atexit([] { fflush(stdout); fflush(stderr); for (int i = 1; i >= 0; --i) if (h[i]) SetConsoleMode(h[i], old[i]); });
}
