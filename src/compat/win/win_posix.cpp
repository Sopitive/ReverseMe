// win_posix.cpp -- Win32 implementations behind rm_win_posix.h (Windows build only).
// This is the one TU that includes <windows.h>; build.sh compiles it WITHOUT the
// rm_win_posix.h force-include so the Win32 typedefs never meet platform_compat.h's.
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <psapi.h>
#include "rm_win_posix.h"
#include "dirent.h"
#include "pthread.h"
#include <string>
#include <vector>
#include <thread>
#include <mutex>
#include <chrono>

namespace rmwin { std::wstring FindTrusted(const std::wstring& name, const wchar_t* ext); }   // win_process.cpp

static std::string Utf8(const wchar_t* w, int n = -1) {
    if (!w) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, w, n, nullptr, 0, nullptr, nullptr);
    std::string s((size_t)(len > 0 ? len : 0), '\0');
    if (len > 0) WideCharToMultiByte(CP_UTF8, 0, w, n, &s[0], len, nullptr, nullptr);
    if (n == -1 && !s.empty() && s.back() == 0) s.pop_back();
    return s;
}
static std::wstring Wide(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}
static std::string Slashes(std::string s) { for (auto& c : s) if (c == '\\') c = '/'; return s; }

static std::string rmwin_exe_path_str() {
    std::vector<wchar_t> b(32768);
    DWORD n = GetModuleFileNameW(nullptr, b.data(), (DWORD)b.size());
    return Slashes(Utf8(b.data(), (int)n));
}

extern "C" {

// readlink("/proc/self/exe") is how the sources find their own executable;
// that is the only link they ever read.
int rmwin_readlink(const char* path, char* buf, size_t n) {
    if (!path || strcmp(path, "/proc/self/exe") != 0) { errno = EINVAL; return -1; }
    std::string p = rmwin_exe_path_str();
    size_t k = p.size() < n ? p.size() : n;
    memcpy(buf, p.data(), k);
    return (int)k;
}

int rmwin_usleep(unsigned long long us) { std::this_thread::sleep_for(std::chrono::microseconds(us)); return 0; }
int rmwin_setenv(const char* k, const char* v, int overwrite) {
    if (!overwrite && getenv(k)) return 0;
    return _putenv_s(k, v ? v : "") == 0 ? 0 : -1;
}
int rmwin_unsetenv(const char* k) { return _putenv_s(k, "") == 0 ? 0 : -1; }

char* rmwin_mkdtemp(char* tmpl) {
    size_t L = strlen(tmpl);
    if (L < 6 || strcmp(tmpl + L - 6, "XXXXXX") != 0) { errno = EINVAL; return nullptr; }
    static const char cs[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    unsigned long long seed = GetTickCount64() ^ ((unsigned long long)GetCurrentProcessId() << 20);
    for (int tries = 0; tries < 100; ++tries) {
        for (int i = 0; i < 6; ++i) { seed = seed * 6364136223846793005ull + 1442695040888963407ull; tmpl[L - 6 + i] = cs[(seed >> 33) % 36]; }
        if (_mkdir(tmpl) == 0) return tmpl;
        if (errno != EEXIST) return nullptr;
    }
    return nullptr;
}
int rmwin_mkstemp(char* tmpl) {
    size_t L = strlen(tmpl);
    if (L < 6) { errno = EINVAL; return -1; }
    static const char cs[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    unsigned long long seed = GetTickCount64() ^ ((unsigned long long)GetCurrentProcessId() << 20);
    for (int tries = 0; tries < 100; ++tries) {
        for (int i = 0; i < 6; ++i) { seed = seed * 6364136223846793005ull + 1442695040888963407ull; tmpl[L - 6 + i] = cs[(seed >> 33) % 36]; }
        int fd = _open(tmpl, _O_CREAT | _O_EXCL | _O_RDWR | _O_BINARY, _S_IREAD | _S_IWRITE);
        if (fd >= 0 || errno != EEXIST) return fd;
    }
    return -1;
}

char* rmwin_realpath(const char* p, char* resolved) {
    wchar_t full[32768];
    DWORD n = GetFullPathNameW(Wide(p).c_str(), 32768, full, nullptr);
    if (n == 0 || n >= 32768) { errno = ENOENT; return nullptr; }
    if (GetFileAttributesW(full) == INVALID_FILE_ATTRIBUTES) { errno = ENOENT; return nullptr; }
    std::string s = Slashes(Utf8(full, (int)n));
    if (!resolved) return _strdup(s.c_str());
    size_t k = s.size() < 4095 ? s.size() : 4095;   // callers pass PATH_MAX (4096) buffers
    memcpy(resolved, s.data(), k); resolved[k] = 0;
    return resolved;
}

int rmwin_rename(const char* from, const char* to) {
    if (MoveFileExW(Wide(from).c_str(), Wide(to).c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED)) return 0;
    errno = GetLastError() == ERROR_FILE_NOT_FOUND ? ENOENT : EACCES;
    return -1;
}

int rmwin_kill(int pid, int sig) {
    // The live-server only uses this for the "kill" (restart) command -> SIGKILL/SIGTERM.
    HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, (DWORD)pid);
    if (!h) { errno = (GetLastError() == ERROR_INVALID_PARAMETER) ? ESRCH : EPERM; return -1; }
    BOOL ok = TerminateProcess(h, (UINT)(128 + (sig & 0x7f)));
    CloseHandle(h);
    if (!ok) { errno = EPERM; return -1; }
    return 0;
}

// for mem/Mem.h: what programs can still get is bounded by the free RAM and by what may be committed
bool rmwin_memory(unsigned long long* total, unsigned long long* avail) {
    MEMORYSTATUSEX m{}; m.dwLength = sizeof m; if (!GlobalMemoryStatusEx(&m)) return false;
    *total = m.ullTotalPhys; *avail = m.ullAvailPhys < m.ullAvailPageFile ? m.ullAvailPhys : m.ullAvailPageFile; return true;
}
unsigned long long rmwin_own_memory() {
    PROCESS_MEMORY_COUNTERS_EX c{}; if (!GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS*)&c, sizeof c)) return 0;
    return c.PrivateUsage > c.WorkingSetSize ? c.PrivateUsage : c.WorkingSetSize;   // (Wine reports what is swapped out as the private part)
}
long rmwin_nprocs(void) { unsigned n = std::thread::hardware_concurrency(); return n ? (long)n : 1; }

const char* rmwin_strsignal(int sig) {
    switch (sig) {
        case SIGSEGV: return "Segmentation fault"; case SIGABRT: return "Aborted";
        case SIGILL: return "Illegal instruction"; case SIGFPE: return "Floating point exception";
        case SIGINT: return "Interrupt"; case SIGTERM: return "Terminated";
        default: return "Unknown signal";
    }
}

// mmap: whole-or-partial READ-ONLY views only. The view base is remembered so
// munmap can release it (UnmapViewOfFile needs the base, the length is ignored).
void* rmwin_mmap(void* addr, size_t len, int prot, int flags, int fd, long long off) {
    (void)addr; (void)flags;
    if (prot & 2 /*PROT_WRITE*/) { errno = ENOTSUP; return (void*)-1; }
    HANDLE fh = (HANDLE)_get_osfhandle(fd);
    if (fh == INVALID_HANDLE_VALUE) { errno = EBADF; return (void*)-1; }
    HANDLE m = CreateFileMappingW(fh, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (!m) { errno = EACCES; return (void*)-1; }
    void* v = MapViewOfFile(m, FILE_MAP_READ, (DWORD)((unsigned long long)off >> 32), (DWORD)(off & 0xFFFFFFFFull), len);
    CloseHandle(m);                       // the view keeps the section alive
    if (!v) { errno = ENOMEM; return (void*)-1; }
    return v;
}
int rmwin_munmap(void* addr, size_t) { return UnmapViewOfFile(addr) ? 0 : -1; }

static thread_local std::string g_dlerr;
void* rmwin_dlopen(const char* name, int) {
    // a bare name never means a file of the current folder (rmwin::FindTrusted); a path is made absolute, its own folder
    // serves the library's dependencies
    std::wstring w = Wide(name); HMODULE h = nullptr;
    if (w.find_first_of(L"\\/:") == std::wstring::npos) w = rmwin::FindTrusted(w, L".dll");
    else { std::vector<wchar_t> full(32768); const DWORD n = GetFullPathNameW(w.c_str(), (DWORD)full.size(), full.data(), nullptr); w = n && n < full.size() ? std::wstring(full.data(), n) : std::wstring(); }
    if (w.empty()) SetLastError(ERROR_MOD_NOT_FOUND);
    else h = LoadLibraryExW(w.c_str(), nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
    if (!h) { g_dlerr = std::string("cannot load ") + name + " (error " + std::to_string(GetLastError()) + ")"; return nullptr; }
    return (void*)h;
}
void* rmwin_dlsym(void* h, const char* sym) {
    FARPROC p = GetProcAddress((HMODULE)h, sym);
    if (!p) { g_dlerr = std::string("symbol not found: ") + sym; return nullptr; }
    return (void*)p;
}
int rmwin_dlclose(void* h) { return FreeLibrary((HMODULE)h) ? 0 : -1; }
const char* rmwin_dlerror(void) { return g_dlerr.empty() ? nullptr : g_dlerr.c_str(); }

// nice value -> priority class (the Linux build maps the other way round).
int rmwin_set_priority(int nice_val) {
    DWORD cls = NORMAL_PRIORITY_CLASS;
    if (nice_val >= 19) cls = IDLE_PRIORITY_CLASS;
    else if (nice_val > 0) cls = BELOW_NORMAL_PRIORITY_CLASS;
    else if (nice_val < 0) cls = HIGH_PRIORITY_CLASS;
    return SetPriorityClass(GetCurrentProcess(), cls) ? 0 : -1;
}

// Binary stdio + binary default fmode: output bytes are identical to the Linux
// build (no CRLF translation); UTF-8 console so the box-drawing/arrow glyphs the
// tool prints render instead of turning into mojibake.
// `\\?\C:\x` (what some programs hand over as a file's real path) -> `C:\x`, `\\?\UNC\s\x` -> `\\s\x`: in the long form `/` is no separator, and
// the sources put paths together with `/`.
static char* PlainPath(char* p) {
    if (strncmp(p, "\\\\?\\", 4) != 0) return p;
    if (strncmp(p + 4, "UNC\\", 4) == 0) { p[6] = '\\'; return p + 6; }
    return p[4] && p[5] == ':' ? p + 4 : p;
}
void rmwin_plain_paths(int argc, char** argv) {
    for (int i = 1; i < argc; ++i) if (strlen(argv[i]) < MAX_PATH) argv[i] = PlainPath(argv[i]);   // (a longer one can only be opened in the long form)
    std::vector<std::pair<std::string, std::string>> set;
    for (char** e = _environ; e && *e; ++e) {
        const char* eq = strchr(*e, '='); if (!eq || strncmp(*e, "REVERSEME_", 10) != 0) continue;
        std::string v = eq + 1; const char* q = PlainPath(v.data()); if (q != v.data()) set.emplace_back(std::string((const char*)*e, eq), q);
    }
    for (auto& s : set) _putenv_s(s.first.c_str(), s.second.c_str());
}
void rmwin_init_stdio(void) {
    _set_fmode(_O_BINARY);
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
    _setmode(_fileno(stderr), _O_BINARY);
    SetConsoleOutputCP(CP_UTF8);
    // A crashing worker must not pop a WER dialog that blocks the pool.
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    // The sources resolve per-user dirs the XDG way ($XDG_CACHE_HOME/ReverseMe/cache,
    // $XDG_DATA_HOME/ReverseMe/projects, $TMPDIR). Point those at the Windows
    // equivalents -- %LOCALAPPDATA%\ReverseMe\{cache,projects}, the original Windows
    // tool's layout -- unless the user set them. Child processes inherit them.
    const char* lad = getenv("LOCALAPPDATA");
    if (lad && *lad) {
        std::string l = Slashes(lad);
        if (!getenv("XDG_CACHE_HOME")) _putenv_s("XDG_CACHE_HOME", l.c_str());
        if (!getenv("XDG_DATA_HOME")) _putenv_s("XDG_DATA_HOME", l.c_str());
    }
    if (!getenv("TMPDIR")) _putenv_s("TMPDIR", rmwin_tmpdir());
}

static void (*g_crash)(unsigned, const char*) = nullptr;
static LONG WINAPI CrashFilter(EXCEPTION_POINTERS* ep) {
    unsigned code = ep && ep->ExceptionRecord ? (unsigned)ep->ExceptionRecord->ExceptionCode : 0;
    const char* what = code == EXCEPTION_ACCESS_VIOLATION ? "access violation"
                     : code == EXCEPTION_STACK_OVERFLOW ? "stack overflow"
                     : code == EXCEPTION_ILLEGAL_INSTRUCTION ? "illegal instruction"
                     : code == EXCEPTION_INT_DIVIDE_BY_ZERO ? "integer divide by zero" : "unhandled exception";
    if (g_crash) g_crash(code, what);
    return EXCEPTION_EXECUTE_HANDLER;
}
static void AbortHandler(int) { if (g_crash) g_crash(3, "abort"); }
void rmwin_install_crash_handler(void (*fn)(unsigned, const char*)) {
    g_crash = fn;
    SetUnhandledExceptionFilter(CrashFilter);
    signal(SIGABRT, AbortHandler);
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
}

const char* rmwin_tmpdir(void) {
    static std::string t;
    if (t.empty()) {
        wchar_t b[MAX_PATH + 2]; DWORD n = GetTempPathW(MAX_PATH + 1, b);
        t = n ? Slashes(Utf8(b, (int)n)) : std::string(".");
        while (t.size() > 3 && t.back() == '/') t.pop_back();
    }
    return t.c_str();
}

int rmwin_getrusage(int who, struct rusage* ru) {
    memset(ru, 0, sizeof *ru);
    if (who != RUSAGE_SELF) return 0;
    FILETIME c, e, k, u;
    if (GetProcessTimes(GetCurrentProcess(), &c, &e, &k, &u)) {
        auto us = [](FILETIME f) { return ((unsigned long long)f.dwHighDateTime << 32 | f.dwLowDateTime) / 10; };
        ru->ru_utime.tv_sec = (long long)(us(u) / 1000000); ru->ru_utime.tv_usec = (long long)(us(u) % 1000000);
        ru->ru_stime.tv_sec = (long long)(us(k) / 1000000); ru->ru_stime.tv_usec = (long long)(us(k) % 1000000);
    }
    PROCESS_MEMORY_COUNTERS pmc{}; pmc.cb = sizeof pmc;
    if (GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof pmc)) ru->ru_maxrss = (long long)(pmc.PeakWorkingSetSize / 1024);
    return 0;
}

// ---- dirent ---------------------------------------------------------------
struct rmwin_DIR { HANDLE h = INVALID_HANDLE_VALUE; WIN32_FIND_DATAW fd{}; bool first = true; struct dirent ent{}; };
DIR* opendir(const char* path) {
    std::string p = path && *path ? path : ".";
    if (p.back() != '/' && p.back() != '\\') p += '/';
    rmwin_DIR* d = new rmwin_DIR;
    d->h = FindFirstFileW(Wide(p + "*").c_str(), &d->fd);
    if (d->h == INVALID_HANDLE_VALUE) { delete d; errno = ENOENT; return nullptr; }
    return d;
}
struct dirent* readdir(DIR* d) {
    if (!d) return nullptr;
    if (!d->first && !FindNextFileW(d->h, &d->fd)) return nullptr;
    d->first = false;
    std::string n = Utf8(d->fd.cFileName);
    size_t k = n.size() < sizeof d->ent.d_name - 1 ? n.size() : sizeof d->ent.d_name - 1;
    memcpy(d->ent.d_name, n.data(), k); d->ent.d_name[k] = 0;
    d->ent.d_type = (d->fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? DT_DIR : DT_REG;
    return &d->ent;
}
int closedir(DIR* d) { if (!d) return -1; FindClose(d->h); delete d; return 0; }

// ---- pthread (create/join with an explicit stack size) ---------------------
int pthread_attr_init(pthread_attr_t* a) { a->stacksize = 0; return 0; }
int pthread_attr_destroy(pthread_attr_t*) { return 0; }
int pthread_attr_setstacksize(pthread_attr_t* a, size_t n) { a->stacksize = n; return 0; }
struct ThreadStart { void* (*fn)(void*); void* arg; };
static unsigned __stdcall ThreadTramp(void* p) {
    ThreadStart s = *(ThreadStart*)p; delete (ThreadStart*)p;
    s.fn(s.arg); return 0;
}
int pthread_create(pthread_t* t, const pthread_attr_t* a, void* (*fn)(void*), void* arg) {
    ThreadStart* s = new ThreadStart{ fn, arg };
    unsigned stack = a && a->stacksize ? (unsigned)(a->stacksize > 0xFFFFFFFFull ? 0xFFFFFFFFu : a->stacksize) : 0;
    uintptr_t h = _beginthreadex(nullptr, stack, ThreadTramp, s, STACK_SIZE_PARAM_IS_A_RESERVATION, nullptr);
    if (!h) { delete s; return EAGAIN; }
    *t = (pthread_t)h; return 0;
}
int pthread_join(pthread_t t, void** ret) {
    WaitForSingleObject((HANDLE)t, INFINITE); CloseHandle((HANDLE)t);
    if (ret) *ret = nullptr; return 0;
}

} // extern "C"
