// McpProc.cpp -- McpPlatform.h, process half: run one `reverseme <verb>` child with a
// deadline and a cancel flag. Compiled without the rm_win_posix.h force-include on
// Windows (it includes <windows.h>); POSIX code below is the Linux build.
//
// Why poll the pipes instead of reading to EOF: `func` may start a detached
// background worker (__prefetch). On Windows that grandchild inherits our pipe
// handles, so EOF would not arrive until the worker finished. Reading what is
// available until the child itself has exited, then draining, is correct on both.
#include "mcp/McpPlatform.h"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <thread>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <io.h>
#include <direct.h>
#else
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <poll.h>
#include <sys/prctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace rmmcp {
namespace plat {

namespace {
using Clock = std::chrono::steady_clock;

// Appends to the capture, honouring the stdout cap (stderr is capped at 1 MB).
void Keep(std::string& dst, const char* p, size_t n, size_t cap, bool* trunc) {
    if (dst.size() >= cap) { if (trunc) *trunc = true; return; }
    size_t take = n < cap - dst.size() ? n : cap - dst.size();
    dst.append(p, take);
    if (take < n && trunc) *trunc = true;
}

bool Expired(Clock::time_point start, int timeoutMs) {
    return timeoutMs > 0 &&
           std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start).count() >= timeoutMs;
}
} // namespace

void WriteStdout(const std::string& data) {
    std::fwrite(data.data(), 1, data.size(), stdout);
    std::fflush(stdout);
}

#ifdef _WIN32

static std::wstring Wide(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}

// MSVCRT argv quoting (CommandLineToArgvW rules), as compat/win/win_process.cpp.
static std::wstring QuoteArg(const std::wstring& a) {
    if (!a.empty() && a.find_first_of(L" \t\n\v\"") == std::wstring::npos) return a;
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

// Every child joins one job that is killed when the server exits (KILL_ON_JOB_CLOSE).
// Grandchildren break away silently: func's detached prefetch worker may outlive us.
static HANDLE ServerJob() {
    static HANDLE job = [] {
        HANDLE j = CreateJobObjectW(nullptr, nullptr);
        if (!j) return (HANDLE)nullptr;
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION li{};
        li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;
        if (!SetInformationJobObject(j, JobObjectExtendedLimitInformation, &li, sizeof li)) { CloseHandle(j); return (HANDLE)nullptr; }
        return j;
    }();
    return job;
}

// Reads whatever the pipe holds right now (never blocks). false = broken/closed.
static bool DrainPipe(HANDLE h, std::string& dst, size_t cap, bool* trunc) {
    for (;;) {
        DWORD avail = 0;
        if (!PeekNamedPipe(h, nullptr, 0, nullptr, &avail, nullptr)) return false;
        if (avail == 0) return true;
        char buf[65536]; DWORD got = 0;
        DWORD want = avail < sizeof buf ? avail : (DWORD)sizeof buf;
        if (!ReadFile(h, buf, want, &got, nullptr) || got == 0) return false;
        Keep(dst, buf, got, cap, trunc);
    }
}

ProcResult RunProcess(const std::vector<std::string>& argv, int timeoutMs,
                      const std::atomic<bool>* cancel, size_t maxOut, const Confine* confine) {
    (void)confine;
    ProcResult r;
    if (argv.empty()) { r.startFailed = true; return r; }
    SECURITY_ATTRIBUTES sa{ sizeof sa, nullptr, TRUE };
    HANDLE outR = nullptr, outW = nullptr, errR = nullptr, errW = nullptr;
    if (!CreatePipe(&outR, &outW, &sa, 1 << 20)) { r.startFailed = true; return r; }
    if (!CreatePipe(&errR, &errW, &sa, 1 << 20)) {
        CloseHandle(outR); CloseHandle(outW); r.startFailed = true; return r; }
    SetHandleInformation(outR, HANDLE_FLAG_INHERIT, 0);   // our ends stay ours
    SetHandleInformation(errR, HANDLE_FLAG_INHERIT, 0);
    HANDLE nul = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                             OPEN_EXISTING, 0, nullptr);
    STARTUPINFOW si{}; si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = nul; si.hStdOutput = outW; si.hStdError = errW;
    std::wstring cmd;
    for (size_t i = 0; i < argv.size(); ++i) { if (i) cmd += L' '; cmd += QuoteArg(Wide(argv[i])); }
    std::vector<wchar_t> cl(cmd.begin(), cmd.end()); cl.push_back(0);
    std::wstring exe = Wide(argv[0]);
    PROCESS_INFORMATION pi{};
    BOOL ok = CreateProcessW(exe.c_str(), cl.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW | CREATE_SUSPENDED,
                             nullptr, nullptr, &si, &pi);
    CloseHandle(outW); CloseHandle(errW); if (nul && nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
    if (!ok) { CloseHandle(outR); CloseHandle(errR); r.startFailed = true; return r; }
    if (HANDLE j = ServerJob()) AssignProcessToJobObject(j, pi.hProcess);   // best effort
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);
    const auto start = Clock::now();
    bool exited = false;
    while (!exited) {
        DrainPipe(outR, r.out, maxOut, &r.outTruncated);
        DrainPipe(errR, r.err, 1u << 20, nullptr);
        if (WaitForSingleObject(pi.hProcess, 15) == WAIT_OBJECT_0) { exited = true; break; }
        bool stop = false;
        if (cancel && cancel->load()) { r.cancelled = true; stop = true; }
        else if (Expired(start, timeoutMs)) { r.timedOut = true; stop = true; }
        if (stop) { TerminateProcess(pi.hProcess, 1); WaitForSingleObject(pi.hProcess, 5000); break; }
    }
    DrainPipe(outR, r.out, maxOut, &r.outTruncated);
    DrainPipe(errR, r.err, 1u << 20, nullptr);
    DWORD code = 0; GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(outR); CloseHandle(errR);
    if (r.cancelled || r.timedOut) { r.exitCode = -1; return r; }
    r.crashed = (code & 0xC0000000u) == 0xC0000000u;
    r.exitCode = r.crashed ? -1 : (int)code;
    return r;
}

std::string SelfExe() {
    std::vector<wchar_t> b(32768);
    DWORD n = GetModuleFileNameW(nullptr, b.data(), (DWORD)b.size());
    int len = WideCharToMultiByte(CP_UTF8, 0, b.data(), (int)n, nullptr, 0, nullptr, nullptr);
    std::string s((size_t)(len > 0 ? len : 0), '\0');
    if (len > 0) WideCharToMultiByte(CP_UTF8, 0, b.data(), (int)n, &s[0], len, nullptr, nullptr);
    for (auto& c : s) if (c == '\\') c = '/';
    return s;
}

void SetEnv(const char* key, const std::string& value) { _putenv_s(key, value.c_str()); }
bool ChangeDir(const std::string& dir) { return _wchdir(Wide(dir).c_str()) == 0; }

#else  // ---- POSIX -----------------------------------------------------------

// Reads until the fd would block. false = EOF or error (the fd is done).
static bool DrainFd(int fd, std::string& dst, size_t cap, bool* trunc) {
    char buf[65536];
    for (;;) {
        ssize_t n = ::read(fd, buf, sizeof buf);
        if (n > 0) { Keep(dst, buf, (size_t)n, cap, trunc); continue; }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return true;
        if (n < 0 && errno == EINTR) continue;
        return false;
    }
}

ProcResult RunProcess(const std::vector<std::string>& argv, int timeoutMs,
                      const std::atomic<bool>* cancel, size_t maxOut, const Confine* confine) {
    ProcResult r;
    if (argv.empty()) { r.startFailed = true; return r; }
    int po[2], pe[2];
    if (::pipe2(po, O_CLOEXEC) != 0) { r.startFailed = true; return r; }
    if (::pipe2(pe, O_CLOEXEC) != 0) { ::close(po[0]); ::close(po[1]); r.startFailed = true; return r; }
    std::vector<char*> av;
    for (auto& a : argv) av.push_back(const_cast<char*>(a.c_str()));
    av.push_back(nullptr);
    std::vector<char*> ev;
    if (confine) for (auto& e : confine->env) ev.push_back(const_cast<char*>(e.c_str()));
    ev.push_back(nullptr);
    std::fflush(stdout); std::fflush(stderr);
    pid_t pid = ::fork();
    if (pid < 0) {
        for (int fd : { po[0], po[1], pe[0], pe[1] }) ::close(fd);
        r.startFailed = true; return r;
    }
    if (pid == 0) {
        ::setpgid(0, 0);                       // own group: a kill takes its children too
        ::prctl(PR_SET_PDEATHSIG, SIGKILL);    // and it dies with the server
        int dn = ::open("/dev/null", O_RDONLY);
        if (dn >= 0) { ::dup2(dn, 0); if (dn > 2) ::close(dn); }
        ::dup2(po[1], 1); ::dup2(pe[1], 2);
        for (int fd : { po[0], po[1], pe[0], pe[1] }) if (fd > 2) ::close(fd);
        if (!confine) ::execv(av[0], av.data());
        else if (EnterConfine(*confine)) ::execve(av[0], av.data(), ev.data());
        ::_exit(127);
    }
    ::setpgid(pid, pid);                       // both sides, so a kill right away still hits the group
    ::close(po[1]); ::close(pe[1]);
    ::fcntl(po[0], F_SETFL, ::fcntl(po[0], F_GETFL) | O_NONBLOCK);
    ::fcntl(pe[0], F_SETFL, ::fcntl(pe[0], F_GETFL) | O_NONBLOCK);
    const auto start = Clock::now();
    bool outOpen = true, errOpen = true, reaped = false;
    int status = 0;
    for (;;) {
        struct pollfd fds[2]; int nf = 0;
        if (outOpen) fds[nf++] = { po[0], POLLIN, 0 };
        if (errOpen) fds[nf++] = { pe[0], POLLIN, 0 };
        if (nf) ::poll(fds, (nfds_t)nf, 25); else ::usleep(10000);
        if (outOpen) outOpen = DrainFd(po[0], r.out, maxOut, &r.outTruncated);
        if (errOpen) errOpen = DrainFd(pe[0], r.err, 1u << 20, nullptr);
        if (!reaped && ::waitpid(pid, &status, WNOHANG) == pid) reaped = true;
        if (reaped) {                          // drain what is left, then stop (no EOF wait)
            if (outOpen) DrainFd(po[0], r.out, maxOut, &r.outTruncated);
            if (errOpen) DrainFd(pe[0], r.err, 1u << 20, nullptr);
            break;
        }
        bool stop = false;
        if (cancel && cancel->load()) { r.cancelled = true; stop = true; }
        else if (Expired(start, timeoutMs)) { r.timedOut = true; stop = true; }
        if (stop) {
            ::kill(-pid, SIGKILL); ::kill(pid, SIGKILL);
            ::waitpid(pid, &status, 0);
            break;
        }
    }
    ::close(po[0]); ::close(pe[0]);
    if (r.cancelled || r.timedOut) return r;
    if (WIFEXITED(status)) {
        r.exitCode = WEXITSTATUS(status);
        if (r.exitCode == 127 && r.out.empty() && r.err.empty()) r.startFailed = true;
    } else { r.crashed = true; r.exitCode = -1; }
    return r;
}

std::string SelfExe() {
    char b[4096];
    ssize_t n = ::readlink("/proc/self/exe", b, sizeof b - 1);
    return n > 0 ? std::string(b, (size_t)n) : std::string();
}

void SetEnv(const char* key, const std::string& value) { ::setenv(key, value.c_str(), 1); }
bool ChangeDir(const std::string& dir) { return ::chdir(dir.c_str()) == 0; }

#endif

} // namespace plat
} // namespace rmmcp
