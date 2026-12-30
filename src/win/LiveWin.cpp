// LiveWin.cpp — Windows implementation of ReverseMe's live-process verbs.
//
// On Linux the live verbs drive the target through a persistent ptrace agent
// (src/LiveLinux.cpp). On Windows the target is driven by an injected agent DLL
// (win/ReverseMeDll -> reverseme_agent.dll) over a per-pid named pipe:
//
//   reverseme attach <exe|pid>   finds the pid, injects reverseme_agent.dll
//                                (CreateRemoteThread + LoadLibrary), waits for
//                                the pipe, writes the session file.
//   later verbs                  connect to \\.\pipe\ReverseMeHook_<pid>, send
//                                one command line, print the reply.
//
// The injected DLL does address resolution, memory access, breakpoints, hooks
// and calls IN-PROCESS and formats every reply exactly like the Linux agent, so
// the CLI side is a thin forwarder and the output matches the Linux build.
//
// This TU is the only live one that includes <windows.h>; it is built on Windows
// instead of LiveLinux.cpp (see build.sh). It implements the same live:: API
// declared in LiveLinux.h.

#include "../LiveLinux.h"
#include "live/OsWin.h"

#include <windows.h>
#include <tlhelp32.h>
#include <string>
#include <vector>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <algorithm>

namespace live {
namespace {

std::string Lower(std::string s) { for (char& c : s) c = (char)tolower((unsigned char)c); return s; }

std::string WideToUtf8(const wchar_t* w) {
    if (!w || !*w) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (len <= 1) return {};
    std::string out(len - 1, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w, -1, out.data(), len, nullptr, nullptr);
    return out;
}
std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    int len = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w(len, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), w.data(), len);
    return w;
}

std::string ExeDir() {
    wchar_t path[MAX_PATH]{};
    GetModuleFileNameW(nullptr, path, MAX_PATH);
    std::string s = WideToUtf8(path);
    auto p = s.find_last_of("\\/");
    if (p != std::string::npos) s.resize(p);
    return s;
}

// Session: %LOCALAPPDATA%\ReverseMe\live-session.txt (pid + exe path lines).
std::string SessionDir() {
    const char* la = getenv("LOCALAPPDATA");
    std::string d = (la && *la) ? (std::string(la) + "\\ReverseMe") : (ExeDir());
    CreateDirectoryA(d.c_str(), nullptr);
    return d;
}
std::string SessionPath() { return SessionDir() + "\\live-session.txt"; }

bool WriteSession(DWORD pid, const std::string& exe) {
    FILE* f = fopen(SessionPath().c_str(), "wb");
    if (!f) return false;
    fprintf(f, "%lu\n%s\n", (unsigned long)pid, exe.c_str());
    fclose(f);
    return true;
}
bool ReadSession(DWORD& pid, std::string& exe) {
    FILE* f = fopen(SessionPath().c_str(), "rb");
    if (!f) return false;
    char line[2048]{};
    pid = 0;
    if (fgets(line, sizeof line, f)) pid = (DWORD)strtoul(line, nullptr, 10);
    if (fgets(line, sizeof line, f)) { std::string s = line; while (!s.empty() && (s.back()=='\n'||s.back()=='\r')) s.pop_back(); exe = s; }
    fclose(f);
    return pid != 0;
}
void ClearSession() { DeleteFileA(SessionPath().c_str()); }

std::string PipeNameFor(DWORD pid) { return "\\\\.\\pipe\\ReverseMeHook_" + std::to_string(pid); }

} // namespace
} // namespace live

namespace live {
namespace {

// Connect to the agent pipe, send one command, read the full reply.
bool PipeSend(const std::string& pipe, const std::string& cmd, std::string& resp) {
    resp.clear();
    for (int tries = 0; tries < 3; tries++) {
        HANDLE h = CreateFileA(pipe.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            if (GetLastError() == ERROR_PIPE_BUSY && WaitNamedPipeA(pipe.c_str(), 2000)) continue;
            if (WaitNamedPipeA(pipe.c_str(), 1000)) continue;
            return false;
        }
        DWORD mode = PIPE_READMODE_MESSAGE;
        SetNamedPipeHandleState(h, &mode, nullptr, nullptr);
        std::string line = cmd; if (line.empty() || line.back() != '\n') line += '\n';
        DWORD w = 0;
        if (!WriteFile(h, line.data(), (DWORD)line.size(), &w, nullptr)) { CloseHandle(h); return false; }
        char buf[8192]; DWORD n = 0;
        for (;;) {
            BOOL ok = ReadFile(h, buf, sizeof buf, &n, nullptr);
            if (n) resp.append(buf, n);
            if (ok) break;                       // whole message read
            if (GetLastError() == ERROR_MORE_DATA) continue;
            break;
        }
        CloseHandle(h);
        return true;
    }
    return false;
}

DWORD FindPidByExe(const std::string& want, std::string& exePathOut) {
    std::string base = Lower(want);
    auto sl = base.find_last_of("\\/"); if (sl != std::string::npos) base = base.substr(sl + 1);
    DWORD found = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe{ sizeof(pe) };
        if (Process32FirstW(snap, &pe)) do {
            if (Lower(WideToUtf8(pe.szExeFile)) == base) { found = pe.th32ProcessID; break; }
        } while (Process32NextW(snap, &pe));
        CloseHandle(snap);
    }
    if (!found) { DWORD p = (DWORD)strtoul(want.c_str(), nullptr, 0); if (p) found = p; }
    if (found) {
        HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, found);
        if (hp) { wchar_t buf[MAX_PATH]{}; DWORD sz = MAX_PATH;
            if (QueryFullProcessImageNameW(hp, 0, buf, &sz)) exePathOut = WideToUtf8(buf);
            CloseHandle(hp); }
    }
    return found;
}

struct Mod { std::string name; uint64_t base, end; };
std::vector<Mod> ModulesOf(DWORD pid) {
    std::vector<Mod> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return out;
    MODULEENTRY32W me{ sizeof(me) };
    if (Module32FirstW(snap, &me)) do {
        out.push_back({ WideToUtf8(me.szModule), (uint64_t)me.modBaseAddr, (uint64_t)me.modBaseAddr + me.modBaseSize });
    } while (Module32NextW(snap, &me));
    CloseHandle(snap);
    std::sort(out.begin(), out.end(), [](const Mod& a, const Mod& b){ return a.base < b.base; });
    return out;
}

std::string Hex64(uint64_t v) { char b[32]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return b; }

bool Attached(DWORD& pid, std::string& pipe) {
    std::string exe;
    if (!ReadSession(pid, exe)) {
        fprintf(stderr, "Not attached (missing/invalid session file: %s)\n", SessionPath().c_str());
        return false;
    }
    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hp) { fprintf(stderr, "Not attached: recorded PID %lu is gone (run `attach` again)\n", (unsigned long)pid); ClearSession(); return false; }
    CloseHandle(hp);
    pipe = PipeNameFor(pid);
    return true;
}

// Forward a command to the agent and print its reply; rc 1 on ERR/transport fail.
int Forward(const std::string& cmd) {
    DWORD pid; std::string pipe;
    if (!Attached(pid, pipe)) return 1;
    std::string resp;
    if (!PipeSend(pipe, cmd, resp)) { fprintf(stderr, "Agent error (not attached, or agent not running). Try `attach` again.\n"); return 1; }
    fputs(resp.c_str(), stdout);
    return (resp.rfind("ERR", 0) == 0) ? 1 : 0;
}

} // namespace
} // namespace live

namespace live {

int Attach(const std::string& exeName) {
    std::string exePath;
    DWORD pid = FindPidByExe(exeName, exePath);
    if (!pid) { fprintf(stderr, "Attach failed (no process named '%s')\n", exeName.c_str()); return 1; }
    if (exePath.empty()) exePath = exeName;

    // Tell any previous session's agent to quit, so we don't fight over the pipe.
    { DWORD oldPid; std::string oldExe; if (ReadSession(oldPid, oldExe)) { std::string r; PipeSend(PipeNameFor(oldPid), "DETACH", r); Sleep(150); } }

    std::string dll = ExeDir() + "\\reverseme_agent.dll";
    if (GetFileAttributesA(dll.c_str()) == INVALID_FILE_ATTRIBUTES) {
        fprintf(stderr, "Attach failed: reverseme_agent.dll not found next to reverseme.exe (%s)\n", dll.c_str());
        return 1;
    }
    HANDLE hp = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!hp) { fprintf(stderr, "Attach failed: OpenProcess(%lu) denied (err %lu)\n", (unsigned long)pid, GetLastError()); return 1; }
    bool injected = false;
    void* remote = VirtualAllocEx(hp, nullptr, dll.size() + 1, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (remote && WriteProcessMemory(hp, remote, dll.c_str(), dll.size() + 1, nullptr)) {
        HANDLE t = CreateRemoteThread(hp, nullptr, 0, (LPTHREAD_START_ROUTINE)LoadLibraryA, remote, 0, nullptr);
        if (t) { WaitForSingleObject(t, 5000); CloseHandle(t); injected = true; }
    }
    CloseHandle(hp);
    if (!injected) { fprintf(stderr, "Attach failed: could not inject the agent DLL.\n"); return 1; }

    WriteSession(pid, exePath);

    // Wait for the pipe server to answer (any reply = the DLL's pipe is up).
    bool up = false;
    for (int i = 0; i < 200; i++) { std::string r; if (PipeSend(PipeNameFor(pid), "STATUS", r) && !r.empty()) { up = true; break; } Sleep(10); }
    printf("Attached to PID %lu (%s)\n", (unsigned long)pid, exePath.c_str());
    if (!up) printf("  note: the agent DLL was injected but its command pipe did not answer yet; retry the verb.\n");
    return 0;
}

int Detach() {
    DWORD pid; std::string exe;
    if (!ReadSession(pid, exe)) { fprintf(stderr, "Not attached.\n"); return 1; }
    std::string r; PipeSend(PipeNameFor(pid), "DETACH", r);
    ClearSession();
    printf("Detached\n");
    return 0;
}

int Status() {
    DWORD pid; std::string exe;
    if (!ReadSession(pid, exe)) { fprintf(stderr, "Not attached.\n"); return 1; }
    printf("Attached to PID %lu\n  exe: %s\n", (unsigned long)pid, exe.c_str());
    printf("  modules:\n");
    for (auto& m : ModulesOf(pid)) printf("    %-40s %s - %s\n", m.name.c_str(), Hex64(m.base).c_str(), Hex64(m.end).c_str());
    std::string resp;
    if (PipeSend(PipeNameFor(pid), "STATUS", resp)) printf("  agent: %s", resp.c_str());
    else printf("  agent: (not running)\n");
    return 0;
}

} // namespace live

namespace live {

// Memory + agent-backed verbs: forward the expr unchanged; the DLL resolves
// module+offset in-process and formats the reply exactly like the Linux agent.
int Read (const std::string& a, const std::string& s) { return Forward("READ " + a + " " + s); }
int Write(const std::string& a, const std::string& h) { return Forward("WRITE " + a + " " + h); }
int Deref(const std::string& a, const std::string& s) { return Forward("DEREF " + a + " " + s); }
int Chain(const std::string& a, const std::string& c, const std::string& s) { return Forward("CHAIN " + a + " " + c + " " + s); }
int Vtable(const std::string& a, const std::string& n) { return Forward("VTABLE " + a + " " + n); }

int Bp(const std::vector<std::string>& bpArgs) {
    if (bpArgs.empty()) { fprintf(stderr, "usage: bp <addr> [sw|hw|write|access] [size] [auto] [cond]\n"); return 1; }
    std::string line = "BP"; for (auto& a : bpArgs) line += " " + a;
    return Forward(line);
}
int BpClear(const std::string& a) { return Forward("BPCLEAR " + a); }
int Resume() { return Forward("RESUME"); }
int Hook(const std::string& a) { return Forward("HOOK " + a); }
int Unhook(const std::string& a) { return Forward("UNHOOK " + a); }
int CallNow(const std::string& a) { return Forward("CALLNOW " + a); }
int Call(const std::string& a, const std::string& slot) { return Forward("CALL " + a + " " + slot); }
int SetMax(const std::string& n) { return Forward("SETMAX " + n); }

int GetLogs() {
    DWORD pid; std::string pipe;
    if (!Attached(pid, pipe)) return 1;
    std::string resp;
    if (!PipeSend(pipe, "GETLOGS", resp)) { fprintf(stderr, "Agent error (GETLOGS).\n"); return 1; }
    if (!resp.empty() && resp != "OK (no new entries)\n") fputs(resp.c_str(), stdout);
    return 0;
}

static volatile BOOL s_watchStop = FALSE;
static BOOL WINAPI WatchCtrlC(DWORD) { s_watchStop = TRUE; return TRUE; }
int Watch(int intervalMs) {
    DWORD pid; std::string pipe;
    if (!Attached(pid, pipe)) return 1;
    fprintf(stderr, "[watch] Polling hook logs every %dms - Ctrl+C to stop.\n", intervalMs);
    SetConsoleCtrlHandler(WatchCtrlC, TRUE);
    while (!s_watchStop) {
        std::string resp;
        if (!PipeSend(pipe, "GETLOGS", resp)) { fprintf(stderr, "Agent error (GETLOGS).\n"); return 1; }
        if (!resp.empty() && resp != "OK (no new entries)\n") { fputs(resp.c_str(), stdout); fflush(stdout); }
        for (int slept = 0; slept < intervalMs && !s_watchStop; slept += 25) Sleep(25);
    }
    return 0;
}

int CallJson(const std::string& maybeExpr, const std::string& maybeFile) {
    std::string expr, file;
    if (maybeFile.empty()) file = maybeExpr; else { expr = maybeExpr; file = maybeFile; }
    // The DLL reads the file in the target process; pass an absolute path so its
    // cwd doesn't matter (both share the filesystem).
    char full[MAX_PATH]{}; if (GetFullPathNameA(file.c_str(), MAX_PATH, full, nullptr)) file = full;
    std::string cmd = expr.empty() ? ("CALLJSON " + file) : ("CALLJSON " + expr + " " + file);
    return Forward(cmd);
}

int Join(const std::string& targetId, const std::string& localId,
         const std::string& xuid, const std::string& tag) {
    // Windows-only extra (SimJoin): an MCC-specific network-join helper. It hooks
    // SimpleNetworkLibrary at hardcoded offsets inside one MCC build, so it is a
    // no-op against anything else. Kept for parity with the original backend.
    return Forward("SIMJOIN " + targetId + " " + localId + " " + xuid + " " + tag);
}

int FindWinePid(const std::string& exeOrPid) { return liveos::FindPid(exeOrPid); }

int Dump(const std::vector<std::string>& args) {
    if (args.empty() || args.size() > 2) { fprintf(stderr, "usage: reverseme dump <Prog.exe | pid> [file.dmp]\n"); return 2; }
    int pid = FindWinePid(args[0]);
    if (pid <= 0) { fprintf(stderr, "dump: no process runs '%s'\n", args[0].c_str()); return 3; }
    std::string out = args.size() > 1 ? args[1] : std::to_string(pid) + ".dmp", err;
    if (!liveos::WriteDump(pid, out, err)) { fprintf(stderr, "dump: %s\n", err.c_str()); return 4; }
    printf("wrote %s: process %d, all memory\n", out.c_str(), pid);
    return 0;
}

// The persistent ptrace agent is Linux-only; never invoked on Windows.
int AgentMain(int, char**) { return 2; }

// The hook-session API (LiveSession.h) has no Windows backend yet.
std::unique_ptr<Session> Session::create() { return nullptr; }

} // namespace live
