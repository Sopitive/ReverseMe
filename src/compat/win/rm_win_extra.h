#pragma once
// rm_win_extra.h -- C++ process/IPC/HTTP helpers for the Windows build. Neutral
// types only (no <windows.h>); implemented in win_process.cpp. Each one replaces a
// POSIX fork/exec/flock/kill idiom at a call site guarded by #ifdef _WIN32.
#ifdef _WIN32
#include <string>
#include <utility>
#include <vector>

namespace rmwin {

std::string ExePath();                         // this executable, forward slashes
std::string MachineGuid();                     // HKLM\SOFTWARE\Microsoft\Cryptography MachineGuid (64-bit view); "" if absent
bool PidAlive(long pid);                       // kill(pid, 0) == 0
void* NamedMutexLock(const char* name, unsigned waitMs);   // cross-process lock (flock analogue)
void NamedMutexUnlock(void* h);

// Fire-and-forget child, stdio on NUL, optional idle priority (setsid+nice(19)+exec analogue).
bool SpawnDetached(const std::vector<std::string>& argv, bool idlePriority);

// fork+exec+waitpid analogue. stdoutToStderr: the child's stdout goes to OUR stderr.
// env: extra variables for the child only. Returns the exit code, -1 when it could not start.
int RunWait(const std::vector<std::string>& argv, const std::vector<std::pair<std::string, std::string>>& env,
            bool stdoutToStderr);

// Runs argv with stdin read from inFile and stdout written to outFile; stderr goes to NUL (no shell).
int RunFiles(const std::vector<std::string>& argv, const std::string& inFile, const std::string& outFile);

// Runs cmds with at most `jobs` alive, stdout+stderr of cmds[i] into files[i]. Exit codes
// (127 = could not start).
std::vector<int> RunAllRedirected(const std::vector<std::vector<std::string>>& cmds,
                                  const std::vector<std::string>& files, int jobs);

// `sdk refbuild`: argv in cwd (empty = ours) with extra env vars; stdout and stderr captured separately.
// Exit code; -1 = could not start (err says why).
int RunCapture(const std::vector<std::string>& argv, const std::string& cwd,
               const std::vector<std::pair<std::string, std::string>>& env, std::string& out, std::string& err);

// One HTTP(S) GET following redirects (WinHTTP). true = status 200, body = the response bytes.
bool HttpGet(const std::string& url, const std::string& userAgent, std::string& body, std::string& err);

// A worker child speaking over its stdin/stdout. `to`/`from` are CRT fds (_write/_read).
struct Child { void* proc = nullptr; int to = -1, from = -1; };
bool SpawnPiped(const std::vector<std::string>& argv, Child& c, bool quiet = false);   // quiet: its stderr goes to NUL
long PipeAvailable(int fd);                    // bytes readable now; -1 = broken/closed
void KillChild(Child& c);                      // TerminateProcess
int  WaitChild(Child& c, bool& crashed);       // exit code; crashed = NTSTATUS-style exit
void CloseChild(Child& c);                     // closes fds + handle (does not wait)

// One HTTPS request (WinHTTP). err non-empty only when no HTTP response arrived.
bool HttpsRequest(const std::string& host, int port, const std::string& path, const std::string& apiKey,
                  const std::string& body, bool isGet, int& status, std::string& respBody,
                  std::string& err, int& retryAfter, bool tls = true);   // tls=false: plain HTTP (loopback test server only)

} // namespace rmwin
#endif
