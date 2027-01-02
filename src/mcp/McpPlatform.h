#pragma once
// ---------------------------------------------------------------------------
// McpPlatform.h -- the OS layer of the MCP server (`reverseme mcp`, docs/MCP.md):
// run one child process with a deadline and a cancel flag, and a minimal TCP
// listener for the HTTP transport. Neutral types only, no <windows.h>, so the
// two implementation files (McpProc.cpp, McpNet.cpp) are the only ones that see
// an OS header. On Windows they are compiled WITHOUT the rm_win_posix.h
// force-include (build.sh WIN_TUS), because winsock2.h and that shim disagree.
// ---------------------------------------------------------------------------
#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

namespace rmmcp {
namespace plat {

// The outcome of one child run. `out`/`err` hold what the child wrote to stdout and
// stderr (stdout capped at maxOut bytes; outTruncated says so). exitCode is the
// child's exit status; -1 when it was killed or never started.
struct ProcResult {
    int  exitCode = -1;
    bool startFailed = false;    // could not start the child at all
    bool timedOut = false;       // killed at the deadline
    bool cancelled = false;      // killed because *cancel became true
    bool crashed = false;        // died on a signal / NTSTATUS exception
    bool outTruncated = false;
    std::string out, err;
};

// What the kernel lets a command do (McpConfine.cpp). Made once; nullptr + note when this system cannot.
struct Confine { int ruleset = -1; std::vector<std::string> env; };
const Confine* ReadOnlyConfine(const std::vector<std::string>& writable, const std::string& tempDir, std::string& note);
bool EnterConfine(const Confine& c);

// Runs argv[0] with argv (no shell, no PATH search), stdin on the null device,
// stdout and stderr captured. timeoutMs <= 0 = no deadline. The child is killed
// (its whole process group on Linux) at the deadline or when *cancel turns true.
ProcResult RunProcess(const std::vector<std::string>& argv, int timeoutMs,
                      const std::atomic<bool>* cancel, size_t maxOut, const Confine* confine = nullptr);

// This executable's absolute path ('/' separators).
std::string SelfExe();

// Process environment and working directory (inherited by every child).
void SetEnv(const char* key, const std::string& value);
bool ChangeDir(const std::string& dir);

// Writes `data` to stdout and flushes, as one unit (the caller serialises).
void WriteStdout(const std::string& data);

// ---- TCP (HTTP transport) -------------------------------------------------
using Sock = intptr_t;
constexpr Sock kBadSock = -1;

// Binds and listens on host:port (IPv4 dotted quad, or "localhost"). port 0 picks a
// free port; *boundPort receives the real one. kBadSock + err on failure.
Sock Listen(const std::string& host, int port, int* boundPort, std::string& err);
Sock Accept(Sock listener);                     // blocks; kBadSock when the listener closed
long Recv(Sock s, char* buf, size_t n);         // > 0 bytes, 0 = peer closed, < 0 = error/timeout
bool SendAll(Sock s, const std::string& data);
void SetRecvTimeout(Sock s, int ms);
void CloseSock(Sock s);

// True for 127.0.0.0/8, ::1 and "localhost".
bool IsLoopbackHost(const std::string& host);

// n bytes from the OS CSPRNG as lowercase hex (session ids).
std::string RandomHex(size_t nBytes);

} // namespace plat
} // namespace rmmcp
