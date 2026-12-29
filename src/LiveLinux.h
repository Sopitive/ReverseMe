// LiveLinux.h — Linux port of ReverseMe's live-process verbs.
//
// On Windows these verbs talked to an injected DLL (ReverseMeDll) over a named
// pipe (Session.* / PipeClient.* / Injector.*). On Linux a Wine/Proton process
// is an ordinary Linux process, so:
//
//   * attach/detach/status + read/write/deref/chain/vtable are served directly
//     by the one-shot CLI against the recorded pid using process_vm_readv /
//     process_vm_writev (NO stop, NO daemon) — see the memory verbs below.
//
//   * bp / bpclear / resume / status(paused) / getlogs / watch / hook / unhook /
//     callnow / call / calljson need ptrace, whose attachment dies with the
//     tracer. So `attach` also spawns a persistent background agent (this same
//     binary re-exec'd as `__rmagent <pid> <sock>`) that holds the ptrace
//     attachment and is driven over a unix-domain socket — mirroring the
//     Windows pipe-server architecture. The agent restores every software
//     breakpoint and detaches cleanly if it is told to quit or its socket goes
//     away, so the target is never left stopped or corrupted.
//
// All functions print to stdout/stderr exactly like the Windows verbs and
// return a process exit code.

#pragma once
#include <string>
#include <cstdint>
#include "LiveSession.h"   // ModuleInfo
#include <vector>

namespace live {

// ---- session / memory verbs (no agent, no ptrace) -------------------------
int Attach(const std::string& exeName);
int Detach();
int Status();
int Read (const std::string& addrExpr, const std::string& sizeStr);
int Write(const std::string& addrExpr, const std::string& hex);
int Deref(const std::string& addrExpr, const std::string& sizeStr);
int Chain(const std::string& addrExpr, const std::string& csv, const std::string& sizeStr);
int Vtable(const std::string& addrExpr, const std::string& countStr);

// ---- profile: statistical sampling profiler (docs/PROFILE.md) ---------------
// Self-contained foreground sampler: finds the pid, briefly interrupts each thread at `--hz`,
// unwinds + symbolizes the stack, splits on-CPU / off-CPU (with a wait reason), folds into a
// call tree, and writes a session dir (top table, collapsed stacks, flame SVG, samples.jsonl).
// Holds ptrace only for the sampling duration; leaves the target byte-for-byte pristine.
int Profile(const std::vector<std::string>& args);  // args = tokens after "profile"

// ---- agent-backed verbs (ptrace, over the unix socket) --------------------
int Bp(const std::vector<std::string>& bpArgs);  // bpArgs = tokens after "bp"
int BpClear(const std::string& addrExpr);
int Resume();
int GetLogs();
int Watch(int intervalMs);
int Hook(const std::string& addrExpr);
int Unhook(const std::string& addrExpr);
int CallNow(const std::string& addrExpr);
int Call(const std::string& addrExpr, const std::string& slot);
int CallJson(const std::string& maybeExpr, const std::string& maybeFile); // one or both
int SetMax(const std::string& n);
int Clr(const std::vector<std::string>& args);   // managed (.NET) threads / locks / deadlocks (LiveClr.cpp)
int Dump(const std::vector<std::string>& args);  // a full-memory Windows minidump of a Wine process, natively (LiveDump.cpp)
int FindWinePid(const std::string& exeOrPid);    // the newest Wine process running a .exe (LiveClr.cpp); 0 = none
bool WriteMiniDump(int pid, const std::string& out, std::string& err, std::string& note);
int Join(const std::string& targetId, const std::string& localId,
         const std::string& xuid, const std::string& tag);

// ---- building blocks for the instrument host (src/instr) -----------------------
std::vector<ModuleInfo> Modules(int pid);          // PE images mapped in pid (lowest..highest mapping)
bool ReadMemory(int pid, uint64_t addr, void* dst, size_t n);
bool WriteMemory(int pid, uint64_t addr, const void* src, size_t n);   // data; code via /proc/<pid>/mem
// The recorded session (pid, exe path, agent socket); false when not attached.
bool CurrentSession(int& pid, std::string& exe, std::string& sock);
bool AgentAlive();                                  // the session's agent answers PING
int AgentPid();                                     // ...and its own pid (0: no agent)
// Put back bytes from the patch journal a killed agent left (best effort). Returns the
// number of bytes restored; prints a note unless quiet.
int RestoreJournal(int pid, bool quiet);
// `attach` by pid without the CLI output: records the session, restores a dead agent's
// journal and spawns the agent (path empty = its mapped .exe image).
bool StartSession(int pid, std::string path, uint64_t base, bool quiet);
// `detach` without the CLI output (the agent restores everything and quits; with no agent
// left, the journal is restored here). false when there was no session.
bool EndSession();

// Hidden verb: the persistent ptrace agent. argv = ["__rmagent", pid, sock].
int AgentMain(int argc, char** argv);
// Hidden verb: the hook-session API self-test against tests/instrument_target (LiveSessionTest.cpp).
int LiveTestMain(int argc, char** argv);

} // namespace live
