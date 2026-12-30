#pragma once
// live/OsWin.h -- what the live server needs from Windows, without <windows.h> (win/OsWin.cpp has it): another process's
// memory, its map, the process and thread lists, starting a program, memory inside the target.
#ifdef _WIN32
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace liveos {

// One run of pages with the same rights. perm is written like /proc/<pid>/maps ("rwxp"; s = shared with others),
// path the file behind it as a drive path ("" = private memory).
struct Region { uint64_t lo, hi; std::string perm, path; };
struct Proc { int pid; std::string name, cmd; };
struct Thread { int tid; std::string name, state; uint64_t sp, pc; };

size_t Read(int pid, uint64_t a, void* dst, size_t n);        // bytes read from the start (stops at an unreadable page)
bool Write(int pid, uint64_t a, const void* src, size_t n);   // read-only and code pages too
std::vector<Region> Regions(int pid);                         // committed memory only
std::vector<std::pair<uint64_t, uint64_t>> FreeGaps(int pid); // [lo, hi) nothing is reserved in
std::string OpenProblem(int pid);                             // "" = memory can be read; else why not
std::vector<Proc> Procs();                                    // the ones this user can read
std::vector<Thread> Threads(int pid);                         // sorted by id
int FindPid(const std::string& exeOrPid);                      // the newest process with that name; 0 = none
std::string NameOfThread(int tid);
uint64_t Alloc(int pid, uint64_t at, uint64_t size, std::string& err);   // rwx; at 0 = anywhere; 0 = failed
bool Free(int pid, uint64_t at, std::string& err);
bool Protect(int pid, uint64_t at, uint64_t size, bool r, bool w, bool x, std::string& err);

// Start a program. env is added to ours; log takes its stdout and stderr ("" = a console of its own when it is a
// console program). flags: extra CreateProcess flags (the debugger's).
struct SpawnArgs { std::vector<std::string> argv; std::vector<std::pair<std::string, std::string>> env; std::string cwd, log; };
bool WriteDump(int pid, const std::string& out, std::string& err);   // a full-memory minidump
bool Spawn(const SpawnArgs& a, unsigned long flags, int& pid, std::string& err);

void EnableDebugPrivilege();                                  // an administrator may debug other users' processes
std::string ErrText(unsigned long code);
std::string ThreadName(void* thread);                         // SetThreadDescription's name; a HANDLE
uint64_t ThreadTeb(void* thread);
std::string FilePath(void* file);                             // the drive path of an open file; a HANDLE

} // namespace liveos
#endif
