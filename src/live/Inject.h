#pragma once
// live/Inject.h -- run a system call inside another process (Linux, ptrace): what `alloc` in an auto-assembler script
// needs (mmap in the target, near the code it hooks) and `dealloc` (munmap).
//
// No code of the target is written: the thread's registers point at a `syscall` instruction that already exists in
// one of its executable mappings (any 0f 05 byte pair works, even inside another instruction, since rip is set to it
// directly), one single-step runs it, and the registers are put back. orig_rax = -1 while it runs so a thread
// stopped inside a system call of its own does not have that call restarted over ours; restoring every register
// afterwards restores the restart.
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace liveinj {

struct Gap { uint64_t lo, hi; };

// An address of 0f 05 in an executable mapping of `pid` (0 = none found).
uint64_t FindSyscallInsn(int pid);

// `tid` is ptrace-stopped by the caller (and stays stopped). Runs syscall `nr` with up to six arguments.
// `otherStop` receives a wait status for a stop that was not ours (a signal that arrived meanwhile): the caller
// delivers it when the thread continues (-1 = none).
bool Syscall(int tid, uint64_t sysAddr, long nr, const std::vector<uint64_t>& args, uint64_t& ret, int& otherStop, std::string& err);

// For a process nobody traces: seize its main thread, interrupt it, run f, detach (a signal that arrived meanwhile is
// delivered at the detach).
bool WithSeized(int pid, const std::function<bool(int tid, int& otherStop, std::string& err)>& f, std::string& err);

// Free address ranges of `pid` (between its mappings), lowest first.
std::vector<Gap> FreeGaps(int pid);

// Where to map `size` bytes so that every byte is within 2 GB - 64 KB of `near` (rel32 jumps both ways), in the
// free gaps, closest first. Aligned to 64 KB (Windows' allocation granularity, which Wine keeps).
std::vector<uint64_t> NearCandidates(int pid, uint64_t near, uint64_t size);

} // namespace liveinj
