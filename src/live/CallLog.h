#pragma once
// live/CallLog.h -- `reverseme calllog`: the OS/API boundary of a live Wine/Proton process as a flight recorder.
//
// Emulator projects log every OS / kernel / service call a title makes (Xenia's kernel shims with per-export call
// counters, PPSSPP's NID-typed HLE log, yuzu/Ryujinx service-command logging, shadPS4's logged stubs). For a title
// that an HLE runtime loads under Wine (GTA VI in VIctory), the same boundary is the title image's import address
// table: every GDK / Win32 import the title calls goes through one IAT slot, bound by the runtime to its own HLE
// function or to a Wine DLL.
//
//   map    each IAT slot: the import, and what it is bound to now (the HLE function's PDB name, a host DLL's
//          export, a data import, an unbound stub) plus a per-DLL coverage summary. Reads memory only.
//   start  allocates two regions in the target (a system call run by one stopped thread), writes one small
//          thunk per import, and points the IAT slots at them while every thread is stopped (a few ms). Each
//          thunk records {tsc, import, Wine thread id, return address, rcx, rdx, r8, r9} into a per-thread ring
//          and bumps a per-import counter, then jumps to the original target: no thread ever stops again,
//          nothing returns through our code (so unwinding and exceptions see the original stack), and only
//          rax / r10 / r11 / flags are used (volatile at a call in the Windows x64 ABI).
//   show   reads the rings and counters (process_vm_readv): top imports, per-thread last calls with their
//          age, threads that went quiet (the hang question: what did this thread call last, and when).
//   stop   puts every IAT slot back (threads stopped again for the writes). The regions stay mapped: a thread
//          may still be inside a thunk, and a few MB is a fair price for never crashing the target.
//
// docs/RE-LESSONS-EMULATORS.md (gap 1).
#include <cstdint>
#include <string>
#include <vector>

namespace live {
int CallLog(const std::vector<std::string>& args);   // args = tokens after "calllog"
}

namespace calllog {
// The thunk for import `idx`: records into `rings` (1024 slots of `stride` bytes; `perThread` records of 64
// bytes after a 64-byte header), increments the u64 at `counter`, then `jmp [rip+0]` to the 8 bytes that
// follow (the original target, filled in by the caller at the returned offset). Exposed for the selftest.
std::vector<uint8_t> Thunk(uint32_t idx, uint64_t rings, uint32_t stride, uint32_t perThread, uint64_t counter, size_t& origOff);
constexpr uint32_t kSlots = 1024;      // threads, keyed by (Wine thread id >> 2) & 1023
constexpr uint32_t kRec = 64;
struct Rec { uint64_t seq, tsc; uint32_t idx, wtid; uint64_t ret, rcx, rdx, r8, r9; };
static_assert(sizeof(Rec) == kRec, "record layout");
int SelfTest();
}
