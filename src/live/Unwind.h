#pragma once
// live/Unwind.h -- the call stack of a stopped thread, the way Windows x64 unwinds it (RtlVirtualUnwind): each frame's
// function is looked up in its module's exception directory (.pdata RUNTIME_FUNCTION), its UNWIND_INFO codes (.xdata)
// undo the prolog (pushes, stack allocation, frame register, saved registers, chained info, machine frames), and the
// return address is at the unwound rsp. A thread stopped in an epilog is unwound by emulating the rest of the epilog
// (pop / add rsp / lea rsp / ret). Code without unwind data (a leaf, or Wine's Unix side) falls back to the return
// address at [rsp] for a PE leaf, and else to a scan of the stack for addresses right after a call instruction
// (marked "scan": a guess).
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace liveunwind {

struct ModuleRange { std::string name; uint64_t base = 0, end = 0; };

struct Frame {
    uint64_t pc = 0;          // where this frame is (frame 0: rip; then return addresses)
    uint64_t sp = 0;          // rsp in this frame
    uint64_t func = 0;        // the function's start (from .pdata), 0 when not known
    std::string module;
    std::string how;          // "unwind" | "leaf" | "epilog" | "scan" | "machframe"
};

using ReadFn = std::function<size_t(uint64_t, void*, size_t)>;

// Optional persistent cache of per-module unwind data (.pdata). A sampling profiler Walks thousands
// of times against the same modules; without a cache each Walk re-reads every module's whole
// exception directory through `read` (process_vm_readv), which dominates and makes a perf drain fall
// behind. Create one, pass it to every Walk of a session, free it after. Not thread-safe; valid only
// while the module set and their .pdata are unchanged. nullptr (the default) = the old per-call cache.
struct WalkCache;
WalkCache* WalkCacheNew();
void WalkCacheFree(WalkCache*);

// regs: rax rcx rdx rbx rsp rbp rsi rdi r8..r15 (the x64 register numbering of unwind codes), plus rip.
std::vector<Frame> Walk(const uint64_t regs[16], uint64_t rip, const std::vector<ModuleRange>& mods, const ReadFn& read, int maxFrames = 64, WalkCache* cache = nullptr);

// A thread inside Wine's Unix side (a syscall, a Unix library such as the GPU driver, or blocked in the kernel) is
// on its Unix stack; the Windows program's registers sit in Wine's `struct syscall_frame` at the top of that stack
// (rax..r15 at +0x00..+0x68, rip +0x70, cs 0x33 +0x78, eflags +0x80, rsp +0x88, ss 0x2b +0x90, rbp +0x98).
// Scan upward from the Unix `sp` (up to maxScan bytes) for that machine frame whose rip lies in a PE module and
// restore the program's registers (rsp/rip + the callee-saved set) so Walk can unwind the PROGRAM stack.
// Returns false when no frame is found (not a Wine thread, or the frame is beyond maxScan).
bool WineSyscallFrame(const ReadFn& read, uint64_t sp, const std::vector<ModuleRange>& mods,
                      uint64_t regsOut[16], uint64_t& ripOut, size_t maxScan = 32768, uint64_t* frameAt = nullptr);
// The same, reading only a frame already known to sit at `at` (Wine's syscall frame lives at a fixed address per
// thread, so a sampler caches it after the first scan). False when `at` no longer holds a valid frame.
bool WineSyscallFrameAt(const ReadFn& read, uint64_t at, const std::vector<ModuleRange>& mods,
                        uint64_t regsOut[16], uint64_t& ripOut);

} // namespace liveunwind
