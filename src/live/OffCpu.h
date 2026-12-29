#pragma once
// live/OffCpu.h -- off-CPU sampling WITHOUT stopping the target (docs/PROFILE.md "Off-CPU without ptrace").
//
// A blocked thread's registers and stack do not change while it is blocked, so its call stack can be read
// from the outside with no ptrace stop: /proc/<pid>/task/<tid>/syscall gives the syscall number, its six
// arguments and the user sp/pc; process_vm_readv reads the (stable) stack; Wine's syscall frame on the Unix
// stack gives the Windows program's registers (liveunwind::WineSyscallFrame), and liveunwind::Walk unwinds
// the PE stack. The syscall arguments also name WHAT it waits on:
//   ntsync (Wine/Proton >= 10 with /dev/ntsync): the wait's object fds, each object's type/state, a mutex's
//     owner (a Wine thread id), and the waiter's own Wine thread id (so Wine ids map back to Linux tids);
//   futex: the address (a lock / condition variable / WaitOnAddress word);
//   read/poll on a pipe from inside an NT call: a wineserver round trip; ioctl/poll on /dev/nvidia*, /dev/dri:
//     the GPU driver; sleep, epoll, recv, ...
// The perf engine supplies on-CPU samples; this poller supplies the blocked ones at a lower rate.
#include "live/Unwind.h"
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace liveoff {

struct OffSample {
    int tid = 0;
    uint64_t t_ns = 0;                 // CLOCK_MONOTONIC
    char state = 'S';                  // S (sleeping) or D (uninterruptible, usually I/O)
    std::string wait;                  // ntsync / futex / wineserver / gpu-ioctl / gpu-wait / sleep / read / poll / ...
    std::string obj;                   // the wait object: "ntsync:mutex#41", "futex:0x7f12...", "/dev/nvidiactl", ""
    uint32_t ownerWine = 0;            // the holder of a waited-on ntsync mutex (Wine thread id), 0 = none/unknown
    uint32_t selfWine = 0;             // this thread's own Wine thread id when the wait revealed it
    std::vector<liveunwind::Frame> frames;   // innermost first; frame 0 = the native (Unix-side) pc, how="native"
};

// Classify a Linux syscall into a wait label from its number and the target of its first fd argument
// (readlink of /proc/<pid>/fd/<n>; "" when not an fd syscall). `inNtCall` = the thread is inside a Windows NT
// call (a Wine syscall frame was found), which is what makes a pipe read a wineserver round trip. Pure
// function (unit-tested from canned inputs).
std::string ClassifyWait(long nr, const std::string& fdTarget, bool inNtCall);

// /proc helpers (cheap, no ptrace).
std::vector<int> Tasks(int pid);
std::string ThreadName(int pid, int tid);                              // /proc/<pid>/task/<tid>/comm, trimmed
bool Schedstat(int pid, int tid, uint64_t& runNs, uint64_t& runqNs, uint64_t& slices);   // /proc/.../schedstat
int FindWineserver(int pid);                                           // the wineserver serving pid's prefix, 0 if none

class Poller {
public:
    Poller(int pid, std::vector<liveunwind::ModuleRange> mods, liveunwind::ReadFn read, int maxFrames = 64);
    ~Poller();
    Poller(const Poller&) = delete;
    Poller& operator=(const Poller&) = delete;

    // One pass over the target's threads: every blocked thread yields one OffSample (running threads are the
    // perf engine's job). Threads whose syscall (number, args, sp, pc) is unchanged since the last pass reuse
    // their previous stack (a thread parked in the same wait), so a mostly idle process costs little.
    void poll(uint64_t now_ns, std::vector<OffSample>& out);

    std::map<uint32_t, int> wineToLinux;       // Wine thread id -> Linux tid, learned from ntsync waits
    std::map<int, std::string> names;          // Linux tid -> thread name (comm), refreshed periodically
    uint64_t passes = 0, walked = 0, reused = 0, raced = 0, unreadable = 0;
    bool syscallReadable = true;               // false once /proc/<tid>/syscall is denied (ptrace_scope)

private:
    struct Last { std::string key; OffSample s; };
    std::string fdTarget(int fd, uint64_t now_ns);
    void describeNtsync(const uint64_t args[6], OffSample& s);
    std::string ntsyncObj(int fd, uint32_t& mutexOwner);

    int pid_;
    int pidfd_ = -1;
    std::vector<liveunwind::ModuleRange> mods_;
    liveunwind::ReadFn read_;
    int maxFrames_;
    liveunwind::WalkCache* wc_ = nullptr;
    std::map<int, Last> last_;
    std::map<int, uint64_t> frameAt_;                           // tid -> its Wine syscall frame address
    std::map<int, std::pair<uint64_t, std::string>> fdCache_;   // fd -> (time read, readlink target)
    uint64_t lastNames_ = 0;
};

}  // namespace liveoff
