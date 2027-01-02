// live/QueuedTrap.h -- a breakpoint hit the kernel still holds back when a thread answers PTRACE_INTERRUPT.
#pragma once
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <cstdint>

// A thread that ran an int3 just as it was asked to stop reports the stop first: its SIGTRAP stays queued while rip is already one
// byte into the instruction. Taken here, before anyone looks at the thread or lets it go. It runs no code of its own meanwhile: the
// kernel delivers a queued trap before it returns to the program. Gives the wait status to go on with, `st` when nothing was queued.
inline int TakeQueuedTrap(pid_t t, int st) {
    for (int i = 0; i < 4 && WIFSTOPPED(st) && ((unsigned)st >> 16) == 128 /*PTRACE_EVENT_STOP*/; ++i) {
        struct { uint64_t off; uint32_t flags; int32_t nr; } ask = { 0, 0, 16 };   // ptrace_peeksiginfo_args: this thread's own queue
        siginfo_t q[16]; const long n = ptrace((__ptrace_request)0x4209 /*PTRACE_PEEKSIGINFO*/, t, &ask, q);
        bool trap = false; for (long k = 0; k < n; ++k) trap |= q[k].si_signo == SIGTRAP && q[k].si_code > 0;   // from the processor, not sent by a program
        int next = 0;
        if (!trap || ptrace(PTRACE_CONT, t, 0, 0) != 0 || waitpid(t, &next, __WALL) != t) break;
        st = next;
    }
    return st;
}
