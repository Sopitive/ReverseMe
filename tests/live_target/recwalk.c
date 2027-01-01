// tests/live_target/recwalk.c -- a target whose data flow is known, for the debugger's recording (engine_test.py --part record):
//   g_src = i * 7                          computed in compute()
//   g_dst = g_src                          copied by carry(), through a local on the stack
//   g_buf[k] = i + k, k = 0..15            written by fill(), one element per round
//   g_fact = fact(5)                       a recursion: stepping over a call must not stop in a deeper round of it
//   g_tick = GetTickCount()                a call out of the module, whose own memory writes nobody sees
//   g_fsum += 0.5                          through an xmm register
// Build: x86_64-w64-mingw32-gcc -O1 -o recwalk.exe recwalk.c     a Linux program: gcc -O1 -o recwalk recwalk.c
// (built for Linux, the functions keep the Windows calling convention, so the test reads the same registers)
#include <stdint.h>
#include <stdio.h>
#ifdef _WIN32
#include <windows.h>
#define FN __declspec(noinline)
#else
#include <time.h>
#include <unistd.h>
#define FN __attribute__((noinline, ms_abi))
static uint32_t GetTickCount(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint32_t)(t.tv_sec * 1000 + t.tv_nsec / 1000000); }
static void Sleep(unsigned ms) { usleep(ms * 1000); }
#endif

volatile uint64_t g_src = 1, g_dst = 1, g_fact = 1, g_rounds = 1;
volatile uint32_t g_tick = 1, g_buf[16] = { 1 };
volatile double g_fsum = 1.0;

FN uint64_t compute(uint64_t i) { return i * 7; }
FN void carry(volatile uint64_t* to, volatile uint64_t* from) { volatile uint64_t local = *from; *to = local; }
FN void fill(uint64_t i) { for (int k = 0; k < 16; ++k) g_buf[k] = (uint32_t)i + k; }
FN uint64_t fact(uint64_t n) { if (n < 2) return 1; return n * fact(n - 1); }
FN void tick(void) { g_tick = GetTickCount(); }
FN void fsum(void) { g_fsum = g_fsum + 0.5; }

FN uint64_t one_round(uint64_t i) {
    g_src = compute(i);
    carry(&g_dst, &g_src);
    fill(i);
    g_fact = fact(5);
    fsum();
    tick();
    g_rounds = i;
    return g_dst;
}

int main(void) {
    printf("recwalk ready\n"); fflush(stdout);
    for (uint64_t i = 1;; ++i) { one_round(i); Sleep(50); }
}
