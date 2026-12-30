// spin_mt.c - multi-threaded CPU-bound test target for `reverseme profile --engine perf`.
// Spawns N worker threads each spinning in inner<-middle<-worker, to exercise the per-thread perf
// rings, the WalkCache, and concurrent unwinding. Built with mingw, run under wine. Kill when done.
#include <windows.h>
#include <stdint.h>
#include <stdio.h>

__declspec(noinline) uint64_t inner(uint64_t x) {
    uint64_t s = 0;
    for (uint64_t i = 0; i < 200000; i++) s += i * x + (s >> 1) + (i ^ x);
    return s;
}
__declspec(noinline) uint64_t middle(uint64_t x) {
    uint64_t s = 0;
    for (int k = 0; k < 40; k++) s += inner(x + (uint64_t)k);
    return s;
}
volatile uint64_t g_sink;   // without a use of the result gcc drops the calls
DWORD WINAPI worker(LPVOID arg) {
    uint64_t s = 0, id = (uint64_t)(uintptr_t)arg;
    for (uint64_t i = 0;; i++) g_sink = s += middle(i + id);
    return (DWORD)s;
}
int main(void) {
    printf("spin_mt running\n"); fflush(stdout);
    for (int i = 0; i < 7; i++) CreateThread(NULL, 0, worker, (LPVOID)(uintptr_t)i, 0, NULL);
    worker((LPVOID)(uintptr_t)7);   // main thread spins too (8 total)
    return 0;
}
