// spin.c - CPU-bound test target for `reverseme profile --engine perf` (PE .pdata unwind over a
// perf-captured stack). Built with mingw, run under wine. Spins forever in a 3-deep call chain so
// the sampler sees on-CPU PE frames: inner <- middle <- main. Kill it when done.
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
int main(void) {
    printf("spin running\n");
    fflush(stdout);
    uint64_t s = 0;
    for (uint64_t i = 0;; i++) s += middle(i);
    return (int)s;
}
