/* hits.c -- eight threads that call one function without a break, for engine_test.py's part "queued": a breakpoint on inner() is hit all the time,
   so a pause or a detach often meets a thread whose hit the kernel has not reported yet. */
#include <pthread.h>
#include <stdint.h>
#include <unistd.h>
__attribute__((noinline)) uint64_t inner(uint64_t x) { uint64_t s = x; for (int i = 0; i < 20000; i++) s += i * x + (s >> 1); return s; }
volatile uint64_t g_sink;
static void *work(void *a) { for (uint64_t i = (uintptr_t)a;; i++) g_sink += inner(i); return 0; }
int main(void) {
    pthread_t t; alarm(120);   /* never left behind */
    for (intptr_t i = 0; i < 7; i++) pthread_create(&t, 0, work, (void *)i);
    work((void *)7); return 0;
}
