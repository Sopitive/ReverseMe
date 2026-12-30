// itarget.c - test target for `reverseme instrument` / `trace` (tests/instrument.sh).
// Built with mingw-w64, run under wine in a scratch prefix. Harmless: it only calls its own
// small functions in a loop. Every function is exported so the names provider (PE exports)
// knows it by name. One "round" (g_round++) calls, on the main thread:
//   it_add(round, 7)  it_scale(2.5, 4.0f)  it_point(&g_pt)  it_fact(5)  it_strlen("hello, world")
//   it_store(round)   and both worker threads call it_work(id, round) once per round.
// Build: x86_64-w64-mingw32-gcc -O1 -o itarget.exe itarget.c (results of it_point / it_strlen
// go to g_sink so the calls are kept).
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

#define EXP __declspec(dllexport) __attribute__((noinline, used))
#define EXPV __declspec(dllexport)

typedef struct it_point { int32_t x, y; float w; char tag[8]; } it_point_t;

EXPV volatile int64_t g_round = 0;
EXPV volatile int64_t g_value = 0;
EXPV volatile int64_t g_last_add = 0;
EXPV volatile double  g_last_scale = 0;
EXPV volatile int64_t g_work[2] = { 0, 0 };
EXPV volatile int64_t g_go = 1;
EXPV volatile int64_t g_sink = 0;
EXPV it_point_t g_pt = { 3, 4, 1.5f, "PT" };
EXPV char g_marker[32] = "RM-INSTR-MARKER-0123";

EXP int64_t it_add(int64_t a, int64_t b) { return a + b; }
EXP double  it_scale(double x, float y) { return x * (double)y; }
EXP int32_t it_point(const it_point_t* p) { return p->x * 100 + p->y; }
EXP int64_t it_fact(int64_t n) { if (n <= 1) return 1; return n * it_fact(n - 1); }
EXP int64_t it_strlen(const char* s) { int64_t n = 0; while (s[n]) n++; return n; }
EXP void    it_store(int64_t v) { g_value = v * 3; }
EXP int64_t it_work(int64_t id, int64_t r) { return id * 1000 + r; }
EXP int64_t it_mul3(int64_t a, int64_t b, int64_t c) { return a * b * c; }

static DWORD WINAPI worker(LPVOID p) {
    int64_t id = (int64_t)(intptr_t)p, seen = -1;
    for (;;) {
        int64_t r = g_round;
        if (r != seen) { g_work[id] = it_work(id, r); seen = r; }
        Sleep(1);
    }
    return 0;
}

int main(int argc, char** argv) {
    int ms = argc > 1 ? atoi(argv[1]) : 50;
    printf("itarget pid=%lu base=%p it_add=%p\n", GetCurrentProcessId(), GetModuleHandleA(NULL), (void*)it_add);
    fflush(stdout);
    CreateThread(NULL, 0, worker, (LPVOID)(intptr_t)0, 0, NULL);
    CreateThread(NULL, 0, worker, (LPVOID)(intptr_t)1, 0, NULL);
    for (;;) {
        if (!g_go) { Sleep(5); continue; }
        int64_t r = g_round + 1;
        g_last_add = it_add(r, 7);
        g_last_scale = it_scale(2.5, 4.0f);
        g_sink = it_point(&g_pt);
        it_fact(5);
        g_sink += it_strlen("hello, world");
        it_store(r);
        g_round = r;
        Sleep(ms);
    }
}
