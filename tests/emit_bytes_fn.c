/* emit_bytes_fn.c -- native differential test of C-translated functions (tests/emit_bytes.sh, docs/EMIT.md).
 *   emit_bytes_fn <original.dll> <rebuilt.dll> <list.tsv> [trials] [seed] [skip lines] [count]
 *   (FN_VERBOSE=1 prints each function first, for a driver that restarts after a function that kills the host: tools/emit/fndiff.py)
 * list.tsv: name<TAB>original rva<TAB>rebuilt rva<TAB>number of integer arguments (0-4)[<TAB>bits of the result, default 64[<TAB>argument kinds]]
 *   argument kinds: one letter per argument, p pointer, q 64-bit integer, d 32-bit, w 16-bit, b 8-bit or bool, f flags (default q)
 * Both DLLs are mapped without running DllMain or resolving imports; each listed function is called in both images with the same randomized
 * arguments (small integers, -1, flags, lengths, pointers into a scratch buffer holding the same random bytes in one of six shapes: random,
 * 0..3, sparse, pointer slots, text, small counts) and the return value and the buffer bytes are compared.
 * Every call runs on a stack scrubbed with one of two patterns: the original is called with both, and a trial whose original result depends
 * on the pattern (it reads uninitialised stack) is not compared; a translation whose result depends on the pattern while the original's does
 * not is reported as `uninitialised read`. A fault must happen in both or in neither. A function that does not return within 4 s is reported
 * (`HANG`: 25 s, only when the 1.5 s recovery fails) and ends the host (the driver restarts after it); a call running longer than 1.5 s counts as a hang in that copy and must happen in both or neither. Intended for leaf functions that touch nothing but their arguments.
 * Prints one line per failing function (first failing class) and a summary; with FN_ALL=1 every failing trial. Never calls an export.
 * Built with x86_64-w64-mingw32-gcc -O0. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned long long u64;
typedef u64 (*fn4)(u64, u64, u64, u64);
#define SCR 0x10000
#define CEN 0x4000                       /* pointers point into [CEN, CEN+4096): 16 KB of scratch below, 44 KB above */
static unsigned char* bufs;   /* SCR bytes between two 16 MB reserved-but-uncommitted regions: a runaway loop or index faults, in both copies alike */
static CONTEXT g_resume; static HANDLE g_main;
static volatile int g_active, g_faulted;
static volatile DWORD g_code; static volatile u64 g_rip; static volatile DWORD g_start;
static volatile int g_side; static char g_name[200]; static volatile int g_idx;
static volatile DWORD g_ms;
static fn4 g_fn; static u64 g_a[4], g_ret;
static u64 rs = 88172645463325252ull, rs0;
static u64 rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }
static u64 g_lo[2], g_hi[2];   /* the two images: a value inside each is an address of that image, equal when both are */
static u64 g_stk;   /* an address on this thread's stack: frame layouts differ between the copies, so stack addresses are equal when both are near it */
static int inimg(u64 v, int w) { return (v >= g_lo[w] && v < g_hi[w]) || (v + (1u << 20) >= g_stk && v < g_stk + (1u << 20)); }
static int same_ret(u64 a, u64 b) { return a == b || (inimg(a, 0) && inimg(b, 1)); }
static int g_bad;   /* first offset same_buf could not explain */
static int same_buf(const unsigned char* a, const unsigned char* b) {   /* equal, except 8-byte windows (any alignment) that hold an address of each image */
    for (int i = 0; i < SCR; ++i) {
        if (a[i] == b[i]) continue;
        int j, hit = 0;
        for (j = i > 7 ? i - 7 : 0; j <= i && j + 8 <= SCR && !hit; ++j) {
            u64 x, y; memcpy(&x, a + j, 8); memcpy(&y, b + j, 8);
            if (inimg(x, 0) && inimg(y, 1)) hit = 1;
        }
        if (!hit) { g_bad = i; return 0; }
        i = j + 6;   /* past the pointer */
    }
    return 1;
}
static LONG CALLBACK veh(EXCEPTION_POINTERS* ep) {
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_active || c == 0xE06D7363 || (c & 0xF0000000) == 0x40000000) return EXCEPTION_CONTINUE_SEARCH;
    g_faulted = 1; g_code = c; g_rip = ep->ContextRecord->Rip;
    RtlRestoreContext(&g_resume, NULL);
    return EXCEPTION_CONTINUE_EXECUTION;
}
static LONG WINAPI last_resort(EXCEPTION_POINTERS* ep) {   /* a fault outside a guarded call, or on a dead stack: end the host instead of starting Wine's debugger */
    printf("CRASH %s (list line %d): exception %08lx at %p\n", g_name, g_idx, (unsigned long)ep->ExceptionRecord->ExceptionCode, (void*)ep->ContextRecord->Rip);
    fflush(stdout); TerminateProcess(GetCurrentProcess(), 8);
    return EXCEPTION_EXECUTE_HANDLER;
}
static DWORD WINAPI watchdog(LPVOID p) {
    (void)p;
    for (;;) {
        Sleep(250);
        if (g_active && GetTickCount() - g_start > 1500) {   /* an endless loop: resume the main thread as if the call had faulted */
            SuspendThread(g_main);
            if (g_active) { g_code = 0xDEAD0001; g_faulted = 1; g_active = 0; SetThreadContext(g_main, &g_resume); }
            ResumeThread(g_main);
            g_start = GetTickCount() + 20000; Sleep(250); continue;
        }
        if (g_active && GetTickCount() - g_start > 25000) {
            printf("HANG  %s (list line %d): %s copy does not return\n", g_name, g_idx, g_side ? "rebuilt" : "original");
            fflush(stdout); TerminateProcess(GetCurrentProcess(), 9);
        }
    }
    return 0;
}
static void __attribute__((noinline)) scrub(unsigned char v) { volatile unsigned char b[16384]; for (int i = 0; i < 16384; ++i) b[i] = v; }
static int guarded_call(unsigned char pat) {
    g_faulted = 0; g_active = 0; g_code = 0;
    RtlCaptureContext(&g_resume);
    if (g_faulted) { g_active = 0; return g_code == 0xDEAD0001 ? 2 : 0; }
    scrub(pat);
    g_start = GetTickCount(); g_active = 1; g_ret = g_fn(g_a[0], g_a[1], g_a[2], g_a[3]); g_active = 0; g_ms = GetTickCount() - g_start;
    return 1;
}
static void fill(unsigned char* b, int shape) {
    for (int i = 0; i < SCR; ++i) b[i] = 0;
    switch (shape) {
    case 0: for (int i = 0; i < SCR; ++i) b[i] = (unsigned char)rnd(); break;
    case 1: for (int i = 0; i < SCR; ++i) b[i] = (unsigned char)(rnd() % 4); break;
    case 2: for (int i = 0; i < SCR; i += 8) { u64 r = rnd(); if (!(r & 7)) b[i + (r >> 8) % 8] = (unsigned char)(r >> 16); } break;
    case 3: for (int i = 0; i < SCR; i += 8) {
                u64 r = rnd(), v = r >> 8; unsigned k = r % 4;
                if (k == 1) v = v % 256; else if (k == 2) v = (u64)(bufs + CEN + (v % 4096 & ~7ull)); else if (k == 3) v = 0;
                memcpy(b + i, &v, 8);
            } break;
    case 4: for (int i = 0; i < SCR; ++i) { u64 r = rnd(); b[i] = r % 24 == 0 ? 0 : (unsigned char)(0x20 + (r >> 8) % 95); } break;
    default: for (int i = 0; i < SCR; i += 4) { unsigned v = (unsigned)(rnd() % 101); memcpy(b + i, &v, 4); } break;
    }
}

int main(int argc, char** argv) {
    if (argc < 4) { fprintf(stderr, "usage: %s original.dll rebuilt.dll list.tsv [trials] [seed] [skip] [count]\n", argv[0]); return 2; }
    setvbuf(stdout, NULL, _IONBF, 0);
    int skip = argc > 6 ? atoi(argv[6]) : 0, lineno = 0, count = argc > 7 ? atoi(argv[7]) : 1 << 30;
    int trials = argc > 4 ? atoi(argv[4]) : 100, all = getenv("FN_ALL") != NULL;
    if (argc > 5) rs ^= strtoull(argv[5], 0, 0) * 0x9E3779B97F4A7C15ull;
    rs0 = rs;
    { unsigned char* r = VirtualAlloc(NULL, SCR + 0x2000000, MEM_RESERVE, PAGE_NOACCESS); bufs = r + 0x1000000; VirtualAlloc(bufs, SCR, MEM_COMMIT, PAGE_READWRITE); }   /* 16 MB of unmapped address space each side: a wild index faults in both copies */
    HMODULE m[2] = { LoadLibraryExA(argv[1], NULL, DONT_RESOLVE_DLL_REFERENCES), LoadLibraryExA(argv[2], NULL, DONT_RESOLVE_DLL_REFERENCES) };   /* no DllMain: the functions are pure */
    if (!m[0] || !m[1]) { printf("FAIL  LoadLibrary %lu / %lu\n", m[0] ? 0 : GetLastError(), m[1] ? 0 : GetLastError()); return 1; }
    SetUnhandledExceptionFilter(last_resort); SetErrorMode(SEM_NOGPFAULTERRORBOX | SEM_FAILCRITICALERRORS);
    for (int w = 0; w < 2; ++w) {
        IMAGE_NT_HEADERS64* nt = (IMAGE_NT_HEADERS64*)((char*)m[w] + ((IMAGE_DOS_HEADER*)m[w])->e_lfanew);
        g_lo[w] = (u64)m[w]; g_hi[w] = g_lo[w] + nt->OptionalHeader.SizeOfImage;
    }
    { volatile int here; g_stk = (u64)&here; }
    AddVectoredExceptionHandler(1, veh);
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &g_main, 0, FALSE, DUPLICATE_SAME_ACCESS);
    CreateThread(NULL, 0, watchdog, NULL, 0, NULL);
    FILE* f = fopen(argv[3], "r"); char line[512];
    int nfn = 0, nbad = 0, ncalls = 0, nnondet = 0;
    while (f && fgets(line, sizeof line, f)) {
        char name[200], kinds[8] = "qqqq"; unsigned ro, rn, na, rb = 64;
        char tail[64] = "";
        int got = sscanf(line, "%199[^\t]\t%x\t%x\t%u\t%u\t%7s", name, &ro, &rn, &na, &rb, tail);
        if (got < 4) continue;
        if (got >= 6) { for (int i = 0; i < 4 && tail[i]; ++i) kinds[i] = tail[i]; }
        if (lineno++ < skip) continue;
        if (nfn >= count) break;
        ++nfn; strcpy(g_name, name);
        rs = rs0; for (const char* c = name; *c; ++c) rs = (rs ^ (unsigned char)*c) * 0x100000001B3ull; if (!rs) rs = 1;   /* per-function stream: a function runs the same alone */ g_idx = lineno - 1;
        if (getenv("FN_VERBOSE")) printf("# %d %s\n", lineno - 1, name);
        int npp = 0, alias = 0; for (unsigned i = 0; i < na && i < 4; ++i) npp += kinds[i] == 'p';
        const char* why = NULL; int bad_trial = -1, ndet = 0; char note[128] = "";
        for (int t = 0; t < trials && (!why || all); ++t) {
            u64 val[4];
            for (unsigned i = 0; i < 4; ++i) {
                u64 r = rnd(); val[i] = rnd(); char k = kinds[i];
                if (k == 'p') {
                    unsigned c = r % 8;
                    u64 off = c < 5 ? (val[i] % 2048 & ~15ull) : c == 5 ? val[i] % 64 : (val[i] % 3000);
                    /* three trials in four give each pointer its own 8 KB slot (structure copies between two arguments are not meant to overlap) */
                    val[i] = (u64)(bufs + ((t & 3) ? 0x2000 * (i + 1) : CEN) + off);
                }
                else {
                    unsigned c = r % 16;
                    if (c <= 3) val[i] = val[i] % 70; else if (c == 4) val[i] = (u64)-1 - val[i] % 3;
                    else if (c <= 6) val[i] = 1ull << (val[i] % 32); else if (c <= 9) val[i] = 1 + val[i] % 256;
                    else if (c == 10) val[i] = 0; else if (c <= 13) val[i] = val[i] % 4096;
                    else if (c == 14) val[i] = (u64)(unsigned)val[i];
                    if (k == 'd') val[i] = (u64)(unsigned)val[i]; else if (k == 'w') val[i] = (unsigned short)val[i]; else if (k == 'b') val[i] = (unsigned char)(c <= 5 ? val[i] : val[i] % 3);
                }
            }
            static unsigned char seedbuf[SCR];
            fill(seedbuf, (t + nfn) % 6);
            if (t % 7 == 6) {   /* every 7th trial: a PE image header at each pointer argument (functions that walk NT headers and section tables) */
                for (unsigned i = 0; i < na && i < 4; ++i) {
                    if (kinds[i] != 'p') continue;
                    unsigned char* h = seedbuf + (val[i] - (u64)bufs);
                    if (val[i] - (u64)bufs + 0x400 > SCR) continue;
                    unsigned lf = 0x40 + 8 * (unsigned)(rnd() % 8), ns = 1 + (unsigned)(rnd() % 5), opt = (rnd() & 1) ? 0xE0 : 0xF0;
                    memset(h, 0, 0x400); h[0] = 'M'; h[1] = 'Z'; memcpy(h + 0x3C, &lf, 4);
                    memcpy(h + lf, "PE\0\0", 4); *(unsigned short*)(h + lf + 6) = (unsigned short)ns; *(unsigned short*)(h + lf + 20) = (unsigned short)opt;
                    unsigned va = 0x1000;
                    for (unsigned k = 0; k < ns; ++k) {
                        unsigned char* sh = h + lf + 24 + opt + 40 * k; unsigned vs = 0x200 * (1 + (unsigned)(rnd() % 8));
                        if (sh + 40 > seedbuf + SCR) break;
                        memcpy(sh, k ? ".data" : ".text", 6); memcpy(sh + 8, &vs, 4); memcpy(sh + 12, &va, 4); va += (vs + 0xFFF) & ~0xFFFu;
                    }
                }
            }
            u64 ret[4], ok[4], frip[4]; DWORD ms[4], fcode[4]; static unsigned char after[4][SCR];
            for (int w = 0; w < 4; ++w) {   /* original/pattern A, original/B, rebuilt/A, rebuilt/B */
                memcpy(bufs, seedbuf, SCR);   /* the same buffer address in every run, so pointer results compare */
                for (unsigned i = 0; i < 4; ++i) g_a[i] = i < na ? val[i] : 0;
                g_side = w >> 1; g_fn = (fn4)((char*)m[w >> 1] + ((w >> 1) ? rn : ro));
                ok[w] = guarded_call((w & 1) ? 0xC3 : 0x5A); fcode[w] = g_code; frip[w] = g_rip - (u64)m[w >> 1]; ms[w] = ok[w] == 2 ? 99999 : g_ms; ret[w] = g_ret; ++ncalls;
                if (ok[w] != 1) ret[w] = 0;
                memcpy(after[w], bufs, SCR);
                if (rb < 64) ret[w] = rb ? ret[w] & ((1ull << rb) - 1) : 0;
            }
            if ((ok[0] == 2 && ok[2] == 1 && ms[2] > 100) || (ok[2] == 2 && ok[0] == 1 && ms[0] > 100)) { ++ndet; continue; }   /* one copy hangs while the other is merely slow: the input is a huge loop count */
            if (ok[0] != ok[1] || (ok[0] == 1 && (ret[0] != ret[1] || memcmp(after[0], after[1], SCR)))) { ++ndet; ++nnondet; continue; }   /* reads uninitialised stack */
            const char* w2 = NULL;
            if (ok[0] != ok[2]) w2 = ok[2] == 2 ? "hangs only in the rebuilt copy" : ok[0] == 2 ? "hangs only in the original" : ok[0] ? "faults only in the rebuilt copy" : "faults only in the original";
            else if (ok[0] == 1 && !same_ret(ret[0], ret[2])) w2 = "return value";
            else if (ok[0] == 1 && !same_buf(after[0], after[2])) { w2 = "buffer contents"; int i = g_bad; snprintf(note, sizeof note, " [first difference at scratch+0x%x: original %02x rebuilt %02x, seed %02x]", i, after[0][i], after[2][i], seedbuf[i]); }
            else if (ok[2] != ok[3] || (ok[2] == 1 && (ret[2] != ret[3] || memcmp(after[2], after[3], SCR)))) w2 = "uninitialised read";
            if (w2 && !(t & 3) && npp >= 2 && !strstr(w2, "fault") && !strstr(w2, "hang")) { alias = 1; continue; }   /* arguments overlap in this trial: a difference is the copy order of aliased structures, not a wrong translation */
            if (w2) {
                if (!why) { why = w2; bad_trial = t; if (strstr(w2, "fault")) snprintf(note, sizeof note, " [fault %08lx at +0x%llx / %08lx at +0x%llx]", (unsigned long)fcode[0], frip[0], (unsigned long)fcode[2], frip[2]); }
                if (all) printf("TRIAL %s: %s, trial %d, shape %d, args %llx %llx %llx %llx, orig ret %llx rebuilt ret %llx\n", name, w2, t, (t + nfn) % 6, val[0], val[1], val[2], val[3], ret[0], ret[2]);
            }
        }
        if (why) { ++nbad; printf("FAIL  %s (rva 0x%x): %s, trial %d, last args %llx %llx %llx %llx%s\n", name, ro, why, bad_trial, g_a[0], g_a[1], g_a[2], g_a[3], (strstr(why, "fault") || strstr(why, "buffer")) ? note : ""); }
        else if (alias) printf("ALIAS %s (rva 0x%x): differs only when two pointer arguments overlap\n", name, ro);
        else if (ndet == trials) printf("NODET %s (rva 0x%x): the original depends on uninitialised stack in every trial\n", name, ro);
    }
    printf("functions %d, calls %d, failing %d, nondeterministic trials %d\n", nfn, ncalls, nbad, nnondet);
    return nbad ? 1 : 0;
}
