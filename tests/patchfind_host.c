// tests/patchfind_host.c <dll> <changes> -- a process with the DLL loaded and then changed in memory, as an overlay or a mod loader
// does it. Windows: LoadLibrary, at an address that is not the preferred one. Linux: a small loader of its own (the file is linked with
// 4096-byte alignment so it can be mapped), so the test needs no Wine. changes: lines "<rva> <hex bytes>"; "@relay" in place of bytes
// writes a 5-byte jump to private memory that jumps on to libc / kernel32. Prints "ready <pid>", then counts until its input ends.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
static uint8_t *load(const char *path) {
    FILE *f = fopen(path, "rb"); uint8_t h[1024]; uint64_t want; fread(h, 1, sizeof h, f); fclose(f);
    memcpy(&want, h + *(int *)(h + 60) + 48, 8); VirtualAlloc((void *)want, 4096, MEM_RESERVE, PAGE_NOACCESS);   // its place is taken
    return (uint8_t *)LoadLibraryA(path);
}
static void *near_page(uint8_t *b) { for (uint64_t a = (uint64_t)b + 0x1000000; ; a += 0x10000) { void *p = VirtualAlloc((void *)a, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE); if (p) return p; } }
static void *outside(void) { return (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetTickCount"); }
static void put(uint8_t *at, const void *src, size_t n) { DWORD o; VirtualProtect(at, n, PAGE_EXECUTE_READWRITE, &o); memcpy(at, src, n); VirtualProtect(at, n, o, &o); }
static int pid(void) { return (int)GetCurrentProcessId(); }
static void nap(void) { Sleep(10); }
#else
#define _GNU_SOURCE
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <unistd.h>
#define U32(p) (*(uint32_t *)(p))
static uint8_t *load(const char *path) {
    prctl(0x59616d61, -1L, 0, 0, 0);   // PR_SET_PTRACER, any: the reader is not our parent
    int fd = open(path, O_RDONLY); uint8_t h[4096]; if (pread(fd, h, 4096, 0) != 4096) return 0;
    uint8_t *nt = h + U32(h + 60), *opt = nt + 24, *sec = opt + *(uint16_t *)(nt + 20); uint32_t size = U32(opt + 56), n = *(uint16_t *)(nt + 6);
    uint8_t *b = mmap((void *)0x6A0000000, size + 0x1000000, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    mmap(b, 4096, PROT_READ, MAP_PRIVATE | MAP_FIXED, fd, 0);
    for (uint32_t i = 0; i < n; ++i) { uint8_t *s = sec + 40 * i; uint32_t vs = (U32(s + 8) + 4095) & ~4095u; mmap(b + U32(s + 12), vs, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, -1, 0);
        if (U32(s + 16)) mmap(b + U32(s + 12), U32(s + 16) < vs ? U32(s + 16) : vs, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, fd, U32(s + 20)); }
    int64_t d = (int64_t)b - *(int64_t *)(opt + 24);
    for (uint8_t *r = b + U32(opt + 152), *e = r + U32(opt + 156); r < e && U32(r + 4); r += U32(r + 4)) for (uint16_t *q = (uint16_t *)(r + 8); (uint8_t *)q < r + U32(r + 4); ++q) if (*q >> 12 == 10) *(int64_t *)(b + U32(r) + (*q & 4095)) += d;
    for (uint8_t *q = b + U32(opt + 120); U32(q + 12); q += 20) for (uint64_t *c = (uint64_t *)(b + U32(q + 16)); *c; ++c) *c = (uint64_t)&getpid;
    for (uint32_t i = 0; i < n; ++i) { uint8_t *s = sec + 40 * i; if (U32(s + 36) >> 29 & 1) mprotect(b + U32(s + 12), (U32(s + 8) + 4095) & ~4095u, PROT_READ | PROT_EXEC); }
    return b;
}
static void *near_page(uint8_t *b) { return mmap(b + 0x800000, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, -1, 0); }
static void *outside(void) { return (void *)&getpid; }
static void put(uint8_t *at, const void *src, size_t n) { uint8_t *p = (uint8_t *)((uintptr_t)at & ~4095ul); mprotect(p, 8192, PROT_READ | PROT_WRITE | PROT_EXEC); memcpy(at, src, n); }
static int pid(void) { return getpid(); }
static void nap(void) { usleep(10000); }
#endif
int main(int c, char **v) {
    uint8_t *b = load(v[1]); if (!b) { puts("not loaded"); return 1; }
    FILE *f = fopen(v[2], "r"); char w[2][256];
    while (fscanf(f, "%255s %255s", w[0], w[1]) == 2) {
        uint8_t *at = b + strtoul(w[0], 0, 16), q[128]; size_t n = strlen(w[1]) / 2;
        if (!strcmp(w[1], "@relay")) { uint8_t *r = near_page(b), j[14] = { 0xFF, 0x25 }; void *t = outside(); memcpy(j + 6, &t, 8); memcpy(r, j, 14); int32_t d = (int32_t)(r - at - 5); q[0] = 0xE9; memcpy(q + 1, &d, 4); n = 5; }
        else if (!strcmp(w[1], "@memory")) { void *r = near_page(b + 0x100000); memcpy(q, &r, 8); n = 8; }
        else for (size_t i = 0; i < n; ++i) { char t[3] = { w[1][2 * i], w[1][2 * i + 1], 0 }; q[i] = (uint8_t)strtoul(t, 0, 16); }
        put(at, q, n);
    }
    fclose(f); printf("ready %d\n", pid()); fflush(stdout);
    volatile unsigned long *ticks = (volatile unsigned long *)calloc(1, 8);
    FILE *o = fopen(v[3], "w"); for (;;) { nap(); ++*ticks; if (*ticks % 10 == 0) { fseek(o, 0, SEEK_SET); fprintf(o, "%lu\n", *ticks); fflush(o); } if (*ticks > 6000) return 0; }
}
