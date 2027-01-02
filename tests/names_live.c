// tests/names_live.py
#include <stddef.h>
__declspec(dllimport) void *memcpy(void *, const void *, size_t);
__declspec(dllimport) void *memset(void *, int, size_t);
#define OWN __attribute__((noinline, noclone, noipa))
static OWN void *copy_u(void *d, const void *s, unsigned n) { return memcpy(d, s, n); }
static OWN void *fill_s(void *d, int v, int n) { return memset(d, v, (size_t)(ptrdiff_t)n); }
static OWN void *fill_off(char *d, int v, unsigned n) { return memset(d + 4, v, n); }
static OWN void *copy_swapped(const void *s, void *d, unsigned n) { return memcpy(d, s, n); }
__declspec(dllexport) OWN int helper(int a) { return a * 31 + 7; }
__declspec(dllexport) int user(int a) { return helper(a + 1) ^ 5; }
__declspec(dllexport) void uses(char *d, const char *s, size_t n, size_t m) { copy_u(d, s, (unsigned)n); fill_s(d + 64, 3, (int)m); }
__declspec(dllexport) void uses_other(char *d, const char *s, unsigned n) { fill_off(d, 1, n); copy_swapped(s, d, n); }
int DllMainCRTStartup(void *a, unsigned b, void *c) { return 1; }
