// tests/patchfind_dll.c -- the program tests/patchfind.py patches: plain compiled functions, one with an address in its code, a table
// of function pointers, an import. Built for x64 Windows with clang and lld-link, no headers needed.
#define API __declspec(dllexport) __declspec(noinline)
__declspec(dllimport) unsigned long GetTickCount(void);
volatile int g_health = 100, g_log; double g_speed = 2.5; const char g_text[] = "difficulty: normal"; int _fltused;
__asm__(".text\n .p2align 4\n .fill 64, 1, 0xCC\n");   // free space inside the code
API int helper(int a) { g_log += a; return a * 7 + g_log; }
API int other(int a) { g_log -= a; return a * 3 - g_log; }
API int hurt(int amount) { int h = g_health; if (amount > 50) amount = 50; h -= amount; g_health = h; helper(h); return h > 0 ? helper(amount) : other(amount); }
API int start5(int a, int b) { int s = 0; for (int i = 0; i < a; ++i) s += helper(i) ^ b; return s + other(s); }
API int start14(int a, int b) { int s = 1; for (int i = 0; i < a; ++i) s *= helper(i) | b; return s - other(s); }
API int middle(int *p, int n) { int s = 0; for (int i = 0; i < n; ++i) { p[i] += 0x12345; s += helper(p[i]); p[i] ^= 0x54321; } return s; }
API int calls(int a) { int r = helper(a); g_health = r; r += other(a + 1); g_log = r; return r + helper(r); }
API int nopped(int a) { int r = helper(a + 3); g_health += 0x1111; other(r); g_health ^= 0x2222; return r + helper(a) * 2; }
API int checks(int key) { int ok = helper(key); if (ok == 0x1234) { g_health = 9; return other(1); } return helper(2) + 1; }
API int trial(int day) { int left = helper(day) - 30; if (left < 0) return other(left); return helper(left) + other(day); }
API double speed(double t) { return t * g_speed + GetTickCount(); }
API __attribute__((naked)) const void* address(void) { __asm__("movabsq $g_health, %rax\n ret"); }
API int leaf(int a) { return a * 5 + 9; }
int (*const volatile table[3])(int) = { helper, other, leaf };
API int dispatch(int i, int a) { return table[i](a) + 1; }
int __stdcall start(void *h, unsigned long why, void *r) { return (int)GetTickCount() | 1; }
