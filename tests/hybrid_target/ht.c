/* tests/hybrid_target/ht.c -- the module tests/hybrid.sh takes over function by function (docs/HYBRID.md).
 * No CRT (clang -nostdlib, entry DllMain). Each ht_* function exists to exercise one placement case:
 *   ht_small   leaf, tiny                         ht_loop    a loop over memory
 *   ht_switch  dense switch (jump table)          ht_import  an import + a call to another function
 *   ht_global  reads / writes globals             ht_big     many blocks (grows when recompiled -O0: split)
 *   ht_chain   bigger still (several chunks)      ht_edit    the function the test edits
 *   ht_eh      __try/__except (must be refused: needs-eh)                                         */
__declspec(dllimport) unsigned long __stdcall GetCurrentProcessId(void);
__declspec(dllimport) unsigned long __stdcall GetTickCount(void);

int g_a = 7, g_b, g_tab[4] = { 11, 22, 33, 44 };
#define X __declspec(dllexport) __attribute__((noinline))

X int ht_small(int x) { return x * 3 + 1; }

X int ht_loop(const int *p, int n) {
    int s = 0;
    for (int i = 0; i < n; ++i) s += p[i] ^ (i + g_a);
    return s;
}

X int ht_switch(int x, int y) {
    switch (x) {
    case 0: return y + 1;
    case 1: return y * 3 + g_a;
    case 2: g_b = y; return y - 5;
    case 3: return ht_small(y + 1) + 2;
    case 4: return y - 7;
    case 5: return g_a ^ y;
    case 6: return y << 3;
    case 8: return 99;
    default: return 0;
    }
}

X int ht_import(int x) { return (int)(GetCurrentProcessId() & 0) + (int)(GetTickCount() & 0) + ht_small(x); }

X int ht_global(int x) { g_b += x; return g_a + g_tab[x & 3] + g_b; }

X int ht_big(int a, int b, int c) {
    int r = 0;
    if (a > b) { r += a * 5; if (c & 1) r -= b; else r += c * 3; }
    else { r += b * 7; if (c & 2) r ^= a; else r -= c * 9; }
    if (r > 1000) r = r / 3 + g_a; else if (r < -1000) r = -r + g_tab[1]; else r += ht_small(c);
    if ((a ^ b) & 4) r += g_tab[(a + c) & 3]; else r -= g_tab[(b + c) & 3];
    return r + (a ? ht_small(a) : 0) + (b ? ht_small(b) : 0);
}

X int ht_chain(const int *p, int n, int k) {
    int s = 0, t = 0;
    for (int i = 0; i < n; ++i) { s += p[i] * k; if (s > 5000) s -= 4999; }
    for (int i = 0; i < n; ++i) { t ^= p[i] + i; if (t & 1) t += k; else t -= g_a; }
    for (int i = n - 1; i >= 0; --i) { if (p[i] > k) s += ht_small(p[i]); else t += p[i] * 7 - g_b; }
    switch (k & 7) {
    case 0: s += t; break;
    case 1: s -= t; break;
    case 2: s ^= t; break;
    case 3: s += ht_big(s, t, k); break;
    case 4: s = s * 3 + t; break;
    case 5: s = (s << 2) - t; break;
    default: s = ht_big(t, s, n); break;
    }
    if (s > 100000) s = 100000 - (s & 255); else if (s < -100000) s = -100000 + (t & 255);
    return s + t;
}

/* `& g_a` only exists so -O2 can't fold this under 5 bytes (a real hook needs room for a jmp); the edited
 * test build changes the +100 to +200 and nothing else. */
X int ht_edit(int x) { return x + 100 + (x & g_a); }

X int ht_eh(int *p) {
    __try { return (int)(GetTickCount() & 0) + *(volatile int *)p + 1; } __except (1) { return -1; }
}

int __stdcall DllMain(void *h, unsigned long r, void *x) { (void)h; (void)r; (void)x; return 1; }
