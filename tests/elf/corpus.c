/* Functions of every kind the System V convention treats differently. tests/elf_x64.py decompiles them from a stripped library, compiles
   the result and compares both on the same inputs. Only what the signature says: long / double arguments, results in rax or xmm0. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define X __attribute__((noinline, visibility("default")))
static long table[8] = { 3, 1, 4, 1, 5, 9, 2, 6 };
struct node { struct node* next; long v; int k; char tag[12]; };

X long six(long a, long b, long c, long d, long e, long f) { return a - 2 * b + 3 * c - 4 * d + 5 * e - 6 * f; }
X long nine(long a, long b, long c, long d, long e, long f, long g, long h, long i) { return six(a, b, c, d, e, f) ^ (g * 7 - h) ^ (i << 3); }
X double mix(long a, double x, long b, double y) { return x * (double)a - y / (double)(b | 1); }
X double eight(double a, double b, double c, double d, double e, double f, double g, double h) { return a - b * c + d - e * f + g - h; }
X float halves(float a, float b) { return a * 0.5f - b; }
X int narrow(int a, unsigned char b, short c) { return a * 3 + b - c; }
X long collatz(long n) { long k = 0; n = (n & 0xFFFF) | 1; while (n != 1) { n = n & 1 ? 3 * n + 1 : n / 2; ++k; } return k; }
X long pick(long op, long a, long b) {
    switch (op & 15) { case 0: return a + b; case 1: return a - b; case 2: return a * b; case 3: return a & b; case 4: return a | b; case 5: return a ^ b;
        case 6: return a << (b & 31); case 7: return a >> (b & 31); case 8: return ~a; case 9: return -b; case 10: return table[a & 7]; case 11: return a == b; }
    return six(b, a, op, 1, 2, 3);
}
X long sum(const long* p, long n) { long s = 0; for (long i = 0; i < n; ++i) s += p[i]; return s; }
X long words(long a, long n) { long v[16]; n &= 15; for (long i = 0; i < 16; ++i) v[i] = a * i - table[i & 7]; return sum(v, n + 1); }
X long list(long a, long b) { struct node x = { 0, a, 1, "x" }, y = { &x, b, 2, "yy" }; long s = 0; for (struct node* p = &y; p; p = p->next) s = s * 31 + p->v * p->k + p->tag[0]; return s; }
X long text(long a, long b) { char s[64]; int n = snprintf(s, sizeof s, "%ld/%s/%.2f", a, b & 1 ? "odd" : "even", (double)b / 4); long h = n; for (char* p = s; *p; ++p) h = h * 33 + *p; return h; }
X long heap(long a, long n) { n = (n & 63) + 1; long* p = malloc(n * sizeof *p); if (!p) return -1; for (long i = 0; i < n; ++i) p[i] = a ^ i; long s = sum(p, n); free(p); return s; }
X long bits(unsigned long a) { a = a - ((a >> 1) & 0x5555555555555555ul); a = (a & 0x3333333333333333ul) + ((a >> 2) & 0x3333333333333333ul); return (((a + (a >> 4)) & 0xF0F0F0F0F0F0F0Ful) * 0x101010101010101ul) >> 56; }
X long divide(long a, long b) { return (a / 10) * 3 + a % 7 + (b ? a / b : 0) + (long)((unsigned long)a / 1000); }
X long fib(long n) { n &= 15; return n < 2 ? n : fib(n - 1) + fib(n - 2); }
X long call(long a, long b) { long (*volatile f)(long, long) = a & 1 ? divide : list; return f(a, b) + 1; }
X double poly(double x, long n) { double r = 0; n &= 7; for (long i = 0; i <= n; ++i) r = r * x + (double)table[i]; return r; }
X long clampd(double x) { return x < 0 ? 0 : x > 1000 ? 1000 : (long)x; }
X void store(long* out, long a, double b) { out[0] = a * 3; out[1] = (long)(b * 2); }
X long stored(long a, long b) { long o[2]; store(o, a, (double)b); return o[0] ^ o[1]; }
struct pair { long a, b; };
X struct pair swap2(long a, long b) { struct pair p = { b + 1, a - 1 }; return p; }
X long swapped(long a, long b) { struct pair p = swap2(a, b); return p.a * 5 - p.b; }
#include <immintrin.h>
#define V3 __attribute__((target("bmi,bmi2,avx2,movbe")))
X V3 long bmi(long a, long b) { unsigned long x = a, y = b; unsigned long long hi; unsigned s = y & 63; unsigned long lo = _mulx_u64(x, y | 3, &hi); long r = lo ^ hi * 7;
  r += (x << s) ^ (x >> s) ^ (a >> s); r ^= (x >> 13 | x << 51) + (~x & y); r += _blsr_u64(x) - _blsi_u64(y) * 3 + _blsmsk_u64(x + y); r ^= _bzhi_u64(x, y & 127) + _bzhi_u32((unsigned)x, 7);
  for (unsigned long t = x & 0xFFF; t; t = _blsr_u64(t)) r = r * 3 + __builtin_ctzl(t); if (_blsr_u32((unsigned)y)) ++r; return r; }
X V3 long blends(long a, long b) { __m256i x = _mm256_setr_epi64x(a, b, a ^ b, a + b), y = _mm256_setr_epi64x(b, 3, a, -1), m = _mm256_cmpgt_epi8(x, y); long o[4];
  __m256i z = _mm256_blendv_epi8(x, y, m); z = _mm256_castpd_si256(_mm256_blendv_pd(_mm256_castsi256_pd(z), _mm256_castsi256_pd(x), _mm256_castsi256_pd(y)));
  z = _mm256_castps_si256(_mm256_blendv_ps(_mm256_castsi256_ps(z), _mm256_castsi256_ps(y), _mm256_castsi256_ps(m))); _mm256_storeu_si256((__m256i*)o, z);
  long r = o[0] + 3 * o[1] + 5 * o[2] + 7 * o[3]; if (_mm256_testz_si256(m, m)) r += 11; if (_mm256_testz_si256(x, y)) r += 13; if (_mm256_testc_si256(x, y)) r ^= 17; if (_mm_testc_si128(_mm256_castsi256_si128(x), _mm256_castsi256_si128(y))) r ^= 19; return r; }
// a switch without a range check, its table directly followed by the next one
X long tables(long a, long b) { long r = b; switch (a & 7) { case 0: r += 3; break; case 1: r *= 5; break; case 2: r ^= 99; break; case 3: r -= 7; break; case 4: r = ~r; break; case 5: r <<= 2; break; case 6: r >>= 3; break; case 7: r |= 8; break; }
  switch (b & 7) { case 0: r ^= 5; break; case 1: r += a; break; case 2: r *= 3; break; case 3: r -= a; break; case 4: r ^= a; break; case 5: r = -r; break; case 6: r >>= 1; break; case 7: r += 1000; break; } return r; }
