#!/usr/bin/env python3
"""gen.py -- random C++ programs heavy in the shapes the dc -> MSVC round-trip gets wrong (plan M4 Stage 2, roadmap Phase 2).

    python3 tools/msvcfuzz/gen.py <seed> [--funcs N] > prog.cpp

Every program is deterministic for its seed, compiles as C++ (/TP, as reach_tag_test's code), has no undefined behaviour
(unsigned arithmetic where it can overflow, guarded division, bounded loops, in-range indexes) and keeps every function
alive (main calls them all through a table and prints a checksum, so the run itself is a behaviour test too).

Shapes: signed / unsigned division and remainder by powers of two and by other constants, shifts, ternaries, mixed widths
(char / short / int / __int64, signed and not), struct field reads / writes through pointers, linked-list walks, bounds-
checked static arrays (static_array::get style, with an out-of-range handler), dense and sparse switches, bitfields, float
and double arithmetic and conversions, out-parameters, effect-free static helpers (empty / constant-returning) called
from other functions, string loops, and tables of function pointers / strings / floats in data.
"""
import random, sys, argparse

class G:
    def __init__(self, seed, nfuncs):
        self.r = random.Random(seed)
        self.n = nfuncs
        self.out = []
        self.fns = []          # (name, params C, call expression builder)

    def w(self, s=''): self.out.append(s)
    def pick(self, *xs): return self.r.choice(xs)

    # ------------------------------------------------------------------ expressions over int locals a, b, c and unsigned u
    def iexpr(self, d=0):
        r = self.r
        if d > 2 or r.random() < 0.3:
            return self.pick('a', 'b', 'c', str(r.randint(-40, 200)), '(int)u')
        k = r.randint(0, 11)
        x, y = self.iexpr(d + 1), self.iexpr(d + 1)
        if k == 0: return '(%s + %s)' % (x, y)
        if k == 1: return '(%s - %s)' % (x, y)
        if k == 2: return '(int)((unsigned)%s * %du)' % (x, r.randint(2, 37))
        if k == 3: return '(%s / %d)' % (x, self.pick(2, 4, 8, 16, 32, 3, 5, 7, 10, 12, 100))
        if k == 4: return '(%s %% %d)' % (x, self.pick(2, 4, 8, 16, 3, 7, 10, 64))
        if k == 5: return '(%s >> %d)' % (x, r.randint(1, 7))
        if k == 6: return '(int)((unsigned)%s << %d)' % (x, r.randint(1, 5))
        if k == 7: return '(%s & 0x%X)' % (x, r.randint(1, 0xFFFF))
        if k == 8: return '(%s ^ %s)' % (x, y)
        if k == 9: return '(%s < %s ? %s : %s)' % (x, y, self.iexpr(d + 1), self.iexpr(d + 1))
        if k == 10: return '(%s != 0 ? %s : %d)' % (x, y, r.randint(0, 9))
        return '(int)(signed char)%s' % x

    def cond(self):
        return '%s %s %s' % (self.iexpr(1), self.pick('<', '<=', '>', '>=', '==', '!='), self.iexpr(1))

    # ------------------------------------------------------------------------------------------------- statement shapes
    def stmts(self, depth=0, n=None):
        r = self.r
        n = n if n is not None else r.randint(2, 5)
        for _ in range(n):
            k = r.randint(0, 9)
            ind = '  ' * (depth + 1)
            if k <= 3 or depth > 1:
                self.w('%s%s = %s;' % (ind, self.pick('a', 'b', 'c'), self.iexpr()))
            elif k == 4:
                self.w('%su = u * %du + (unsigned)%s;' % (ind, r.randint(3, 99), self.iexpr(1)))
            elif k == 5:
                self.w('%sif (%s) {' % (ind, self.cond())); self.stmts(depth + 1, r.randint(1, 3))
                if r.random() < 0.5: self.w('%s} else {' % ind); self.stmts(depth + 1, r.randint(1, 2))
                self.w('%s}' % ind)
            elif k == 6:
                self.w('%sfor (int i = 0; i < %d; ++i) {' % (ind, r.randint(2, 9))); self.w('%s  a += i * %d;' % (ind, r.randint(1, 5))); self.stmts(depth + 1, 1); self.w('%s}' % ind)
            elif k == 7:
                self.w('%sswitch (%s & 7) {' % (ind, self.iexpr(1)))
                for cv in sorted(r.sample(range(8), r.randint(2, 5))):
                    self.w('%scase %d: b = %s; %s' % (ind, cv, self.iexpr(1), self.pick('break;', 'break;', 'return %s;' % self.iexpr(1))))
                self.w('%sdefault: c = %s; break;' % (ind, self.iexpr(1)))
                self.w('%s}' % ind)
            elif k == 8:
                self.w('%sdbg_%d(a);' % (ind, r.randint(0, 2)))
            else:
                self.w('%sc = c + konst_%d();' % (ind, r.randint(0, 1)))

    # ------------------------------------------------------------------------------------------------- function shapes
    def f_arith(self, i):
        nm = 'arith_%d' % i
        self.w('__declspec(noinline) int %s(int a, int b) {' % nm)
        self.w('  int c = %d; unsigned u = (unsigned)a;' % self.r.randint(0, 50))
        self.stmts()
        self.w('  return a + b * 3 + c + (int)u;')
        self.w('}')
        self.fns.append((nm, 'int', lambda s: '%s(%d, %d)' % (nm, s % 97, (s * 7) % 53 - 20)))

    def f_struct(self, i):
        nm = 'struct_%d' % i
        self.w('__declspec(noinline) int %s(node* p, int a) {' % nm)
        self.w('  int b = 0, c = 1; unsigned u = 7;')
        self.w('  for (int k = 0; p != 0 && k < %d; ++k, p = p->next) {' % self.r.randint(3, 12))
        self.w('    b += p->id * %d + p->small + (int)p->tiny;' % self.r.randint(1, 9))
        self.w('    if (p->flags.on) c += p->flags.count; else p->flags.count = (unsigned)(a & 31);')
        self.w('    p->weight = p->weight * %0.2ff + (float)a;' % self.r.uniform(0.1, 3.0))
        self.w('  }')
        self.stmts(0, 2)
        self.w('  return a + b + c + (int)u;')
        self.w('}')
        self.fns.append((nm, 'int', lambda s: '%s(&g_nodes[%d], %d)' % (nm, s % 8, s % 31)))

    def f_bounds(self, i):
        nm = 'get_%d' % i
        n = self.r.choice((8, 16, 32, 64))
        self.w('static int g_tab_%d[%d];' % (i, n))
        self.w('__declspec(noinline) int %s(int index) {' % nm)
        self.w('  if (index < 0 || index >= %d) { out_of_range("g_tab_%d", index); return 0; }' % (n, i))
        self.w('  return g_tab_%d[index];' % i)
        self.w('}')
        self.w('__declspec(noinline) void set_%d(int index, int v) {' % i)
        self.w('  if (index < 0 || index >= %d) { out_of_range("g_tab_%d", index); return; }' % (n, i))
        self.w('  g_tab_%d[index] = v * %d + (index %% %d);' % (i, self.r.randint(1, 9), self.r.choice((2, 3, 4, 8))))
        self.w('}')
        self.fns.append(('set_%d' % i, 'void', lambda s: 'set_%d(%d, %d)' % (i, s % (n + 2), s)))
        self.fns.append((nm, 'int', lambda s: '%s(%d)' % (nm, s % (n + 2))))

    def f_float(self, i):
        nm = 'flt_%d' % i
        self.w('__declspec(noinline) double %s(float x, int a) {' % nm)
        self.w('  double d = (double)x * %0.3f + a;' % self.r.uniform(-5, 5))
        self.w('  float f = (float)(d / %0.1f);' % self.r.uniform(1.5, 9.5))
        self.w('  if (f > %0.1ff) f = f - g_floats[a & 3];' % self.r.uniform(-1, 4))
        self.w('  int b = (int)f; d += (double)(b / %d);' % self.r.choice((2, 4, 3, 10)))
        self.w('  return d * 0.5 + (double)f;')
        self.w('}')
        self.fns.append((nm, 'double', lambda s: '%s(%0.2ff, %d)' % (nm, (s % 13) * 0.75, s % 17)))

    def f_out(self, i):
        nm = 'outp_%d' % i
        self.w('__declspec(noinline) bool %s(const char* s, int* len, unsigned short* sum) {' % nm)
        self.w('  int n = 0; unsigned short h = %d;' % self.r.randint(0, 999))
        self.w('  if (s == 0) return false;')
        self.w('  while (s[n] != 0 && n < 64) { h = (unsigned short)(h * 31 + (unsigned char)s[n]); ++n; }')
        self.w('  if (len) *len = n;')
        self.w('  if (sum) *sum = h;')
        self.w('  return n %s %d;' % (self.pick('>', '<', '!='), self.r.randint(0, 6)))
        self.w('}')
        self.fns.append((nm, 'outp', lambda s: '%s(g_strings[%d], &tmp_len, &tmp_sum)' % (nm, s % 4)))

    def f_wide(self, i):
        nm = 'wide_%d' % i
        self.w('__declspec(noinline) __int64 %s(__int64 x, unsigned __int64 y, short s, unsigned char c) {' % nm)
        self.w('  __int64 r = x / %d + (__int64)(y %% %du);' % (self.r.choice((2, 8, 16, 3, 1000)), self.r.choice((4, 7, 256))))
        self.w('  r += (__int64)s * %d - (__int64)(c >> %d);' % (self.r.randint(1, 50), self.r.randint(1, 4)))
        self.w('  if (r < 0) r = -r / %d;' % self.r.choice((2, 4, 5)))
        self.w('  return r ^ (__int64)(y >> %d);' % self.r.randint(1, 40))
        self.w('}')
        self.fns.append((nm, 'i64', lambda s: '%s(%dLL, %duLL, (short)%d, (unsigned char)%d)' % (nm, s * 12345 - 99999, s * 77, s - 40, s % 256)))

    def program(self):
        r = self.r
        w = self.w
        w('// generated by tools/msvcfuzz/gen.py')
        w('#include <stdio.h>')
        w('struct flagbits { unsigned on : 1; unsigned count : 5; unsigned mode : 3; };')
        w('struct node { int id; short small; signed char tiny; flagbits flags; float weight; node* next; };')
        w('static node g_nodes[8];')
        w('static float g_floats[4] = { %0.2ff, %0.2ff, %0.2ff, %0.2ff };' % tuple(r.uniform(-9, 9) for _ in range(4)))
        w('static const char* g_strings[4] = { "alpha", "be", "%s", "" };' % ''.join(r.choice('abcdefgh') for _ in range(r.randint(3, 12))))
        w('static int tmp_len; static unsigned short tmp_sum;')
        w('static int g_oor;')
        w('__declspec(noinline) void out_of_range(const char* what, int index) { g_oor += index + (what[0] & 1); }')
        # effect-free static helpers (what MSVC sees through: the emit barrier rule's case)
        for k in range(3): w('static __declspec(noinline) void dbg_%d(int x) { }' % k)
        w('static __declspec(noinline) int konst_0(void) { return %d; }' % r.randint(0, 20))
        w('static __declspec(noinline) int konst_1(void) { return 0; }')
        shapes = [self.f_arith, self.f_struct, self.f_bounds, self.f_float, self.f_out, self.f_wide]
        for i in range(self.n):
            r.choice(shapes)(i); w()
        w('int main(void) {')
        w('  for (int k = 0; k < 8; ++k) { g_nodes[k].id = k * 3; g_nodes[k].small = (short)(k - 4); g_nodes[k].tiny = (signed char)(k * 9);')
        w('    g_nodes[k].flags.on = k & 1; g_nodes[k].flags.count = (unsigned)k; g_nodes[k].weight = (float)k; g_nodes[k].next = k < 7 ? &g_nodes[k + 1] : 0; }')
        w('  unsigned __int64 h = 1469598103934665603ULL;')
        w('  for (int s = 0; s < 40; ++s) {')
        for (nm, kind, call) in self.fns:
            c = call(r.randint(0, 999))
            if kind == 'void': w('    %s;' % c)
            elif kind == 'double': w('    h = (h ^ (unsigned __int64)(__int64)(%s * 1000.0)) * 1099511628211ULL;' % c)
            elif kind == 'outp': w('    h = (h ^ (unsigned __int64)%s ^ (unsigned)tmp_len ^ tmp_sum) * 1099511628211ULL;' % c)
            else: w('    h = (h ^ (unsigned __int64)%s) * 1099511628211ULL;' % c)
        w('  }')
        w('  printf("%llx %d\\n", h, g_oor);')
        w('  return 0;')
        w('}')
        return '\n'.join(self.out) + '\n'

if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('seed', type=int); ap.add_argument('--funcs', type=int, default=40)
    a = ap.parse_args()
    sys.stdout.write(G(a.seed, a.funcs).program())
