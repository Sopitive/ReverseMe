# tests/slice.py -- see tests/slice.sh. `gen <dir> <n> <seed>` writes the C programs, `run <dir> <engine>` slices and checks them.
import json, os, random, re, struct, subprocess, sys
from concurrent.futures import ThreadPoolExecutor

HELPERS = '''
#define E __declspec(dllexport) __declspec(noinline)
typedef unsigned int u; int G0, G1, G2, GA[16], *GP;
E int h_poke(int *p, int k) { p[k & 7] = k * 3 + 1; return p[(k + 1) & 7]; }
E int h_mix(int a, int b) { return (a ^ (b << 3)) + 7; }
E void h_glob(int k) { G1 = G1 * 5 + k; GA[k & 15] ^= k; }
E int h_peek(int *p) { return p[0] + p[3] + G0; }
E void h_set(int *p, int k) { p[1] = k; }
E void h_keep(int *p) { GP = p; }
E void h_via(int k) { if (GP) GP[2] ^= k; }
E void h_step(int *p, int k) { p[1] += p[0] + k; }
E int h_count(void) { return ++G2; }
E __declspec(noreturn) void h_die(int k) { for (;;) *(volatile int *)&G0 = k; }
'''

# what random functions hardly ever need: each of these goes wrong when one rule of the slicer is missing. Every line is a target.
FIXED = '''
/* a store through p, but p has moved on since */
E int k0(int *p, int *q, int a, int b) { int n = b & 3; p[n + 1] = a * 3; do { *p = b; p = p + 1; } while (n-- > 0); return *p; }
/* a store over a part of what is read */
E int k1(int *p, int *q, int a, int b) { *(volatile long long *)p = a * 77LL; ((volatile char *)p)[1] = b; q[20] = b; return *(volatile int *)p; }
/* a frame variable written through a pointer that may lead to it */
E int k2(int *p, int *q, int a, int b) { int t[8]; int *volatile h = b & 1 ? t : p; t[0] = b; t[1] = 9; *h = a; p[5] = t[0]; return t[0] + t[1]; }
/* the argument of a call depends on what the call itself read last time */
E int k3(int *p, int *q, int a, int b) { int x = b, i; p[0] = a * 5; for (i = 0; i < 3; ++i) { h_step(p, x); x = p[1]; } return x; }
/* the same store reached by goto, and a value that only the path decides */
E int k4(int *p, int *q, int a, int b) { int x = 1; if (a < 3) goto l; x = 2; if (b < 3) goto m; x = 3; l: p[1] = 7; if (x == 1) return p[1]; m: p[2] = x; return p[2] + p[1]; }
/* a callee that writes the one frame array it is given */
E int k5(int *p, int *q, int a, int b) { int t[4]; t[0] = b; t[1] = b + 1; h_set(t, a * 3); q[3] = t[0]; return t[1] + t[0]; }
/* a store of what a call read: here the callee's memory is part of the answer */
E int k6(int *p, int *q, int a, int b) { p[3] = a * 3; p[9] = h_peek(p) + b; h_glob(a); return h_peek(p) ^ b; }
/* --to h_mix: its argument comes from a call that reads memory */
E int k7(int *p, int *q, int a, int b) { p[0] = a * 7; q[12] = b; return h_mix(h_peek(p), b); }
'''

class Gen:
    def __init__(s, r): s.r = r; s.label = 0
    def atom(s):
        r = s.r
        return r.choice(['x0', 'x1', 'x2', 'x3', 'a', 'b', str(r.randint(-9, 99)), 'p[%d]' % r.randint(0, 7), 'q[%d]' % r.randint(0, 7), 't[%s & 7]' % r.choice(['x0', 'a', 'x1']), 't[%d]' % r.randint(0, 7),
                         'G0', 'G1', 'GA[%s & 15]' % r.choice(['x1', 'b', 'x2']), 'w[%d]' % r.randint(0, 3), 'x1', 'x2', 'x0'])
    def expr(s, d=2):
        r = s.r
        if d == 0 or r.random() < .25: return s.atom()
        k = r.random()
        if k < .1: return '(%s ? %s : %s)' % (s.cond(), s.expr(d - 1), s.expr(d - 1))
        if k < .2: return 'h_mix(%s, %s)' % (s.expr(d - 1), s.atom())
        return '(%s %s %s)' % (s.expr(d - 1), r.choice(['+', '-', '^', '&', '|', '*', '+']), s.expr(d - 1))
    def cond(s): return '(%s) %s %s' % (s.expr(1), s.r.choice(['<', '>', '==', '!=', '<=']), s.atom())
    def lhs(s):
        r = s.r
        return r.choice(['x0', 'x1', 'x2', 'x3', 'x0', 'x1', 'x2', 'p[%d]' % r.randint(0, 7), 'q[%d]' % r.randint(0, 7), 'p[%s & 7]' % r.choice(['x0', 'x2']), 't[%s & 7]' % r.choice(['x0', 'x3', 'b']), 't[%d]' % r.randint(0, 7),
                         'G0', 'G1', 'GA[%s & 15]' % r.choice(['x1', 'a']), 'w[%d]' % r.randint(0, 3)])
    def block(s, d, loop, n=None): return ' '.join(s.stmt(d, loop) for _ in range(n or s.r.randint(1, 4)))
    def stmt(s, d, loop):
        r = s.r; k = r.random()
        if d > 0:
            if k < .16: return 'if (%s) { %s }' % (s.cond(), s.block(d - 1, loop))
            if k < .24: return 'if (%s) { %s } else { %s }' % (s.cond(), s.block(d - 1, loop), s.block(d - 1, loop))
            if k < .36 and loop < 2:
                i = 'i%d' % loop; body = s.block(d - 1, loop + 1)
                return r.choice(['for (%s = 0; %s < (%s & 7); ++%s) { %s }' % (i, i, s.atom(), i, body), '%s = %s & 7; while (%s-- > 0) { %s }' % (i, s.atom(), i, body),
                                 '%s = 0; do { %s } while (++%s < 5 && %s);' % (i, body.replace('continue;', ';'), i, s.cond())])
            if k < .42:
                cs = ' '.join('case %d: %s %s' % (c, s.block(d - 1, 9 if not loop else loop), r.choice(['break;', 'break;', ''])) for c in r.sample(range(8), r.randint(3, 6)))
                return 'switch (%s & 7) { %s %s }' % (s.expr(1), cs.replace('continue;', ';'), r.choice(['', 'default: ' + s.block(d - 1, 9 if not loop else loop).replace('continue;', ';')]))
        if k < .47: return 'if (%s) return %s;' % (s.cond(), s.expr(1))
        if k < .53 and 0 < loop < 9: return 'if (%s) %s' % (s.cond(), r.choice(['break;', 'continue;']))
        if k < .56: return 'if (%s) goto out;' % s.cond()
        if k < .60: return 'h_poke(%s, %s);' % (r.choice(['p', 'q', 't', 'w', 'p + 1']), s.atom())
        if k < .63: return 'h_glob(%s);' % s.atom()
        if k < .66: return 'x%d = h_peek(%s);' % (r.randint(0, 3), r.choice(['p', 'q', 't']))
        if k < .67: return 'h_set(%s, %s);' % (r.choice(['t', 't + 2', 'p', 'w']), s.atom())
        if k < .675: return 'h_keep(%s);' % r.choice(['t', 't + 3', 'p'])
        if k < .69: return 'h_via(%s);' % s.atom()
        if k < .70: return 'x%d += h_count();' % r.randint(0, 3)
        if k < .715: return 'if ((%s & 63) == 7) h_die(%s);' % (s.atom(), s.atom())
        if k < .73: return 'w = %s ? p + %d : q;' % (s.cond(), r.randint(0, 4))
        return '%s %s %s;' % (s.lhs(), r.choice(['=', '=', '=', '+=', '^=']), s.expr())
    def fn(s, name):
        k = s.r.random(); body = s.block(3 if k < .2 else 2 if k < .7 else 1, 0, s.r.randint(3, 8))
        return 'E int %s(int *p, int *q, int a, int b) { int x0 = a, x1 = b, x2 = 3, x3 = a + b, i0, i1, t[8] = { 1, 2, 3, 4, 5, 6, 7, 8 }, *w = q + 2;\n %s\nout:\n p[9] = x0 + x3; q[10] = t[a & 7]; %s return x1 ^ x2; }\n' % (
            name, body, s.r.choice(['', 'G0 = x2;', 'h_glob(x3);', 'p[x1 & 7] = q[2];']))

PRELUDE = r'''
#include <emmintrin.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <stdbool.h>
#define __int64 long long
#define __int32 int
#define __int16 short
#define __int8 char
#define __fastcall
#define __noreturn
typedef unsigned char _BYTE; typedef unsigned short _WORD; typedef unsigned int _DWORD; typedef unsigned long long _QWORD; typedef unsigned char _UNKNOWN; typedef unsigned char _BOOL1;
typedef struct { _QWORD a, b; } _OWORD; typedef struct { _QWORD a, b; } __attribute__((packed)) _UOWORD;
#define LODWORD(x) (*(_DWORD *)&(x))
#define HIDWORD(x) (*((_DWORD *)&(x) + 1))
#define LOBYTE(x) (*(_BYTE *)&(x))
#define LOWORD(x) (*(_WORD *)&(x))
#define BYTE1(x) (*((_BYTE *)&(x) + 1))
#define __PAIR64__(h, l) (((_QWORD)(_DWORD)(h) << 32) | (_DWORD)(l))
static _BYTE IMG[1 << 19] __attribute__((aligned(4096))), IMG0[1 << 19], *AR;   /* AR: one page between two that fault, so a loop that lost its end stops there */
static jmp_buf out; static int armed; enum { MAXT = 400 }; static long long tr[MAXT + 8]; static int ntr;
static void T1(long long v) { if (ntr < MAXT) tr[ntr++] = v; }
static void T2(const void *p, size_t n) { long long v = 0; for (size_t i = 0; i < n; i += 8) { long long w = 0; memcpy(&w, (const char *)p + i, n - i < 8 ? n - i : 8); if ((_QWORD)w - ((_QWORD)&v - 65536) < 131072) w = 0x57AC; v = v * 31 + w; }   /* an address in the frame: another layout in every variant */ T1(v); }
#define T(x) ({ __auto_type z_ = (x); T2(&z_, sizeof z_); })
#define G(rva) (*(int *)(IMG + (rva)))
static int watch; enum { W_poke = 1, W_mix, W_glob, W_set, W_via };   /* watch: record every call of this one (--to) */
#define ARGS(v) do { if (armed) { armed = 0; T(v); } } while (0)
#define WATCH(w, v) do { if (watch == w) T(v); } while (0)
static long long h_poke(_QWORD P, int k) { int *p = (int *)P; WATCH(W_poke, k); ARGS((uintptr_t)p - (uintptr_t)AR < 4096 ? (uintptr_t)p - (uintptr_t)AR : 1); p[k & 7] = k * 3 + 1; return (_DWORD)p[(k + 1) & 7]; }
static long long h_mix(int a, int b) { WATCH(W_mix, a * 31 + b); ARGS(a * 31 + b); return (_DWORD)((a ^ (b << 3)) + 7); }
static long long h_glob(int k) { WATCH(W_glob, k); ARGS(k); G(G1_) = G(G1_) * 5 + k; (&G(GA_))[k & 15] ^= k; return 0; }
static long long h_peek(_QWORD P) { int *p = (int *)P; ARGS(p[0]); return (_DWORD)(p[0] + p[3] + G(G0_)); }
static long long h_set(_QWORD P, int k) { WATCH(W_set, k); ARGS(k); ((int *)P)[1] = k; return 0; }
static long long h_keep(_QWORD P) { ARGS(0); *(_QWORD *)&G(GP_) = P; return 0; }
static long long h_via(int k) { WATCH(W_via, k); ARGS(k); int *p = *(int **)&G(GP_); if (p) p[2] ^= k; return 0; }
static long long h_step(_QWORD P, int k) { ARGS(k); int *p = (int *)P; p[1] += p[0] + k; return 0; }
static long long h_count(void) { ARGS(0); return (_DWORD)++G(G2_); }
static long long h_die(int k) { ARGS(k); longjmp(out, 2); }
static void __indirect_jump(_QWORD a) { longjmp(out, 2); }
static void __debugbreak(void) { longjmp(out, 2); }
static jmp_buf past; static int may;   /* --var: the marked line's other operands are not explained, so it may fault in the slice */
#define MAY(line) do { if (!sigsetjmp(past, 1)) { may = 1; line } may = 0; } while (0)
static void onsig(int s) { if (may && s != SIGALRM) { may = 0; siglongjmp(past, 1); } siglongjmp(out, 3); }
typedef long long (*FN)(_QWORD, _QWORD, int, int);
static int run(FN f, int seed) {
  unsigned s = seed * 7919 + 13; memcpy(IMG, IMG0, sizeof IMG);
  for (int i = 0; i < 4096; ++i) { s = s * 1103515245 + 12345; AR[i] = i & 3 ? (i & 3) == 1 && !(s >> 28) : s >> 16 & 63; }
  static const int off[] = { 0, 0, 4, 8, 32, 1024, 1024, -4 };
  ntr = 0; armed = watch = may = 0;
  int *p = (int *)(AR + 512), *q = (int *)(AR + 512 + off[seed & 7]); if (seed % 11 == 5) q = &G(GA_) - 1;
  int a = (int)(s >> 8 & 31) - 8, b = (int)(s >> 20 & 31) - 8;
  struct itimerval t = { { 0, 0 }, { 0, 60000 } }, z = { { 0, 0 }, { 0, 0 } };
  int r = sigsetjmp(out, 1);
  if (!r) { setitimer(ITIMER_REAL, &t, 0); f((_QWORD)p, (_QWORD)q, a, b); }
  setitimer(ITIMER_REAL, &z, 0); return r;
}
'''

class Pe:
    def __init__(s, path):
        d = s.d = open(path, 'rb').read(); pe = struct.unpack_from('<I', d, 60)[0]; n = struct.unpack_from('<H', d, pe + 6)[0]; o = pe + 24 + struct.unpack_from('<H', d, pe + 20)[0]
        s.base = struct.unpack_from('<Q', d, pe + 48)[0]; s.img = bytearray(1 << 19)
        for i in range(n):
            vs, va, rs, rp = struct.unpack_from('<IIII', d, o + 40 * i + 8); m = min(vs, rs); s.img[va:va + m] = d[rp:rp + m]
        s.img = s.img[:1 << 19]; e = struct.unpack_from('<I', d, pe + 24 + 112)[0]; u = lambda a: struct.unpack_from('<I', s.img, a)[0]; s.ex = {}
        for i in range(u(e + 24)):
            a = u(u(e + 32) + 4 * i); s.ex[bytes(s.img[a:s.img.index(0, a)]).decode()] = u(u(e + 28) + 4 * struct.unpack_from('<H', s.img, u(e + 36) + 2 * i)[0])

LV = r'(?P<l>[^=;{}]+?) (?P<o>[-+*^&|]|<<|>>)?= (?P<r>.+);'
def trace(line, before='', after='', perturb=False):
    """the line, recording what it computes (None: not a line this test can record)"""
    t = re.sub(r'\s*/\*(\?|<== target)\*/$', '', line.strip()); el = ''
    if t.startswith('else if'): el, t = 'else ', t[5:]
    m = re.fullmatch(r'(if|while|switch) \( (.*) \)(;?)', t)
    if m:
        if perturb: return None
        ev = '({ __auto_type c_ = (%s); %s T(c_); %s c_; })' % (m[2], before, after)
        return '%s%s ( %s )%s' % (el, m[1], ev, m[3])
    if t.startswith('return ') : return None if perturb else '{ __auto_type r_ = (%s); %s T(r_); %s return r_; }' % (t[7:-1], before, after)
    if t in ('return;', 'break;', 'continue;') or t.startswith('goto '): return None if perturb else '{ %s T(1); %s %s }' % (before, after, t)
    m = re.fullmatch(r'(\+\+|--)(\w+);', t) or None
    l = m[2] if m else None
    if not m:
        m = re.fullmatch(LV, t)
        if m and m['l'].count('(') == m['l'].count(')'): l = m['l']
    if l:
        mut = 'if (sizeof(%s) < 8 || *(_QWORD *)&(%s) <= 0xffffffffu) *(_BYTE *)&(%s) ^= 5;' % (l, l, l) if perturb else ''
        return '{ %s %s %s T(%s); %s }' % (t, mut, before, l, after)
    if re.match(r'(sub_|h_)\w+\(', t): return None if perturb else '{ %s armed = 1; %s armed = 0; %s }' % (before, t, after)
    return None

FR = r'\s*_BYTE (v\d+)\[(\d+)\] __attribute__\(\(aligned\(16\)\)\);'

def probe(line, v, may=False):
    """the line, recording the variable v each time the line starts"""
    t = line.strip().replace('/*<== target*/', ''); m = re.match(r'((?:else )?(?:if|while|switch)) \( (.*) \)(;?)\s*$', t)
    return '%s ( ({ T(%s); (%s); }) )%s' % (m[1], v, m[2], m[3]) if m else ('{ T(%s); MAY(%s); }' if may and not re.search(r'^(return|break|continue|goto)\b', t) else '{ T(%s); %s }') % (v, t)

def check(job):
    """one function: everything about it goes into one C program"""
    eng, dll, pe, name, seed, out = job; r = random.Random(seed); st = dict(slices=0, bad=[], shown=0, total=0, unc=0, skipped=0, drop=0, dropbad=0, fslices=0, moved=0, at=0, runs=0, vars=0, to=0, odd=0)
    def tool(*a):
        p = subprocess.run([eng, *a, '--dll', dll, '--no-class', '--no-user-types', '--no-project'], capture_output=True, text=True, timeout=120)
        if p.returncode not in (0, 1, 3, 4): st['bad'].append('%s: %s exits %d: %s' % (name, ' '.join(a), p.returncode, p.stderr[-600:]))
        return p.returncode, p.stdout
    fn = '0x%X' % pe.ex[name]; rc, full = tool('func', os.path.basename(dll), fn)
    if rc: st['skipped'] = 1; return st
    L = full.rstrip('\n').split('\n'); body = L.index('{') + 1; cand = [i for i in range(body, len(L)) if trace(L[i])]
    stores = [i for i in cand if re.match(r'\s*(\*|dword_|G|\w+\[|v\d+ |return )', L[i])] or cand
    picks = cand if name[0] == 'k' else r.sample(stores, min(4, len(stores))) + r.sample(cand, min(2, len(cand)))
    variants, pairs, fwd = [], [], []
    def variant(text):
        k = len(variants); t = re.sub(r'\b(sub_[0-9A-F]+|%s)\(' % name, 'V%d(' % k, text, count=1); t = re.sub('(?m)^%s$' % FR, lambda m: '_BYTE *const %s = FRAME + %d;' % (m[1], frame[m[1]]), t); variants.append(t.replace('\n{', '\n{ _BYTE FRAME[%d] __attribute__((aligned(16)));' % (at + 16), 1)); return k
    frame, at = {}, 0                                 # the pieces of the stack frame lie side by side: an index past one reaches the next
    for x in L:
        if m := re.fullmatch(FR, x): frame[m[1]] = at; at += int(m[2])
    def marked(i, **kw): return '\n'.join(trace(x, **kw) or x if j == i else x for j, x in enumerate(L))
    for i in dict.fromkeys(picks):
        rc, s = tool('slice', os.path.basename(dll), fn, '--line', str(i + 1))
        if rc: st['bad'].append('%s line %d: no slice' % (name, i + 1)); continue
        m = re.match(r'// slice back from .*: (\d+) of (\d+) lines shown(?:, (\d+) of them)?', s); st['slices'] += 1; st['shown'] += int(m[1]); st['total'] += int(m[2]); st['unc'] += int(m[3] or 0)
        S = [x for x in s.rstrip('\n').split('\n')]; tgt = [j for j, x in enumerate(S) if x.endswith('/*<== target*/')]
        if len(tgt) != 1: st['bad'].append('%s line %d: %d target marks' % (name, i + 1, len(tgt))); continue
        S[tgt[0]] = trace(S[tgt[0]]); base = variant(marked(i)); pairs.append((base, variant('\n'.join(S)), i, 0, s))
        # the check must be able to fail: the same slice without one of its proven lines
        opt = [j for j, x in enumerate(S) if j != tgt[0] and not x.endswith('/*?*/') and re.match(r'\s+(\*|v\d+|\+\+|--|dword_|a\d)[^;]*;$|\s+(return|break|goto)\b.*;$', x) and re.search(r'=|\+\+|--|return|break|goto', x)]
        opt = [j for j in opt if '{' in S[:j] and not re.match(r'\s+(int|unsigned|_|char|__int)', S[j])]
        if opt: j = r.choice(opt); pairs.append((base, variant('\n'.join(x if k != j else ';' for k, x in enumerate(S))), i, 1, ''))
    for i in r.sample(cand, min(2, len(cand))):        # --var v --line i: v as line i finds it
        vs = [m[1] for m in re.finditer(r'(?<![&\w])([av]\d+)\b(?!\[)', L[i]) if re.search(r'\b%s[;,)]' % m[1], '\n'.join(L[:body + 60])) and not any('%s[' % m[1] in x for x in L)]
        if not vs: continue
        v = r.choice(vs); rc, s = tool('slice', os.path.basename(dll), fn, '--var', v, '--line', str(i + 1)); S = s.rstrip('\n').split('\n'); tgt = [j for j, x in enumerate(S) if x.endswith('/*<== target*/')]
        if rc or len(tgt) != 1: st['bad'].append('%s line %d --var %s: exit %d, %d marks' % (name, i + 1, v, rc, len(tgt))); continue
        S[tgt[0]] = probe(S[tgt[0]], v, True); st['vars'] += 1
        pairs.append((variant('\n'.join(probe(x, v) if j == i else x for j, x in enumerate(L))), variant('\n'.join(S)), i, 2, s))
    called = sorted({m for m in re.findall(r'\bh_(poke|mix|glob|set|via)\(', '\n'.join(L[body:]))})
    if called:                                         # --to h: what every call of h is given
        h = r.choice(called); rc, s = tool('slice', os.path.basename(dll), fn, '--to', 'h_' + h); st['to'] += 1; on = lambda t: re.sub(r'(?m)^( *(?:int|void|unsigned|__int64|_)[^;\n]*\n\{)', r'\1 watch = W_%s;' % h, t, count=1)
        if rc: st['bad'].append('%s: --to h_%s fails' % (name, h))
        else: pairs.append((variant(on(full)), variant(on(s)), 0, 0, s))
    for i in [i for i in dict.fromkeys(picks) if trace(L[i], perturb=True)][:3]:
        rc, s = tool('slice', os.path.basename(dll), fn, '--line', str(i + 1), '--forward', '--json')
        if rc: st['bad'].append('%s line %d: no forward slice' % (name, i + 1)); continue
        j = json.loads(s); keep = {x['n'] - 1 for x in j['lines'] if x['role'] in ('kept', 'uncertain', 'target')}; st['fslices'] += 1
        tag = lambda n, **kw: trace(L[n], before='T1(%dLL << 40);' % (n + 1), **kw) or L[n]
        every = [tag(n) if n >= body else L[n] for n in range(len(L))]; moved = list(every); moved[i] = tag(i, perturb=True)
        fwd.append((variant('\n'.join(every)), variant('\n'.join(moved)), variant('\n'.join(every)), i, keep))   # twice the same: what differs there is no effect of line i
        prim = [x for x in j['lines'] if x['n'] == i + 1 and 'primary' in x]
        if prim:   # the same line, named by its address
            rc, s2 = tool('slice', os.path.basename(dll), fn, '--at', prim[0]['primary'], '--forward', '--json'); k = json.loads(s2) if rc == 0 else {'target_lines': []}; st['at'] += 1
            if i + 1 not in k['target_lines']: st['bad'].append('%s: --at %s does not find line %d' % (name, prim[0]['primary'], i + 1))
    if not variants: return st
    text = re.sub(r'\b((?:byte|word|dword|qword|unk|flt|dbl)_[0-9A-F]+)\[', r'\1s[', '\n'.join(variants)); pre = ''.join('#define %s_ 0x%X\n' % (g, v) for g, v in GLOB(pe).items()) + PRELUDE
    for h, v in pe.ex.items():
        if h.startswith('h_'): pre += '#define sub_%X %s\n' % (pe.base + v, h)
    ty = dict(byte='_BYTE', word='_WORD', dword='int', qword='_QWORD', unk='_UNKNOWN', flt='float', dbl='double', xmmword='_OWORD', off='_QWORD')
    for k, a in sorted(set(re.findall(r'\b(byte|word|dword|qword|unk|flt|dbl|xmmword|off)_([0-9A-F]+)(?=s?\b)', text))): pre += '#define %s_%s (*(%s *)(IMG + 0x%X))\n#define %s_%ss ((%s *)(IMG + 0x%X))\n' % ((k, a, ty[k], int(a, 16) - pe.base) * 2)
    main = 'static FN const F[] = { %s };\nint main(int c, char **v) { FILE *f = fopen(v[1], "rb"); fread(IMG0, 1, sizeof IMG0, f); AR = (_BYTE *)mmap(0, 12288, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) + 4096; mprotect(AR, 4096, PROT_READ | PROT_WRITE);\n static char st[65536]; stack_t ss = { st, 0, sizeof st }; sigaltstack(&ss, 0); struct sigaction sa = { .sa_handler = onsig, .sa_flags = SA_ONSTACK | SA_NODEFER }; int sg[] = { SIGSEGV, SIGBUS, SIGFPE, SIGALRM, SIGILL, SIGTRAP };\n for (int i = 0; i < 6; ++i) sigaction(sg[i], &sa, 0);\n for (int s = 0; s < 24; ++s) for (int i = 0; i < %d; ++i) { int r = run(F[i], s); printf("%%d %%d %%d", s, i, r); for (int k = 0; k < ntr; ++k) printf(" %%lld", tr[k]); puts(""); } }\n' % (
        ', '.join('(FN)V%d' % k for k in range(len(variants))), len(variants))
    c = os.path.join(out, '%s_%s' % (os.path.basename(dll)[:2], name)); open(c + '.c', 'w').write(pre + text + '\n' + main)
    p = subprocess.run(['gcc', '-std=gnu17', '-O0', '-w', '-fpermissive', '-fwrapv', '-fno-strict-aliasing', '-ftrivial-auto-var-init=pattern', '-fno-stack-protector', c + '.c', '-o', c], capture_output=True, text=True)
    if p.returncode: st['skipped'] = 1; st['why'] = '%s: %s' % (c, '\n'.join([x for x in p.stderr.split('\n') if 'error' in x][:2])); return st
    res = {}
    try: ran = subprocess.run([c, os.path.join(out, os.path.basename(dll) + '.img')], capture_output=True, text=True, timeout=60).stdout
    except subprocess.TimeoutExpired: st['skipped'] = 1; st['why'] = c + ': does not end'; return st
    for x in ran.split('\n'):
        f = [int(y) for y in x.split()]
        if f: res[f[0], f[1]] = (f[2], f[3:])
    for a, b, i, drop, s in pairs:
        ok = True
        for sd in range(24):
            if (sd, a) not in res or res[sd, a][0] == 3: continue       # the whole function faults or runs on for these inputs: no reference
            st['runs'] += drop != 1; ok &= (drop == 2 or res.get((sd, b), (9,))[0] != 3) and (sd, b) in res and res[sd, a][1] == res[sd, b][1]
            if not ok: break
        if drop == 1: st['drop'] += 1; st['dropbad'] += not ok
        elif not ok: st['bad'].append('%s %s line %d (input %d): the slice computes something else\n  whole %s\n  slice %s\n%s' % (os.path.basename(dll), name, i + 1, sd, res[sd, a][1][:12], res.get((sd, b), (9, []))[1][:12], s))
    def perline(t):
        o, k = {}, 0
        for v in t:
            if v >= 1 << 40 and not v & ((1 << 40) - 1): k = v >> 40
            else: o.setdefault(k, []).append(v)
        return o
    for a, b, twin, i, keep in fwd:
        for sd in range(24):
            x, y, z = res.get((sd, a)), res.get((sd, b)), res.get((sd, twin))
            if not x or not y or not z or 3 in (x[0], y[0]) or len(x[1]) >= 400 or len(y[1]) >= 400: continue
            x, y, z = perline(x[1]), perline(y[1]), perline(z[1]); diff = {n - 1 for n in set(x) | set(y) if n and x.get(n) != y.get(n)}
            same = {n - 1 for n in set(x) | set(z) if n and x.get(n) != z.get(n)}   # (an index past a frame array reads the C stack: code addresses)
            if i + 1 not in x: same |= diff            # the changed line never ran
            st['odd'] += bool(same); diff = set() if same else diff; st['moved'] += len(diff)
            if diff - keep:
                st['bad'].append('%s %s line %d forward (input %d): lines %s change and are not in the slice\n%s' % (os.path.basename(dll), name, i + 1, sd, sorted(n + 1 for n in diff - keep), '\n'.join('%3d%s %s' % (n + 1, '*' if n in keep else ' ', x) for n, x in enumerate(L)))); break
    return st

def GLOB(pe): return dict((k[2:], v) for k, v in pe.ex.items() if k.startswith('g_'))

def main():
    if sys.argv[1] == 'gen':
        w, n, seed = sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
        for o in ('O0', 'O1', 'O2'):
            g = Gen(random.Random('%d%s' % (seed, o)))
            open('%s/%s.c' % (w, o), 'w').write(HELPERS + ''.join('__pragma(comment(linker, "/export:g_%s=%s,DATA"))\n' % (v, v) for v in ('G0', 'G1', 'G2', 'GA', 'GP')) + ''.join(g.fn('f%d' % i) for i in range(n)) + FIXED)
        return 0
    w, eng = sys.argv[2], sys.argv[3]; jobs = []
    for o in ('O0', 'O1', 'O2'):
        pe = Pe('%s/%s.dll' % (w, o)); open('%s/%s.dll.img' % (w, o), 'wb').write(pe.img)
        jobs += [(eng, '%s/%s.dll' % (w, o), pe, f, '%s%s' % (o, f), w) for f in sorted(pe.ex) if re.fullmatch(r'[fk]\d+', f)]
    tot = {}; bad = []; why = []
    with ThreadPoolExecutor(2) as ex:
        for st in ex.map(check, jobs):
            bad += st.pop('bad'); why += [st.pop('why')] if 'why' in st else []
            for k, v in st.items(): tot[k] = tot.get(k, 0) + v
    for b in bad[:int(os.environ.get('SLICE_SHOW', 3))]: print('FAIL ', b)
    print('%(slices)d backward slices (%(runs)d runs compared), %(shown)d of %(total)d lines kept, %(unc)d as uncertain; %(fslices)d forward slices (%(moved)d changed lines seen, %(odd)d runs not repeatable); %(at)d looked up by address, %(vars)d by variable, %(to)d by callee' % tot)
    print('functions %d, not testable %d; one proven line taken out of a slice: %d of %d give a wrong value' % (len(jobs), tot['skipped'], tot['dropbad'], tot['drop']))
    for x in why[:3]: print('      ', x)
    ok = not bad and tot['skipped'] * 4 < len(jobs) and tot['dropbad'] * 4 > tot['drop'] and tot['moved'] > tot['fslices']
    print('%s  %d wrong' % ('PASS' if ok else 'FAIL', len(bad))); return not ok
sys.exit(main())
