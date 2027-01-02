import ctypes, os, re, shutil, signal, subprocess, sys
B, W, made = sys.argv[1], sys.argv[2], sys.argv[3:]; ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); bad = good = 0; CC = shutil.which('clang') or 'gcc'
shutil.copy(f'{ROOT}/src/emit/rm_prelude_sse.h', f'{W}/prelude_sse.h')
L, D, F, I = ctypes.c_long, ctypes.c_double, ctypes.c_float, ctypes.c_int
SIG = dict(six=(L, L*1, *[L]*5), nine=(L, *[L]*9), mix=(D, L, D, L, D), eight=(D, *[D]*8), halves=(F, F, F), narrow=(I, I, ctypes.c_ubyte, ctypes.c_short), collatz=(L, L), pick=(L, L, L, L),
           words=(L, L, L), list=(L, L, L), text=(L, L, L), heap=(L, L, L), bits=(L, L), divide=(L, L, L), fib=(L, L), call=(L, L, L), poly=(D, D, L), clampd=(L, D), stored=(L, L, L), swapped=(L, L, L))
SIG['six'] = (L, *[L]*6); SIG['tables'] = (L, L, L)
cpu = open('/proc/cpuinfo').read()
if ' avx2 ' in cpu and ' bmi2 ' in cpu: SIG['bmi'] = SIG['blends'] = (L, L, L)
else: print('note: no AVX2/BMI2 here, two functions left out')
NUM = [0, 1, 2, 3, 5, 7, 10, 11, 12, -1, -9, 100, 1000003, -70000, 1 << 33, 0x123456789ABCDEF]; FLT = [0.0, 1.0, -1.5, 3.25, 1000.5, -7.0, 0.125, 12345.0]
def inputs(args, k):
    r = []
    for i, t in enumerate(args):
        v = FLT[(k * 3 + i * 5) % len(FLT)] if t in (D, F) else NUM[(k * 7 + i * 3 + k // 16) % len(NUM)]
        r.append(t(v & 0x7F if t in (ctypes.c_ubyte, ctypes.c_short) else v if t in (D, F, L) else v & 0x7FFFFFF))
    return r
def order(args): return [a for a in range(len(args)) if args[a] not in (D, F)] + [a for a in range(len(args)) if args[a] in (D, F)]   # integers first
def rm(*a): return subprocess.run([B, *a], capture_output=True, text=True, timeout=180)
for m in made:
    so, full = f'{W}/{m}.so', f'{W}/{m}.full.so'
    syms = {l.split()[2]: int(l.split()[0], 16) for l in subprocess.run(['nm', '-D', '--defined-only', full], capture_output=True, text=True).stdout.splitlines() if ' T ' in l}
    fails = []
    def one(f, ret, args):                       # in a process of its own: wrong C may crash or never end
        r = rm('func', so, f, '--compilable'); c = f'{W}/{m}.{f}.c'
        text = '\n'.join(l for l in r.stdout.splitlines() if not l.startswith('[ReverseMe]'))
        if f + '(' not in text: return 'not decompiled: ' + (r.stderr or r.stdout)[-200:]
        text = text.replace(f'{f}(', f'again_{f}(', 1)            # its own name for the new one; calls go to the original library
        data, names = '', set(re.findall(r'\b((?:byte|word|dword|qword|xmmword|flt|dbl|off|unk|asc|a[A-Z]\w*)_([0-9A-F]{5,}))\b', text))
        for n, h in names:
            t = {'byte': '_BYTE', 'word': '_WORD', 'dword': '_DWORD', 'qword': '_QWORD', 'xmmword': '_OWORD', 'flt': 'float', 'dbl': 'double'}.get(n.split('_')[0], '_BYTE')
            data += (f'#define {n} (({t} *)((char *)six - {syms["six"]}ull + {int(h, 16) & 0xFFFFFFFF}ull))\n' if n + '[' in text else '') or f'#define {n} (*({t} *)((char *)six - {syms["six"]}ull + {int(h, 16) & 0xFFFFFFFF}ull))\n'
        protos = ''.join(f'extern long {n}();\n' for n in syms if (n != f or 'fib' == f) and re.search(r'\b' + n + r'\(', text) and n not in ('halves', 'mix', 'eight', 'poly')) + ('' if 'six' in text and f != 'six' else 'extern long six();\n')
        # C has no word for a call's second result (rdx); `__result(2)` gets its meaning here, so that what the function does is compared
        if '__result(2)' in text: data += 'static long second_;\n#define __result(n) second_\n#define swap2(a, b) ({ unsigned __int128 r_ = ((unsigned __int128 (*)(long, long))(swap2))(a, b); second_ = (long)(r_ >> 64); (long)r_; })\n'; protos = protos.replace('extern long swap2();', 'extern long (swap2)();')
        open(c, 'w').write(f'#include "{ROOT}/src/emit/rm_prelude.h"\nextern void *malloc(unsigned long); extern void free(void *); extern int snprintf(char *, unsigned long, const char *, ...); extern int __snprintf_chk(char *, unsigned long, int, unsigned long, const char *, ...);\n{data}{protos}\n{text}\n')
        p = subprocess.run([CC, '-std=gnu17', '-O1', '-w', '-fms-extensions', '-flax-vector-conversions', '-Wno-int-conversion', *(['-mavx2', '-mbmi', '-mbmi2'] if 'bmi' in SIG else []), '-fno-builtin', '-fwrapv', '-fno-strict-aliasing', '-shared', '-fPIC', f'-I{W}', c, '-o', f'{W}/{m}.{f}.so', full, f'-Wl,-rpath,{W}', '-lm'], capture_output=True, text=True)
        if p.returncode: return 'does not compile: ' + next((l.split('error: ')[-1] for l in p.stderr.splitlines() if 'error' in l or 'undefined' in l), p.stderr[:200])
        theirs = getattr(ctypes.CDLL(full), f); mine = getattr(ctypes.CDLL(f'{W}/{m}.{f}.so'), 'again_' + f); theirs.restype = mine.restype = ret; theirs.argtypes = args; od = order(args); mine.argtypes = [args[i] for i in od]
        for k in range(64):
            v = inputs(args, k); a = theirs(*v); b = mine(*[v[i] for i in od])
            if a != b and not (a != a and b != b): return f'({", ".join(str(x.value) for x in v)}) = {a}, decompiled {b}'
        return ''
    for f, (ret, *args) in SIG.items():
        rd, wr = os.pipe(); pid = os.fork()
        if not pid:
            signal.alarm(60)
            try: why = one(f, ret, args)
            except Exception as e: why = repr(e)
            os.write(wr, why.encode()[:400]); os._exit(0)
        os.close(wr); why = b''
        while (x := os.read(rd, 4096)): why += x
        os.close(rd); st = os.waitpid(pid, 0)[1]
        if st: why = f'crashed or never ended (signal {st & 127})'.encode()
        if why: fails.append((f, why.decode()))
    good += len(SIG) - len(fails); bad += len(fails)
    print(f'{"FAIL" if fails else "PASS"}  {m}: {len(SIG) - len(fails)} of {len(SIG)} functions do the same after decompiling' + ''.join(f'\n      {f}: {w}' for f, w in fails))
# a program given by its path is that program, also when another one of the same name lies in the current folder
if len(made) > 1:
    d = f'{W}/other'; os.makedirs(d, exist_ok=True); shutil.copy(f'{W}/{made[1]}.so', f'{d}/{made[0]}.so')
    def asked(cwd): r = subprocess.run([B, 'func', f'{W}/{made[0]}.so', 'pick'], capture_output=True, text=True, timeout=180, cwd=cwd); return r.returncode, r.stdout
    same = asked('/') == asked(d); bad += not same; print(f'{"PASS" if same else "FAIL"}  the file asked for, not its namesake in the current folder')
print(f'{bad} failed'); sys.exit(bad > 0)
