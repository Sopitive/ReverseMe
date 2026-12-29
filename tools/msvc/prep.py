"""(clang trees only: `emit --target msvc` writes a tree MSVC compiles as written, docs/EMIT.md)
Copy an emit tree for MSVC: prelude.h := src/emit/rm_prelude_msvc.h (+ _wrap.h), source
rewrites MSVC C cannot take as printed, and functions excluded by `#if 0` (compile.jsonl
failures plus any VA listed in --exclude, one hex VA per line — the compile loop's output).

usage: python3 -I tools/msvc/prep.py <emit dir> <out dir> [--exclude file]

Rewrites (text only, the emitted tree is never touched):
  * `<_OWORD lvalue> = 0;` -> `= __RM_O0;` (_OWORD and _UOWORD are a 16-byte struct, not an integer)
  * `<_OWORD lvalue> = <non-_OWORD>;` -> `= __RM_OW(...)` (clang converted the value to __int128)
  * `LABEL_n:` -> `LABEL_n:;` (C11 wants a statement after a label; dc ends blocks with labels)
  * externs.h: the types.h `__has_include` block dropped (no types.h yet); K&R externs the CRT
    headers redeclare get renamed (`#define malloc __rm_crt_malloc` ...)"""
import json, os, re, shutil, subprocess, sys

EMIT, OUT = sys.argv[1], sys.argv[2]
excl = set()
if '--exclude' in sys.argv:
    excl |= {int(l, 16) for l in open(sys.argv[sys.argv.index('--exclude') + 1]) if l.strip()}
meta = json.load(open(os.path.join(EMIT, 'meta.json')))
base = int(meta['base'], 16)
for l in open(os.path.join(EMIT, 'compile.jsonl')):
    r = json.loads(l)
    if not r['ok']: excl.add(base + int(r['rva'], 16))
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.makedirs(os.path.join(OUT, 'src'), exist_ok=True)
shutil.copy(os.path.join(REPO, 'src/emit/rm_prelude_msvc.h'), os.path.join(OUT, 'prelude.h'))
shutil.copy(os.path.join(REPO, 'src/emit/rm_prelude_msvc_wrap.h'), os.path.join(OUT, 'rm_prelude_msvc_wrap.h'))
ext = open(os.path.join(EMIT, 'externs.h')).read()
ext = re.sub(r'#if __has_include\("types.h"\)\n#include "types.h"\n#endif\n', '', ext)
# names the MSVC CRT headers (pulled in by <intrin.h>) declare with real prototypes: keep the
# emitted K&R `__int64 f()` declarations by renaming them after the prelude. Found by compiling
# externs.h alone and collecting the redefinition errors (C2371/C2040/C2373).
crt = set()
for _ in range(5):
    hdr = ext.replace('#include "prelude.h"\n', '#include "prelude.h"\n' + ''.join(
        '#define %s __rm_crt_%s\n' % (n, n) for n in sorted(crt)), 1)
    open(os.path.join(OUT, 'externs.h'), 'w').write(hdr)
    open(os.path.join(OUT, 'probe.c'), 'w').write('#include "externs.h"\n')
    log = subprocess.run([os.path.expanduser('~/tools/msvc/cl.sh'), '/nologo', '/c', '/TC', '/std:c11',
                          '/Zc:preprocessor', '/W0', '/Fonul', 'probe.c'], cwd=OUT,
                         capture_output=True, text=True).stdout
    new = set(re.findall(r"error C(?:2371|2040|2373): '(\w+)'", log))
    if not new - crt: break
    crt |= new
print('renamed %d CRT-declared externs: %s' % (len(crt), ' '.join(sorted(crt))), file=sys.stderr)
shutil.copy(os.path.join(EMIT, 'globals.c'), os.path.join(OUT, 'globals.c'))

OW0 = re.compile(r'^(\s*\(?\*\(_U?OWORD \*\)[^;=]*?|\s*xmmword_\w+) = 0;$')
OWX = re.compile(r'^(\s*\(?\*\(_U?OWORD \*\)[^;=]*?|\s*xmmword_\w+) = (?!\*\(_U?OWORD \*\)|xmmword_|__RM_O0;)(.*);$')
LBL = re.compile(r'^(\s*LABEL_\d+):$')
FN = re.compile(r'^/\* (0x[0-9A-F]+)\s')
n_ex = 0
for f in sorted(os.listdir(os.path.join(EMIT, 'src'))):
    out, skipping = [], False
    for line in open(os.path.join(EMIT, 'src', f), errors='replace').read().split('\n'):
        m = FN.match(line)
        if m:
            if skipping: out.append('#endif')
            skipping = int(m.group(1), 16) in excl
            if skipping: out.append('#if 0'); n_ex += 1
        line = OW0.sub(r'\1 = __RM_O0;', line)
        line = OWX.sub(r'\1 = __RM_OW(\2);', line)
        line = LBL.sub(r'\1:;', line)
        out.append(line)
    if skipping: out.append('#endif')
    open(os.path.join(OUT, 'src', f), 'w').write('\n'.join(out))
print('excluded %d functions' % n_ex, file=sys.stderr)
