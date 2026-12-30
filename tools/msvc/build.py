"""Compile an emit tree with MSVC under wine, dropping functions that fail until all files build.

usage: python3 -I tools/msvc/build.py <emit dir> <work dir> [--jobs N] [--flags "<cl flags>"] [--files a.c,b.c]
                                      [--lang cpp|c] [--file-flags] [--no-drop] [--link] [--msvc-ver 14.16]
  A tree from `emit --target msvc` is compiled as written (C++ /TP by default, --lang c = /TC /std:c11);
  a clang tree (`emit`, the default target) goes through prep.py first (C11, /Zc:preprocessor).
  --file-flags  add each file's FILE_FLAGS from the tree's Makefile (--flags-map regions, /Gs0)
  --lang        the language of every file; without it a file takes the language its Makefile line says
                (FILE_LANG, from the --flags-map `lang` column: c = /TC /std:c11) and the rest C++ (/TP)
  --msvc-ver V  the toolset the wine wrapper (~/tools/msvc/cl.sh) runs: a dir next to it (14.29 default, 14.16);
                the same as RM_MSVC_VER=V in the environment
  --no-drop     one round: report every failing function, drop nothing
  --link        after a build with no failures, link the objects into a DLL with link.exe (docs/EMIT.md "Linking the tree"):
                the tree's link.rsp, exports.def and imports/*.def; globals.S, rm_support.S assembled by clang (RM_CLANG, default
                clang), rm_support.c by cl, the import libraries by lib.exe (RM_MSVC_LIB: a wrapper, default cl.sh with
                RM_MSVC_TOOL=lib.exe) and link.exe (RM_MSVC_LINK, the same); <work dir>/rebuilt/<module>.dll. Needs an
                emit tree; nothing of globals.c is linked (globals.S is the data)
  <work dir>/tree  sources as compiled;  <work dir>/obj  one .obj per src file
  <work dir>/excluded.txt  VAs dropped for MSVC errors;  <work dir>/errors.jsonl  {va, file, error}
Default flags: /O2 /Gy /GS- /Oi /fp:precise /GF (+ /W0 and the language flags, always)."""
import concurrent.futures as cf, json, os, re, shutil, subprocess, sys

EMIT, WORK = sys.argv[1], sys.argv[2]
def opt(k, d):
    return sys.argv[sys.argv.index(k) + 1] if k in sys.argv else d
JOBS = int(opt('--jobs', '10'))
if '--msvc-ver' in sys.argv: os.environ['RM_MSVC_VER'] = opt('--msvc-ver', '')   # read by cl.sh
FLAGS = opt('--flags', '/O2 /Gy /GS- /Oi /fp:precise /GF').split()
HERE = os.path.dirname(os.path.abspath(__file__))
_wine = os.path.expanduser('~/tools/msvc/cl.sh')
if not os.path.exists(_wine): _wine = os.path.join(HERE, 'cl_wine.sh')   # the repo's wrapper (RM_MSVC_DIR, RM_MSVC_VER)
CL = os.environ.get('RM_MSVC_CL') or (_wine if os.path.exists(_wine) else 'cl')   # RM_MSVC_CL: the cl to run (a wrapper script, or cl from a VS prompt)
TREE, OBJ = os.path.join(WORK, 'tree'), os.path.join(WORK, 'obj')
os.makedirs(OBJ, exist_ok=True)
EXCL = os.path.join(WORK, 'excluded.txt')
if not os.path.exists(EXCL): open(EXCL, 'w').close()
FN = re.compile(r'^/\* (0x[0-9A-F]+)\s')
MSVC_TREE = 'emit --target msvc' in open(os.path.join(EMIT, 'prelude.h'), errors='replace').read(400)
LANG = opt('--lang', '')
C_FLAGS, CPP_FLAGS = ['/TC', '/std:c11'], ['/TP']
if not MSVC_TREE: LANG_FLAGS = ['/TC', '/std:c11', '/Zc:preprocessor']
elif LANG == 'c': LANG_FLAGS = C_FLAGS
else: LANG_FLAGS = CPP_FLAGS
FILE_LANG = {}   # per-file language of an msvc tree (Makefile: obj/src/x.obj: FILE_LANG = $(MSVC_LANG_C) | /TP)
if MSVC_TREE and not LANG and os.path.exists(os.path.join(EMIT, 'Makefile')):
    for l in open(os.path.join(EMIT, 'Makefile')):
        m = re.match(r'obj/src/(\S+)\.obj: FILE_LANG = (.*)$', l)
        if m: FILE_LANG[m.group(1) + '.c'] = C_FLAGS if 'MSVC_LANG_C' in m.group(2) else m.group(2).split()
FILE_FLAGS = {}
if '--file-flags' in sys.argv:
    for l in open(os.path.join(EMIT, 'Makefile')):
        m = re.match(r'obj/src/(\S+)\.obj: FILE_FLAGS = (.*)$', l)
        if m: FILE_FLAGS[m.group(1) + '.c'] = m.group(2).split()

def prep():
    if not MSVC_TREE:
        if not os.path.exists(os.path.join(HERE, 'prep.py')):
            sys.exit('build.py: %s is a clang tree; run `reverseme emit <module> --out <dir> --target msvc` for a tree MSVC compiles' % EMIT)
        subprocess.run([sys.executable, '-I', os.path.join(HERE, 'prep.py'), EMIT, TREE, '--exclude', EXCL], check=True)
        return
    # an MSVC tree compiles as written; only the dropped functions get `#if 0`
    excl = {int(l, 16) for l in open(EXCL) if l.strip()}
    os.makedirs(os.path.join(TREE, 'src'), exist_ok=True)
    for f in ('prelude.h', 'externs.h', 'globals.c', 'types.h'):
        if os.path.exists(os.path.join(EMIT, f)): shutil.copy(os.path.join(EMIT, f), os.path.join(TREE, f))
    for f in sorted(os.listdir(os.path.join(EMIT, 'src'))):
        out, skipping = [], False
        for line in open(os.path.join(EMIT, 'src', f), errors='replace').read().split('\n'):
            # a dropped function emitted `static` (EmitWrite staticFns): its declaration goes back to a plain one, or every call
            # to it fails C2129 (static function declared but not defined) and the file never compiles
            if line.startswith('static __declspec(noinline) '):
                mv = re.search(r'/\* (0x[0-9A-F]+) \*/', line)
                if mv and int(mv.group(1), 16) in excl: line = line[len('static __declspec(noinline) '):]
            m = FN.match(line)
            if m:
                if skipping: out.append('#endif')
                skipping = int(m.group(1), 16) in excl
                if skipping: out.append('#if 0')
            out.append(line)
        if skipping: out.append('#endif')
        open(os.path.join(TREE, 'src', f), 'w').write('\n'.join(out))

def compile_one(f):
    o = os.path.join(OBJ, f[:-2] + '.obj')
    src = f if f == 'globals.c' else 'src/' + f
    r = subprocess.run([CL, '/nologo', '/c'] + FILE_LANG.get(f, LANG_FLAGS) + ['/W0', '/wd4716'] + FLAGS + FILE_FLAGS.get(f, []) +
                       ['/Fo' + os.path.relpath(o, TREE), src], cwd=TREE, capture_output=True, text=True)
    return f, r.returncode, r.stdout

def fn_at(f, line):
    va = None
    for i, l in enumerate(open(os.path.join(TREE, 'src', f), errors='replace'), 1):
        m = FN.match(l)
        if m: va = m.group(1)
        if i >= line: return va
    return va

files = opt('--files', '')
files = files.split(',') if files else sorted(os.listdir(os.path.join(EMIT, 'src')))
errlog = open(os.path.join(WORK, 'errors.jsonl'), 'a')
for rnd in range(1 if '--no-drop' in sys.argv else 12):
    prep()
    bad, new = [], set()
    with cf.ThreadPoolExecutor(JOBS) as ex:
        for f, rc, out in ex.map(compile_one, files):
            if rc == 0: continue
            bad.append(f)
            for m in re.finditer(r'src[\\/]' + re.escape(f) + r'\((\d+)\): (?:fatal )?error (C\d+: .*)', out):
                va = fn_at(f, int(m.group(1)))
                if va and va not in new:
                    new.add(va); errlog.write(json.dumps(dict(va=va, file=f, error=m.group(2)[:200])) + '\n')
            if not re.search(r'src[\\/]' + re.escape(f) + r'\(\d+\): (?:fatal )?error', out):
                print('UNMAPPED', f, out[-600:], file=sys.stderr)
    errlog.flush()
    print('round %d: %d files failed, %d functions dropped' % (rnd, len(bad), len(new)), file=sys.stderr)
    if not bad or not new or '--no-drop' in sys.argv: break
    with open(EXCL, 'a') as e:
        e.write(''.join(v + '\n' for v in sorted(new)))
    files = bad

def tool(env, exe):
    """a wrapper from the environment, else cl.sh with RM_MSVC_TOOL=<exe> (cl.sh sets INCLUDE / LIB for wine), else the bare exe name"""
    if os.environ.get(env): return os.environ[env].split()
    if os.path.exists(_wine): return ['env', 'RM_MSVC_TOOL=' + exe, _wine]
    return [exe]

def link():
    """link.exe over the objects this script built (EMIT/link.rsp lists obj/src/<group>.obj; they are in <work>/obj/<group>.obj here)"""
    need = ['link.rsp', 'exports.def', 'globals.S', 'rm_support.S', 'rm_support.c', 'prelude.h']
    for f in need:
        if not os.path.exists(os.path.join(EMIT, f)): sys.exit('build.py --link: %s is missing in %s (run `reverseme emit ... --target msvc` of this version)' % (f, EMIT))
    clang = os.environ.get('RM_CLANG', 'clang')
    for f in need + ['externs.h', 'types.h', 'resources.res']:   # (link.rsp names resources.res when the image has .rsrc)
        if os.path.exists(os.path.join(EMIT, f)): shutil.copy(os.path.join(EMIT, f), os.path.join(TREE, f))
    os.makedirs(os.path.join(TREE, 'imports'), exist_ok=True)
    for f in os.listdir(os.path.join(EMIT, 'imports')): shutil.copy(os.path.join(EMIT, 'imports', f), os.path.join(TREE, 'imports', f))
    os.makedirs(os.path.join(OBJ, 'imports'), exist_ok=True)
    def run(cmd, cwd):
        r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
        if r.returncode: sys.exit('build.py --link: %s\n%s%s' % (' '.join(cmd), r.stdout[-1500:], r.stderr[-800:]))
    # bytes.S: the functions kept as their original machine code (emit --bytes*), named obj/bytes.obj in link.rsp
    if os.path.exists(os.path.join(EMIT, 'bytes.S')): shutil.copy(os.path.join(EMIT, 'bytes.S'), os.path.join(TREE, 'bytes.S'))
    for s_, o_ in (('globals.S', 'globals_s.obj'), ('rm_support.S', 'rm_support.obj'), ('bytes.S', 'bytes.obj')):
        if not os.path.exists(os.path.join(TREE, s_)): continue
        run([clang, '-target', 'x86_64-pc-windows-msvc', '-c', s_, '-o', os.path.join(OBJ, o_)], TREE)
    run([CL, '/nologo', '/c'] + (C_FLAGS if LANG == 'c' else CPP_FLAGS) + ['/W0', '/O1', '/Fo' + os.path.relpath(os.path.join(OBJ, 'rm_support_c.obj'), TREE), 'rm_support.c'], TREE)
    for f in sorted(os.listdir(os.path.join(TREE, 'imports'))):
        run(tool('RM_MSVC_LIB', 'lib.exe') + ['/nologo', '/machine:x64', '/def:imports/' + f,
                                            '/out:' + os.path.relpath(os.path.join(OBJ, 'imports', f[:-4] + '.lib'), TREE)], TREE)
    # link.rsp names obj/src/<group>.obj and obj/...: this script keeps the objects flat in <work>/obj, relative to <work>/tree
    pre = os.path.relpath(OBJ, TREE).replace(os.sep, '/') + '/'
    rsp = ''.join(re.sub(r'^obj/(src/)?', pre, l) for l in open(os.path.join(EMIT, 'link.rsp')).read().splitlines(True))
    open(os.path.join(TREE, 'link.rsp'), 'w').write(rsp)
    mod = open(os.path.join(EMIT, 'module.txt')).read().strip() if os.path.exists(os.path.join(EMIT, 'module.txt')) else opt('--module', 'out.dll')
    out = os.path.join(WORK, 'rebuilt', mod)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    run(tool('RM_MSVC_LINK', 'link.exe') + ['@link.rsp', '/OUT:' + os.path.relpath(out, TREE)], TREE)
    print('linked', out, file=sys.stderr)

if '--link' in sys.argv:
    if bad: sys.exit('build.py --link: %d files still fail to compile' % len(bad))
    link()
