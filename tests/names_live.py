#!/usr/bin/env python3
"""A long-lived engine (the app's `repl --rpc`) shows names other processes write, without a restart; and a function that only
hands its arguments on to memcpy / memset prints as that, with the byte count as it takes it."""
import json, os, subprocess, sys
rm, dll, out = sys.argv[1:4]
env = dict(os.environ, REVERSEME_ANNOT_DIR=out + '/annot', REVERSEME_CACHE_DIR=out + '/cache', REVERSEME_NO_PREFETCH='1')
bad = 0
def check(ok, what, more=''):
    global bad
    print(('ok    ' if ok else 'FAIL  ') + what + ('' if ok else '\n' + more))
    bad += not ok
def cli(*a): return subprocess.run([rm, *a], env=env, cwd=out, capture_output=True, text=True, errors='replace')
mod = os.path.basename(dll)
with open(out + '/.reverseme/profile', 'w') as f: f.write('dll=' + os.path.abspath(dll) + '\n')
p = subprocess.Popen([rm, 'repl', '--rpc'], env=env, cwd=out, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors='replace')
def ask(line):
    p.stdin.write(line + '\n'); p.stdin.flush(); t = ''
    for l in p.stdout:
        if l.startswith('\x01RM_REPL_DONE'): return t
        t += l
    return t + '<the engine ended>'
rva = {e['name']: e['rva'] for e in json.loads(cli('exports', mod, '--json').stdout)['exports']}
h = lambda n: rva[n]
f = lambda n: ask('func %s %s' % (mod, h(n)))
t = f('user')
check('helper(' in t, 'the callee has its export name first', t)
for i, name in enumerate(['agent_first', 'agent_second', 'agent_third', 'agent_fourth']):
    r = cli('label', mod, h('helper'), name)
    t = f('user')
    check(name + '(' in t, 'the running engine shows the name another process gave (%s)' % name, r.stdout + r.stderr + t)
t = cli('func', mod, h('user')).stdout
check('agent_fourth(' in t, 'a new process shows the last of four names, not a shared stub', t)
t = f('uses')
flat = ' '.join(t.split())
for want, what in [('memcpy(', 'an unsigned count: memcpy'), ('memset(', 'a signed count: memset'), ('(unsigned int)', 'the unsigned count is cut to 32 bits in the text'), ('(int)', 'the signed one too')]:
    check(want in flat, what, t)
check('sub_' not in flat, 'no wrapper is left as sub_', t)
t = f('uses_other')
check('memset(' not in t and 'memcpy(' not in t, 'a function that changes the arguments keeps its own name', t)
print('failed:', bad); p.stdin.close(); p.wait(10)
sys.exit(1 if bad else 0)
