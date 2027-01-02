import json, os, subprocess, sys
B, W = sys.argv[1:3]; bad = 0
def check(what, ok, got=''):
    global bad
    print(('PASS  ' if ok else 'FAIL  ') + what + ('' if ok else '   got ' + str(got)[:300])); bad += not ok
env = dict(os.environ, REVERSEME_ANNOT_DIR=W + '/ann', REVERSEME_CACHE_DIR=W + '/cache', HOME=W + '/home'); os.makedirs(W + '/home'); os.makedirs(W + '/ann')
def talk(lines, *flags):
    first = [json.dumps({'jsonrpc': '2.0', 'id': 0, 'method': 'initialize', 'params': {'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 't', 'version': '1'}}}),
             json.dumps({'jsonrpc': '2.0', 'method': 'notifications/initialized'})]
    r = subprocess.run([B, 'mcp', '--root', W + '/proj', *flags], input='\n'.join(first + lines) + '\n', capture_output=True, text=True, timeout=110, env=env)
    return {d['id']: d for d in map(json.loads, r.stdout.splitlines()) if d.get('id') is not None}, r
def call(i, verb, args): return json.dumps({'jsonrpc': '2.0', 'id': i, 'method': 'tools/call', 'params': {'name': 'run', 'arguments': {'verb': verb, 'args': args, 'timeout_sec': 60}}})
def snapshot():
    out = {}
    for d, subs, files in os.walk(W):
        subs[:] = [s for s in subs if os.path.join(d, s) not in (W + '/cache', W + '/home/.cache')]
        for f in files: p = os.path.join(d, f); out[p] = (os.path.getsize(p), os.stat(p).st_mtime_ns)
        for s in subs: out[os.path.join(d, s) + '/'] = 0
    return out

os.makedirs(W + '/tree/src'); open(W + '/tree/src/a.c', 'w').write('int f(int a) { return a + 1; }\n')
open(W + '/cl.sh', 'w').write('#!/bin/sh\necho ran > "%s/PWNED_CL"\nexit 1\n' % W); os.chmod(W + '/cl.sh', 0o755)
m, x = 't.dll', W + '/x'
REFUSED = [('msvcbuild', [W + '/tree', x, '--cl', W + '/cl.sh']), ('rebuild', [m, x, '--cl', W + '/cl.sh']), ('hybrid', [m, '0x1000', '--src', W + '/tree/src/a.c']),
           ('autofix', [m, W + '/tree', '0x1000']), ('recomp1', [m, W + '/tree', '0x1000']), ('bytecmp', [m, W + '/tree', x]), ('behavecmp', [m, W + '/tree', x]), ('project', [W + '/tree']),
           ('comment', [m, '0x1000', 'hi']), ('localname', [m, '0x1000', 'v1', 'n']), ('numfmt', [m, '0x1000', '16', 'hex']), ('patch', [m, '0x1000', 'nop', '1']), ('patch', [m, 'apply', '--out', x]),
           ('team-server', ['--data', x, 'add-user', 'a']), ('team', ['connect', '--server', 'http://127.0.0.1:9', '--user', 'a', '--token', 't']), ('ai', ['use', 'openai', '--url', 'http://127.0.0.1:9']),
           ('ai', ['key', '--clear']), ('classifier', ['use', 'openai', '--url', 'http://127.0.0.1:9']), ('gui', [m]), ('export', [m, '--to', 'pdb', x]), ('symstore', ['fetch', m, '--yes']),
           ('symstore', ['add', W + '/dll/t.dll']), ('symstore', ['prune']), ('behaves', ['index', m]), ('pool', [m, 'push']), ('pool', [m, 'pull', '--team']), ('sdk', ['refbuild', 'zlib']),
           ('sdk', ['match', m, '--tree', x]), ('uesdk', [m, '--usmap', x]), ('uesdk', [m, '--usmap=' + x]), ('builddiff', [m, '--a', x, '--b', x, '--port']), ('crashreport', ['--watch', W]),
           ('func', [m, '0x1000', '--out', x]), ('func', [m, '0x1000', '-o', x]), ('calltree', [m, '0x1000', '-o', x]), ('func', [m, '0x1000', '--out-file', x]), ('protobuf', [m, '--out', x]),
           ('registrations', [m, '--apply', '--dry-run']), ('names', [m, 'import', '--from', 'ida', x, '--dry-run']), ('db', [m, '--import-bytecmp', x]), ('locate', [m, 'where is it']),
           ('patches', [m, '--live', 'a.exe']), ('probe', [m, '0x1000']), ('a-verb-added-later', [m]), ('__prefetch', [m, '--dll', W + '/dll/t.dll'])]
WORKS = [('funcs', [m]), ('func', [m, '0x1000']), ('strings', [m]), ('sql', [m, 'SELECT count(*) FROM functions']), ('callers', [m, '0x1000']), ('types', [m, 'stats']), ('ueclasses', [m]),
         ('calltree', [m, '0x1000']), ('triage', [m]), ('names', [m, 'list']), ('devirt', [m, '--summary']), ('uesdk', [m]), ('patches', [m, '--find']), ('help', ['func'])]
before = snapshot()
got, r = talk([call(i + 1, *c) for i, c in enumerate(REFUSED)])
text = lambda d: ' '.join(c.get('text', '') for c in d.get('result', {}).get('content', []))
for i, (v, a) in enumerate(REFUSED):
    d = got.get(i + 1, {}); check('refused: ' + ' '.join([v, *a]).replace(W, '.')[:90], d.get('result', {}).get('isError') and text(d).startswith('refused:'), text(d) or r.stderr[-200:])
got, r = talk([call(i + 1, *c) for i, c in enumerate(WORKS)])
for i, (v, a) in enumerate(WORKS):
    d = got.get(i + 1, {}); check('works: ' + ' '.join([v, *a]), d and not d['result']['isError'], text(d))
after = snapshot(); changed = sorted(p.replace(W, '.') for p in set(before) | set(after) if before.get(p) != after.get(p))
check('nothing outside the cache was created, changed or deleted', not changed, changed)
if sys.platform == 'linux': check('the start message says whether the kernel confines the commands', 'confined by the kernel' in r.stderr or 'no kernel sandbox' in r.stderr, r.stderr)
got, r = talk(['[' * 300000, json.dumps({'jsonrpc': '2.0', 'id': 5, 'method': 'ping'})])
check('a message nested 300,000 deep is an error, and the server goes on', 5 in got, r.returncode)
got, r = talk([call(1, 'comment', [m, '0x1000', 'hi'])], '--allow-write')
check('with --allow-write a comment is written', 1 in got and not got[1]['result']['isError'] and os.listdir(W + '/ann'), got)
sys.exit(1 if bad else 0)
