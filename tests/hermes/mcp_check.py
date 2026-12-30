"""MCP `hermes` tool check for tests/hermes.sh: python3 -I mcp_check.py <reverseme> <fixture.hbc>. Prints ok/FAIL lines; exit = failures."""
import json
import subprocess
import sys

exe, fx = sys.argv[1], sys.argv[2]
fails = 0


def check(what, cond, detail=''):
    global fails
    print(('ok    ' if cond else 'FAIL  ') + what + ('' if cond else '\n      ' + str(detail)[:500]))
    fails += 0 if cond else 1


p = subprocess.Popen([exe, 'mcp'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
n = [0]


def rpc(method, params=None, note=False):
    msg = {'jsonrpc': '2.0', 'method': method}
    if params is not None: msg['params'] = params
    if not note:
        n[0] += 1; msg['id'] = n[0]
    p.stdin.write(json.dumps(msg) + '\n'); p.stdin.flush()
    if note: return None
    while True:
        line = p.stdout.readline()
        if not line: return None
        r = json.loads(line)
        if r.get('id') == n[0]: return r


def call(args):
    r = rpc('tools/call', {'name': 'hermes', 'arguments': args})
    res = r.get('result', {}) if r else {}
    return res.get('isError', False), ''.join(c.get('text', '') for c in res.get('content', []))


r = rpc('initialize', {'protocolVersion': '2025-03-26', 'capabilities': {}, 'clientInfo': {'name': 'hermes-test', 'version': '0'}})
check('mcp initialize', r and 'result' in r, r)
rpc('notifications/initialized', note=True)
tools = {t['name']: t for t in rpc('tools/list')['result']['tools']}
check('tools/list has the read-only hermes tool', 'hermes' in tools and tools['hermes'].get('annotations', {}).get('readOnlyHint') is True, tools.get('hermes'))
err, txt = call({'action': 'info', 'path': fx})
check('hermes info -> version 96, 6 functions', not err and '"version":96' in txt.replace(' ', '') and '"functions":6' in txt.replace(' ', ''), txt)
err, txt = call({'action': 'xref', 'path': fx, 'match': 'XBL3'})
check('hermes xref finds send() with its context', not err and '"name":"send"' in txt.replace(' ', '') and 'Authorization' in txt, txt)
err, txt = call({'action': 'urls', 'path': fx, 'hosts': True})
check('hermes urls --hosts', not err and 'sisu.xboxlive.com' in txt, txt)
err, txt = call({'action': 'decomp', 'path': fx, 'function': 'send'})
check('hermes decomp', not err and 'best effort' in txt, txt)
err, txt = call({'action': 'dis', 'path': fx})
check('hermes dis without a function is an error', err, txt)
err, txt = call({'action': 'info'})
check('hermes without path/win is an error', err, txt)
err, txt = call({'action': 'info', 'path': '/nonexistent/index.bundle'})
check('hermes on a missing file is an error', err, txt)
p.stdin.close(); p.wait(timeout=30)
sys.exit(fails)
