"""MCP `winapp` tool check for tests/winapp.sh: python3 -I mcp_check.py <reverseme> <win-dir>. Prints ok/FAIL lines; exit = failures."""
import json
import subprocess
import sys

exe, win = sys.argv[1], sys.argv[2]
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


r = rpc('initialize', {'protocolVersion': '2025-03-26', 'capabilities': {}, 'clientInfo': {'name': 'winapp-test', 'version': '0'}})
check('mcp initialize', r and 'result' in r, r)
rpc('notifications/initialized', note=True)
tools = {t['name']: t for t in rpc('tools/list')['result']['tools']}
check('tools/list has the read-only winapp tool', 'winapp' in tools and tools['winapp'].get('annotations', {}).get('readOnlyHint') is True, tools.get('winapp'))


def call(args):
    r = rpc('tools/call', {'name': 'winapp', 'arguments': args})
    res = r.get('result', {}) if r else {}
    text = ''.join(c.get('text', '') for c in res.get('content', []))
    return res.get('isError', False), text


err, txt = call({'action': 'services', 'win': win, 'name': 'ContosoAuth'})
check('winapp services -> ServiceDll implementation', not err and 'contosoauth.dll' in txt.lower() and '"svchost_group":"contosogrp"' in txt.replace(' ', ''), txt)
err, txt = call({'action': 'inventory', 'path': win + '/System32', 'win': win, 'tag': 'rpc-server'})
check('winapp inventory --tag rpc-server finds the fixture service DLL', not err and 'contosoauth.dll' in txt and 'contoso.sys' not in txt, txt)
err, txt = call({'action': 'winmd', 'path': win + '/System32/WinMetadata', 'type': 'Contoso.Auth.ContosoToken', 'win': win})
check('winapp winmd resolves the class to its DLL', not err and '11112222-3333-4444-5555-666677778888' in txt and 'contosoauth.dll' in txt, txt)
err, txt = call({'action': 'com', 'win': win, 'name': '{CCCCCCCC-1111-2222-3333-444444444444}', 'permissions': True})
check('winapp com: LocalService class resolves through the service table', not err and 'ContosoAuth' in txt and 'Everyone' in txt, txt)
err, txt = call({'action': 'reg', 'name': 'SYSTEM', 'win': win, 'cmd': 'get', 'key': 'Select', 'value': 'Current'})
check('winapp reg get', not err and 'Current' in txt, txt)
err, txt = call({'action': 'inventory'})
check('winapp inventory without path is an error result', err, txt)
err, txt = call({'action': 'reg', 'name': 'SYSTEM', 'win': win, 'cmd': 'get', 'key': '--out=/tmp/x', 'value': 'v'})
check('option injection through a key is refused', err, txt)
err, txt = call({'action': 'delete-everything'})
check('unknown action is an error result', err, txt)
p.stdin.close(); p.wait(timeout=10)
sys.exit(fails)
