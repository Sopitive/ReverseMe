"""MCP `rpc` tool check for tests/rpc.sh: python3 -I mcp_check.py <reverseme> <fixture.dll> <System32 dir> <Windows dir>. Prints ok/FAIL lines."""
import json
import subprocess
import sys

exe, fx, s32, win = sys.argv[1:5]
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


rpc('initialize', {'protocolVersion': '2025-03-26', 'capabilities': {}, 'clientInfo': {'name': 'rpc-test', 'version': '0'}})
rpc('notifications/initialized', note=True)
tools = {t['name']: t for t in rpc('tools/list')['result']['tools']}
check('tools/list has the read-only rpc tool', 'rpc' in tools and tools['rpc'].get('annotations', {}).get('readOnlyHint') is True, tools.get('rpc'))


def call(args):
    r = rpc('tools/call', {'name': 'rpc', 'arguments': args})
    res = r.get('result', {}) if r else {}
    return res.get('isError', False), ''.join(c.get('text', '') for c in res.get('content', []))


err, txt = call({'action': 'list', 'module': fx})
check('rpc list: JSON with the four interfaces', not err and txt.count('"uuid"') >= 4 and '11111111-2222-3333-4444-555555555555' in txt, txt)
err, txt = call({'action': 'interface', 'module': fx, 'interface': '1111'})
check('rpc interface: a decoded signature', not err and 'long Rpc_11111111_v1_Proc2([in, string] wchar_t* a1)' in txt, txt)
err, txt = call({'action': 'idl', 'module': fx, 'interface': 'IContosoFix'})
check('rpc idl: skeleton', not err and 'interface IContosoFix' in txt, txt)
err, txt = call({'action': 'calls', 'module': fx})
check('rpc calls: client call sites', not err and 'NdrClientCall3' in txt, txt)
err, txt = call({'action': 'names', 'module': fx})
check('rpc names: a dry run only', not err and 'would be written' in txt and 'written (by=rpc)' not in txt, txt)
err, txt = call({'action': 'scan', 'path': s32, 'win': win})
check('rpc scan: joins the service', not err and '"services":["ContosoAuth"]' in txt.replace(' ', ''), txt)
err, txt = call({'action': 'topology', 'path': s32, 'win': win})
check('rpc topology: nodes + edges, services joined', not err and '"nodes"' in txt and '"edges"' in txt and '"hosted-by"' in txt and 'ContosoAuth' in txt, txt)
err, txt = call({'action': 'topology', 'path': s32, 'win': win, 'interface': '11111111'})
check('rpc topology: narrowed to one interface', not err and '11111111-2222-3333-4444-555555555555' in txt, txt)
err, txt = call({'action': 'topology'})
check('rpc topology without a path is an error result', err, txt)
err, txt = call({'action': 'topology', 'path': s32, 'service': '--apply'})
check('option injection through service is refused', err, txt)
err, txt = call({'action': 'list'})
check('rpc list without module is an error result', err, txt)
err, txt = call({'action': 'list', 'module': '--apply'})
check('option injection through module is refused', err, txt)
err, txt = call({'action': 'names', 'module': fx, 'win': '--apply'})
check('option injection through win is refused', err, txt)
err, txt = call({'action': 'delete'})
check('unknown action is an error result', err, txt)
p.stdin.close(); p.wait(timeout=10)
sys.exit(fails)
