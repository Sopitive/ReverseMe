import json, re, subprocess, sys
B, WARNINGS = sys.argv[1:3]; bad = 0
def check(what, ok, got=''):
    global bad
    print(('PASS  ' if ok else 'FAIL  ') + what + ('' if ok else '   got ' + str(got)[:400])); bad += not ok
def talk(calls, *flags):
    msgs = [{'jsonrpc': '2.0', 'id': 0, 'method': 'initialize', 'params': {'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 't', 'version': '1'}}},
            {'jsonrpc': '2.0', 'method': 'notifications/initialized'}] + [dict(jsonrpc='2.0', id=i + 1, **c) for i, c in enumerate(calls)]
    r = subprocess.run([B, 'mcp', *flags], input='\n'.join(map(json.dumps, msgs)) + '\n', capture_output=True, text=True, timeout=120)
    return {d['id']: d for d in map(json.loads, r.stdout.splitlines()) if 'id' in d}
def call(tool, **a): return {'method': 'tools/call', 'params': {'name': tool, 'arguments': a}}
text = lambda d: '\n'.join(c.get('text', '') for c in d['result']['content'])

# the tool list: one tool a client cannot load makes some clients refuse all of them
r = talk([{'method': 'tools/list'}], '--allow-write', '--allow-live'); tools = r[2 - 1]['result']['tools']; why = []
def walk(s, at, name):
    if not isinstance(s, dict): why.append(f'{name}: {at} is not an object'); return
    for k in ('oneOf', 'anyOf', 'allOf', 'not', '$ref', '$defs', 'definitions', 'patternProperties', 'if', 'const', 'nullable'):
        if k in s: why.append(f'{name}: {at} uses {k}')
    if not isinstance(s.get('type'), str): why.append(f'{name}: {at} has no single type')
    if s.get('type') == 'array': walk(s.get('items'), at + '[]', name)
    for k, v in s.get('properties', {}).items(): walk(v, at + '.' + k, name)
for t in tools:
    s = t['inputSchema']; walk(s, 'input', t['name'])
    if s.get('type') != 'object': why.append(t['name'] + ': input is not an object')
    if set(s.get('required', [])) - set(s.get('properties', {})): why.append(t['name'] + ': requires what it does not describe')
    if not re.fullmatch(r'[a-zA-Z0-9_-]{1,64}', t['name']) or not t.get('description'): why.append(t['name'] + ': name or description')
check(f'the schemas of all {len(tools)} tools use only what every client reads', len(tools) > 40 and not why, why)
check('tool names are unique', len({t["name"] for t in tools}) == len(tools))
size = len(json.dumps(talk([{'method': 'tools/list'}])[1])); lean = len(json.dumps(talk([{'method': 'tools/list'}], '--lean')[1]))
check('the tool list stays small (70 KB, lean 30 KB)', size < 70000 and lean < 30000, (size, lean))
check('the server says what it reads', all(w in r[0]['result']['instructions'] for w in ('ELF', 'Mach-O', 'XEX', 'IL2CPP')))

c = talk([call('decompile', module='t.dll', function='Registrations'), call('decompile', module='t.dll', address='Registrations'),
          call('xrefs', module='t.dll', function='ConstructUClass'), call('xrefs', module='t.dll', target='ConstructUClass'),
          call('decompile', module='t.dll'), call('decompile', module='t.dll', function=6442455040), call('decompile', module='t.dll', address='--dll=x')])
check('decompile takes `address` for `function`', text(c[2]) == text(c[1]) and 'return' in text(c[1]) and not c[2]['result'].get('isError'), text(c[2]))
check('xrefs takes `function` for `target`', text(c[3]) == text(c[4]), text(c[3]))
check('nothing given is still an error that names the argument', c[5]['result']['isError'] and '`function`' in text(c[5]), text(c[5]))
check('a number is refused with the right form', c[6]['result']['isError'] and 'string' in text(c[6]), text(c[6]))
check('no option gets in through the other name', c[7]['result']['isError'] and 'may not start' in text(c[7]), text(c[7]))
w = talk([call('names_set', module='t.dll', name='new_name')], '--allow-write')[1]
check('names_set never takes the new name for the address', w['result']['isError'] and '`target`' in text(w), text(w))
y = talk([call('run', verb='yara', args=['scan', 't.dll', 'w.yar'])])[1]; t = text(y); shown = t.count('[warning]')
more = re.search(r'(\d+) more line', t)
check('long warnings are shown in part, with the number left out', not y['result']['isError'] and 5 < shown < 60 and more and shown + int(more[1]) == int(WARNINGS), (shown, t[-300:]))
print(f'{bad} failed'); sys.exit(bad > 0)
