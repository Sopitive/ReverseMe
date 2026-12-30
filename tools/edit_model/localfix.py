#!/usr/bin/env python3
"""localfix.py -- fix a near-miss function one small piece at a time.

    python3 tools/edit_model/localfix.py --module reach_tag_test.exe --tree EMIT_DIR VA [VA ...]
        [--iters 10] [--suggest 4] [--server http://127.0.0.1:8090] [--out-dir DIR] [--dry-run]

The model never rewrites the whole function. For each function:
  1. `recomp1 --lines` compiles the current C and splits the instruction diff against the original into hunks, each
     tied to the C lines that produced it (MSVC's /Z7 line table).
  2. For one hunk at a time the model gets DATA about the function -- the signature, the local declarations, the
     prototypes of the functions those lines call, the hunk's C lines with their neighbours, the hunk's aligned
     original-vs-rebuild instructions -- plus every earlier attempt on this hunk and what it did.
  3. It answers with up to --suggest SUGGESTIONS, each a short list of actions:
       {"action": "replace", "from": L, "to": L2, "text": "..."}   (lines inside the hunk's window or the declarations)
       {"action": "retype",  "var": "v3", "type": "unsigned int"}    (one local's declared type)
     This script applies them -- the model edits nothing itself -- and recomp1 compiles them all in one batch.
  4. A suggestion that removes the hunk's differences without adding any elsewhere fixes the hunk: keep it, go on to
     the next hunk. One that lowers the function's total difference is kept as the new base and the hunk retried.
     Otherwise the attempt and its result go into the history and the model tries again, up to --iters times.
Writes <out-dir>/<VA>.c (the best text) and <VA>.json (every attempt: prompt data, suggestions, verdicts -- the
training data for a small model later). A match here still needs the grouped msvcbuild + bytecmp / behavecmp.
"""
import argparse, json, os, re, subprocess, sys, tempfile, time, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'permute'))
from region import region_of, source_file_of

RM = os.environ.get('RM_BIN') or os.path.expanduser('~/repos/reverseme/build/reverseme')
DONE = ('exact', 'exact_reloc')

# ---------------------------------------------------------------------------------------------------------- recomp1
class Server:
    """A warm `recomp1 <module> --serve` process (one per worker): the module and the original's callee analysis stay
    loaded, so a behaviour check after the first costs a fraction of a second. Protocol: see gui/src/app/recomp1_srv.rs."""
    live = {}

    def __init__(self, module):
        self.p = subprocess.Popen([RM, 'recomp1', module, '--serve'], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, text=True, errors='replace')
        self.answer()

    def answer(self):
        out = []
        for line in self.p.stdout:
            if line.startswith('\x1e'): return ''.join(out)
            out.append(line)
        raise OSError('the recomp1 server stopped')

    def call(self, args):
        self.p.stdin.write('\t'.join(args) + '\n'); self.p.stdin.flush()
        return self.answer()

def run_recomp1(module, args):
    """stdout and error text of one recomp1 request: the warm server, or a one-shot run when it cannot answer."""
    if not any('\t' in x or '\n' in x for x in args):
        try:
            if module not in Server.live: Server.live[module] = Server(module)
            out = Server.live[module].call(args)
            if '{' in out: return out, ''
        except OSError:
            dead = Server.live.pop(module, None)
            if dead: dead.p.kill(); dead.p.wait()
    r = subprocess.run([RM, 'recomp1', module] + args, capture_output=True, text=True, errors='replace')
    return r.stdout, r.stderr

def recomp(module, tree, va, texts):
    tmp = tempfile.mkdtemp(prefix='lf_%X_' % va); paths = []
    for i, t in enumerate(texts):
        p = os.path.join(tmp, 'c%d.c' % i); open(p, 'w', encoding='latin1', errors='replace').write(t); paths.append(p)
    args = [tree, '0x%X' % va, '--json', '--lines']
    for p in paths: args += ['--cand', p]
    out, err = run_recomp1(module, args)
    res = [None] * len(texts)
    for l in out.splitlines():
        if l.startswith('{'): j = json.loads(l); res[j['cand']] = j
    for p in paths: os.remove(p)
    os.rmdir(tmp)
    if all(x is None for x in res): raise SystemExit('recomp1 failed for 0x%X: %s' % (va, err.strip()[-400:]))
    return res

def behave(module, tree, va, text):
    """recomp1 --behave on one text: (verdict, why) -- ok / partial / differs / uncheckable (about 15 s: the original's
    side is settled once per process)."""
    tmp = tempfile.mkdtemp(prefix='lb_%X_' % va); p = os.path.join(tmp, 'c.c')
    open(p, 'w', encoding='latin1', errors='replace').write(text)
    out, err = run_recomp1(module, [tree, '0x%X' % va, '--json', '--behave', '--cand', p])
    os.remove(p); os.rmdir(tmp)
    for l in out.splitlines():
        if l.startswith('{'): j = json.loads(l); return j.get('behave', 'uncheckable'), j.get('behave_why', j.get('error', ''))
    return 'uncheckable', err.strip()[-200:]

# ---------------------------------------------------------------------------------------------------- function data
class Externs:
    """Prototypes from the tree's externs.h, looked up by name (read once)."""
    def __init__(self, tree):
        self.by = {}
        p = os.path.join(tree, 'build', 'tree', 'externs.h')
        for l in open(p, encoding='latin1'):
            l = re.sub(r'/\*.*?\*/', '', l).strip()   # (each ends with its address: `;  /* 0x1403D1F20 */`)
            m = re.search(r'\b([A-Za-z_]\w*)\s*\(', l)
            if m and l.endswith(';') and m.group(1) not in self.by: self.by[m.group(1)] = l
        self.local = {}
    def load_file(self, tree, va):
        """The signatures of the function's own source file (its static helpers are in no header)."""
        self.local = {}
        key = '"va":"0x%X"' % va
        for l in open(os.path.join(tree, 'manifest.jsonl')):
            if key in l: src = json.loads(l)['file']; break
        else: return
        L = open(os.path.join(tree, src), encoding='latin1').read().split('\n')
        for i, l in enumerate(L):
            if l == '{' and i > 0 and '(' in L[i - 1] and not L[i - 1].startswith((' ', '\t', '/', '#')):
                m = re.search(r'\b([A-Za-z_]\w*)\s*\(', L[i - 1])
                if m: self.local.setdefault(m.group(1), L[i - 1].strip() + ';  /* in this file */')
    def protos(self, text, own):
        out = []
        for n in dict.fromkeys(re.findall(r'\b([A-Za-z_]\w*)\s*\(', text)):
            if n == own: continue
            if n in self.local: out.append(self.local[n])
            elif n in self.by: out.append(self.by[n])
        return out

def layout(text):
    """(signature lines, declaration line range [d0, d1], first body line) -- 1-based, line 1 = the RM:fn marker."""
    L = text.split('\n'); brace = next((i for i, l in enumerate(L) if l == '{'), None)
    if brace is None: return L[:2], (0, -1), 1
    sig = [l for l in L[1:brace] if l and not l.startswith('/*')]
    d0 = brace + 2; d1 = d0 - 1
    while d1 < len(L) and L[d1] and re.match(r'\s+[^=;(]*\w[^=;(]*;\s*(//.*)?$', L[d1]): d1 += 1
    return sig, (d0, d1), d1 + 1

def numbered(L, lo, hi):
    return '\n'.join('%4d| %s' % (i, L[i - 1]) for i in range(max(1, lo), min(len(L), hi) + 1))

def window(text, h):
    sig, (d0, d1), body = layout(text)
    L = text.split('\n')
    lo = max(body, (h['lo'] or body) - 2); hi = min(len(L), max(h['hi'] or body, lo) + 2)
    return lo, hi, (d0, d1)

def prompt_data(text, h, ext, own):
    sig, (d0, d1), _ = layout(text)
    L = text.split('\n'); lo, hi, _ = window(text, h)
    snippet = '\n'.join(L[lo - 1:hi])
    parts = ['FUNCTION SIGNATURE:\n' + '\n'.join(sig)]
    if d1 >= d0: parts.append('LOCAL DECLARATIONS (lines %d-%d):\n%s' % (d0, d1, numbered(L, d0, d1)))
    pr = ext.protos(snippet, own)
    if pr: parts.append('PROTOTYPES OF FUNCTIONS CALLED HERE:\n' + '\n'.join(pr[:12]))
    parts.append('THE C LINES THAT PRODUCED THIS PIECE (you may change lines %d-%d and the declarations):\n%s' % (lo, hi, numbered(L, lo, hi)))
    parts.append('INSTRUCTIONS FOR THIS PIECE, ORIGINAL vs OUR REBUILD (" " same, "~" same shape different operands, '
                 '"-" only in the original, "+" only in our rebuild; L<n> = the C line that produced it):\n' + h['listing'].rstrip())
    return '\n\n'.join(parts), (lo, hi, d0, d1)

SYSTEM = """You fix decompiled C so that MSVC 2017 (cl 19.16, /O2) compiles it to exactly the original machine code.
You see ONE small piece of a function where the rebuilt instructions differ from the original, and the C lines that
produced it. Propose small, targeted source changes that make the compiler emit the original instructions for that
piece: operand order, signed/unsigned and width of variables and casts, temporaries, how a value is read (field width,
pointer type), expression shape, statement order. Keep the meaning the same -- the code must still do what the
original does. Do not touch lines outside the ones you are allowed to change.

Answer with JSON only: {"suggestions": [{"why": "<at most 15 words>", "actions": [ACTION, ...]}, ...]}
ACTION is one of
  {"action": "replace", "from": <first line>, "to": <last line>, "text": "<the new C for those lines, may span several lines>"}
  {"action": "retype", "var": "<local name>", "type": "<new C type>"}
  {"action": "callee_type", "name": "<called function>", "returns": "<return type>", "params": "<parameter types, comma separated>"}
     -- when the shown prototype of a called function is wrong (wrong argument count, float vs double, int width,
        pointer vs integer, return type): the tool calls it with that type everywhere in this function.
  {"action": "return_type", "type": "<C type>"}
     -- when THIS function's own return type is wrong: e.g. byte-register returns ("mov al, 1", "xor al, al",
        "and al, 1" in the original vs eax in ours) mean it returns char / bool / unsigned __int8, not int / __int64.
Reading x64 code: arguments go in rcx, rdx, r8, r9 (integers / pointers) and xmm0-xmm3 (float / double), in order;
the return value is in rax / xmm0. A "-" load into one of those registers right before a call means the ORIGINAL passes
an argument that our C call does not -- fix it with callee_type (add the parameter) AND a replace that passes the value.
A "+" cvtss2sd / cvtsd2ss before a call means our prototype has double where the original has float (or the reverse).
No inline assembly (x64 MSVC has none). Do not add volatile, barriers or dummy statements.
Give DIFFERENT ideas in different suggestions. Never repeat an attempt the history says already failed."""

def ask(server, data, history, n, temp):
    msg = data
    if history:
        msg += '\n\nEARLIER ATTEMPTS ON THIS PIECE (none matched; do something different):\n' + '\n'.join(history[-12:])
    msg += '\n\nGive %d suggestions.' % n
    if server.startswith('dir:'):
        # an outside proposer (e.g. a Haiku subagent driving tools/edit_model/agentio.py) answers through files:
        # req_<k>.txt is written here, reply_<k>.json is waited for
        d = server[4:]; os.makedirs(d, exist_ok=True)
        k = 1 + max([int(f[4:-4]) for f in os.listdir(d) if re.fullmatch(r'req_\d+\.txt', f)] or [0])
        tmp = os.path.join(d, '.req_%d.tmp' % k)
        with open(tmp, 'w') as f: f.write('=== SYSTEM ===\n' + SYSTEM + '\n=== REQUEST ===\n' + msg + '\n')
        os.rename(tmp, os.path.join(d, 'req_%d.txt' % k))
        rp = os.path.join(d, 'reply_%d.json' % k); t0 = time.time()
        while not os.path.exists(rp):
            if time.time() - t0 > 1800: return [], 'no reply in 30 min', msg
            time.sleep(1)
        time.sleep(0.3); out = open(rp).read()
        try:
            m = re.search(r'\{.*\}', out, re.S)
            return json.loads(m.group(0) if m else out).get('suggestions', []), out, msg
        except Exception: return [], out, msg
    body = {'messages': [{'role': 'system', 'content': SYSTEM}, {'role': 'user', 'content': msg}],
            'temperature': temp, 'max_tokens': 3000, 'response_format': {'type': 'json_object'},
            'chat_template_kwargs': {'enable_thinking': False}}
    req = urllib.request.Request(server.rstrip('/') + '/v1/chat/completions', json.dumps(body).encode(), {'Content-Type': 'application/json'})
    r = json.load(urllib.request.urlopen(req, timeout=600))
    out = r['choices'][0]['message']['content']
    try: return json.loads(out).get('suggestions', []), out, msg
    except Exception: return [], out, msg

# ------------------------------------------------------------------------------------------------------ apply actions
def apply(text, sug, lim):
    """The text with one suggestion's actions applied, or (None, reason). lim: (lo, hi, d0, d1) -- the lines it may change."""
    lo, hi, d0, d1 = lim
    L = text.split('\n'); reps = []
    callees = []
    for a in sug.get('actions', []):
        k = a.get('action')
        if k == 'callee_type':
            n, ret, pa = str(a.get('name', '')), str(a.get('returns', '')).strip(), str(a.get('params', '')).strip()
            if not re.fullmatch(r'[A-Za-z_]\w*', n) or not ret: return None, 'callee_type needs name and returns'
            callees.append((n, ret, pa or 'void'))
        elif k == 'replace':
            try: f, t = int(a['from']), int(a['to'])
            except Exception: return None, 'replace without from/to'
            if t < f: return None, 'replace %d-%d is backwards' % (f, t)
            # allowed: the piece's window, the declarations, and blank lines between them (one span may cover both)
            if not all(lo <= x <= hi or d0 <= x <= d1 or (0 < x <= len(L) and not L[x - 1].strip()) for x in range(f, t + 1)):
                return None, 'lines %d-%d are outside the allowed %d-%d / declarations %d-%d' % (f, t, lo, hi, d0, d1)
            new = str(a.get('text', '')).split('\n')
            # the unbraced body of an if / else / for / while replaced by several statements: brace it, so the
            # statements (and a temporary declared there) stay inside it
            prev = next((L[x - 1].strip() for x in range(f - 1, 0, -1) if L[x - 1].strip()), '')
            if f == t and sum(c == ';' for c in ''.join(new)) > 1 and not ''.join(new).strip().startswith('{') \
               and re.match(r'(if|else|for|while)\b.*\)$|else$', prev) and not L[f - 1].strip().startswith('{'):
                ind = re.match(r'\s*', L[f - 1]).group(0); ind0 = ind[:-2] if len(ind) >= 2 else ''
                new = [ind0 + '{'] + new + [ind0 + '}']
            reps.append((f, t, new))
        elif k == 'return_type':
            ty = str(a.get('type', '')).strip()
            brace = next((i for i, l in enumerate(L) if l == '{'), None)
            m = brace and re.match(r'(.+?)(\s+(?:__fastcall|__cdecl|__stdcall)?\s*[A-Za-z_]\w*\()', L[brace - 1])
            if not m or not ty or not re.fullmatch(r'[\w\s*]+', ty): return None, 'return_type needs a plain C type'
            keep = re.match(r'((?:RM_\w+(?:\([^)]*\))?\s+)*)', m.group(1)).group(1)   # RM_NOGS / RM_GS(...) markers stay
            reps.append((brace, brace, [keep + ty + m.group(2) + L[brace - 1][m.end():]]))
        elif k == 'retype':
            v, ty = str(a.get('var', '')), str(a.get('type', '')).strip()
            hit = [i for i in range(d0, d1 + 1) if re.search(r'[\s*]%s\s*;' % re.escape(v), L[i - 1])]
            if not hit or not ty: return None, 'no declaration of %s' % v
            i = hit[0]; star = ty.endswith('*')
            reps.append((i, i, ['  %s%s%s;' % (ty, '' if star else ' ', v)]))
        else: return None, 'unknown action %r' % k
    if not reps and not callees: return None, 'no actions'
    reps.sort(key=lambda r: r[0])
    for x, y in zip(reps, reps[1:]):
        if y[0] <= x[1]: return None, 'overlapping actions'
    for f, t, new in reversed(reps): L[f - 1:t] = new
    out = '\n'.join(L)
    for n, ret, pa in callees:   # every direct call `n(` in the body becomes `((ret (__fastcall *)(pa))n)(`
        head, sep, body = out.partition('\n{\n')
        cast = '((%s (__fastcall *)(%s))%s)(' % (ret, pa, n)
        body2 = re.sub(r'(?<![\w)])%s\s*\(' % re.escape(n), lambda m: cast, body)
        body2 = re.sub(r'\(\([^()]*\(__fastcall \*\)\([^()]*\)\)' + re.escape(cast), cast, body2)   # (a cast of a cast: keep the new one)
        if body2 == body: return None, 'no call of %s in this function' % n
        out = head + sep + body2
    return out, None

def describe(sug):
    s = []
    for a in sug.get('actions', []):
        if a.get('action') == 'replace': s.append('replace %s-%s with %s' % (a.get('from'), a.get('to'), json.dumps(a.get('text', ''))))
        elif a.get('action') == 'retype': s.append('retype %s as %s' % (a.get('var'), a.get('type')))
        elif a.get('action') == 'callee_type': s.append('call %s as %s (%s)' % (a.get('name'), a.get('returns'), a.get('params')))
        else: s.append(json.dumps(a))
    return '; '.join(s)

def piece_after(j, lim):
    """The result's hunks near the piece's lines: what the attempt left (a few lines)."""
    lo, hi = lim[0], lim[1]
    out = []
    for x in j.get('hunks', []):
        if x['lo'] and lo - 3 <= x['lo'] <= hi + 3:
            out += [l for l in x['listing'].rstrip().split('\n') if l[:1] in '~-+']
    return '\n'.join('      ' + l for l in out[:10])

def var_types(text):
    """name -> declared type, from the signature's parameters and the local declarations."""
    sig, (d0, d1), _ = layout(text); L = text.split('\n'); ty = {}
    m = re.search(r'\((.*)\)', ' '.join(sig))
    decls = (m.group(1).split(',') if m else []) + [L[i - 1].strip().rstrip(';') for i in range(d0, d1 + 1)]
    for d in decls:
        d = d.strip(); mm = re.match(r'(.*?[\s*])([A-Za-z_]\w*)$', d)
        if mm: ty[mm.group(2)] = mm.group(1).strip()
    return ty

def call_args(text, name):
    """The argument texts of the first call `name(...)` in the text (top-level commas), or None."""
    m = re.search(r'(?<![\w])%s\s*\(' % re.escape(name), text)
    if not m: return None
    i, depth, cur, args = m.end(), 1, '', []
    while i < len(text) and depth:
        c = text[i]
        if c == '(': depth += 1
        elif c == ')':
            depth -= 1
            if not depth: break
        if c == ',' and depth == 1: args.append(cur); cur = ''
        else: cur += c
        i += 1
    if cur.strip(): args.append(cur)
    return [x.strip() for x in args]

def repair_arity(text, err, ext):
    """A candidate that failed only because a call's argument count disagrees with the callee's declared prototype
    (C2660): the same text with that callee typed from the call -- the argument types from the declarations or casts."""
    m = re.search(r"C2660: '(\w+)': function does not take", err or '')
    if not m: return None, None
    n = m.group(1); args = call_args(text.partition('\n{\n')[2], n)
    if args is None: return None, None
    ty = var_types(text); ps = []
    for x in args:
        c = re.match(r'\(\s*([^()]+?)\s*\)\s*[\w(]', x)
        ps.append(ty.get(x) or (c.group(1) if c else None) or ('float' if re.fullmatch(r'[\d.]+f', x) else '__int64'))
    proto = ext.local.get(n) or ext.by.get(n) or ''
    rm = re.match(r'\s*(.*?)\s*(?:__fastcall|__cdecl)?\s*\b%s\s*\(' % re.escape(n), proto)
    ret = (rm.group(1).replace('__fastcall', '').strip() if rm and rm.group(1) else '') or 'void'
    act = {'action': 'callee_type', 'name': n, 'returns': ret, 'params': ', '.join(ps) or 'void'}
    out, why = apply(text, {'actions': [act]}, (0, 0, 0, -1))
    return (out, act) if out else (None, None)

def regress(j, base):
    """How many original instructions this result gets wrong that the base got right (+ new extra instructions)."""
    from collections import Counter
    nm = len(set(j.get('miss', [])) - set(base.get('miss', [])))
    ne = sum((Counter(j.get('extra', [])) - Counter(base.get('extra', []))).values())
    return nm + ne

def progress(j, base, t_new, t_old):
    """Real progress: more of the original's instructions reproduced; or only fewer extra rebuilt instructions, and
    then without deleting C statements (deleting the code that compiles wrong is not fixing it)."""
    if j['verdict'] in DONE: return True
    if regress(j, base): return False
    mo, mn = set(base.get('miss', [])), set(j.get('miss', []))
    if mn < mo: return True
    if mn == mo and len(j.get('extra', [])) < len(base.get('extra', [])):
        body = lambda t: t.partition('\n{\n')[2]
        return body(t_new).count(';') >= body(t_old).count(';')
    return False

def outcome(j, base, h):
    if j is None: return 'no result'
    if j['verdict'] == 'compile-error': return 'did not compile: ' + j['error'][-200:]
    d = j['edits'] - base['edits']
    if j['verdict'] in DONE: return 'MATCHED'
    r = regress(j, base)
    tail = '; REJECTED: it breaks %d instruction(s) that already matched elsewhere' % r if r else ''
    if d >= 0 and j['edits'] == base['edits']: return 'no change in the total difference (%d)%s' % (j['edits'], tail)
    return 'total difference %d -> %d%s' % (base['edits'], j['edits'], tail)

# ------------------------------------------------------------------------------------------------------------- search
def fix_one(a, ext, va, log):
    text = region_of(a.tree, va)
    ext.load_file(a.tree, va)
    own = next((m.group(1) for l in text.split('\n')[1:] for m in [re.search(r'\b([A-Za-z_]\w*)\s*\(', l)] if m), '')
    base = recomp(a.module, a.tree, va, [text])[0]
    # the start's behaviour: when dc's C already behaves like the original, no accepted change may stop doing so
    b0 = behave(a.module, a.tree, va, text) if a.behave else ('uncheckable', 'not checked')
    guard = b0[0] in ('ok', 'partial')
    print('  start behaves: %s (%s)' % b0, flush=True)
    rec = {'va': '0x%X' % va, 'start': {'verdict': base['verdict'], 'edits': base['edits'], 'hunks': len(base.get('hunks', []))}, 'hunks': []}
    print('0x%X %s: %s, %d edits in %d hunks' % (va, own, base['verdict'], base['edits'], len(base.get('hunks', []))), flush=True)
    skipped = set(); t0 = time.time()
    while base['verdict'] not in DONE and base['verdict'] != 'compile-error':
        hs = [h for h in base.get('hunks', []) if (h['listing'], text.split('\n')[h['lo'] - 1] if h['lo'] else '') not in skipped]
        if not hs: break
        if a.max_hunks and len(rec['hunks']) >= a.max_hunks: break
        h = hs[0]; hkey = (h['listing'], text.split('\n')[h['lo'] - 1] if h['lo'] else '')
        hr = {'lines': [h['lo'], h['hi']], 'edits': h['edits'], 'listing': h['listing'], 'iters': [], 'result': 'gave up'}
        rec['hunks'].append(hr)
        print('  hunk lines %d-%d (%d edits)' % (h['lo'], h['hi'], h['edits']), flush=True)
        history = []; fixed = False
        for it in range(1, a.iters + 1):
            data, lim = prompt_data(text, h, ext, own)
            if a.dry_run:
                print(data); print('--- (dry run: no model)'); return rec
            sugs, raw, msg = ask(a.server, data, history, a.suggest, a.temp)
            cands, notes = [], []
            if not sugs: history.append('- (your answer was not valid JSON in the required shape -- answer with the JSON object only)')
            for s in sugs[:a.suggest]:
                t2, why = apply(text, s, lim)
                if t2 is None or t2 == text: notes.append((s, why or 'changes nothing'))
                else: cands.append((s, t2))
            res = recomp(a.module, a.tree, va, [t for _, t in cands]) if cands else []
            # the tool's own follow-up: a call given more / fewer arguments than its prototype -> retype that callee
            for k in range(len(cands)):
                s, t2 = cands[k]; j = res[k]; acts = list(s.get('actions', [])); fixed_any = False
                for _ in range(4):   # one callee per compile error: repeat while the next call is the problem
                    if not (j and j['verdict'] == 'compile-error'): break
                    t3, act = repair_arity(t2, j['error'], ext)
                    if not t3: break
                    acts.append(act); t2 = t3; fixed_any = True
                    j = recomp(a.module, a.tree, va, [t2])[0]
                if fixed_any:
                    cands.append(({'why': 'tool: retyped the callees to take the arguments the calls pass', 'actions': acts}, t2)); res.append(j)
            ir = {'iter': it, 'prompt': msg, 'raw': raw, 'tries': []}
            for s, why in notes:
                history.append('- %s  => REJECTED: %s' % (describe(s), why)); ir['tries'].append({'sug': s, 'result': 'rejected: ' + why})
            best = None
            for (s, t2), j in zip(cands, res):
                oc = outcome(j, base, h)
                left = piece_after(j, lim) if j and j['verdict'] not in ('compile-error',) + DONE else ''
                history.append('- %s  => %s%s' % (describe(s), oc, ('; the piece then still differs:\n' + left) if left else ''))
                ir['tries'].append({'sug': s, 'verdict': j and j['verdict'], 'edits': j and j['edits'], 'result': oc})
                # kept only when nothing that already matched gets worse
            hr['iters'].append(ir)
            # the best real progress that still behaves like the original (checked only when it would be kept)
            ok = sorted([(j['edits'], k) for k, ((s, t2), j) in enumerate(zip(cands, res)) if j and j['verdict'] != 'compile-error' and progress(j, base, t2, text)])
            for _, k in ok[:3]:
                (s, t2), j = cands[k], res[k]
                if guard and j['verdict'] not in DONE:
                    bv, bw = behave(a.module, a.tree, va, t2)
                    if bv not in ('ok', 'partial'):
                        history.append('- %s  => REJECTED: it no longer behaves like the original (%s)' % (describe(s), bw[:160]))
                        ir['tries'].append({'sug': s, 'result': 'rejected: behaves differently: ' + bw[:200]}); continue
                best = (t2, j, s); break
            comp = [j for j in res if j and j['verdict'] != 'compile-error']
            bdesc = '%s/%d' % (best[1]['verdict'], best[1]['edits']) if best else \
                ('no progress (%d of %d compiled, best %d)' % (len(comp), len(res), min(j['edits'] for j in comp)) if comp else 'none compiled')
            print('    iter %d: %d suggestions, %d rejected, best %s (base %d)' % (it, len(sugs), len(notes), bdesc, base['edits']), flush=True)
            if best and (best[1]['verdict'] in DONE or best[1]['edits'] <= base['edits'] - h['edits']):
                text, base = best[0], best[1]; fixed = True
                hr['result'] = 'fixed'; hr['by'] = best[2]; break
            if best and best[1]['edits'] < base['edits']:   # better overall: keep it, the piece is re-cut from the new diff
                text, base = best[0], best[1]
                nh = [x for x in base.get('hunks', []) if x['lo'] and lim[0] - 2 <= x['lo'] <= lim[1] + 2]
                if not nh: fixed = True; hr['result'] = 'fixed'; hr['by'] = best[2]; break
                h = nh[0]; history.append('(kept the last best attempt: the piece now looks like this)\n' + h['listing'])
        if not fixed: skipped.add(hkey)
        print('  -> %s; function now %s, %d edits' % (hr['result'], base['verdict'], base['edits']), flush=True)
    rec['best'] = {'verdict': base['verdict'], 'edits': base['edits']}; rec['seconds'] = round(time.time() - t0)
    os.makedirs(a.out_dir, exist_ok=True)
    open(os.path.join(a.out_dir, '%X.c' % va), 'w', encoding='latin1', errors='replace').write(text)
    json.dump(rec, open(os.path.join(a.out_dir, '%X.json' % va), 'w'), indent=1)
    log.write(json.dumps({'va': rec['va'], 'start': rec['start'], 'best': rec['best']}) + '\n'); log.flush()
    print('0x%X: %s/%d -> %s/%d in %ds' % (va, rec['start']['verdict'], rec['start']['edits'], base['verdict'], base['edits'], rec['seconds']), flush=True)
    return rec

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--module', required=True); ap.add_argument('--tree', required=True); ap.add_argument('vas', nargs='+')
    ap.add_argument('--iters', type=int, default=10); ap.add_argument('--suggest', type=int, default=4)
    ap.add_argument('--temp', type=float, default=0.7); ap.add_argument('--server', default='http://127.0.0.1:8090')
    ap.add_argument('--out-dir'); ap.add_argument('--dry-run', action='store_true')
    ap.add_argument('--max-hunks', type=int, default=0, help='stop after this many pieces (0 = all)')
    ap.add_argument('--no-behave', dest='behave', action='store_false', help='skip the behaviour check (bytes only)')
    a = ap.parse_args()
    a.tree = os.path.abspath(os.path.expanduser(a.tree)); a.out_dir = a.out_dir or os.path.join(a.tree, 'localfix')
    ext = Externs(a.tree)
    os.makedirs(a.out_dir, exist_ok=True)
    with open(os.path.join(a.out_dir, 'summary.jsonl'), 'a') as log:
        try:
            for v in a.vas: fix_one(a, ext, int(v, 0), log)
        finally:
            if a.server.startswith('dir:'): open(os.path.join(a.server[4:], 'DONE'), 'w').close()

if __name__ == '__main__':
    main()
