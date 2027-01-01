#!/usr/bin/env python3
"""Edits when the decompiler's output changes (src/emit/EmitWrite.cpp): merged where they can be; a conflicting one by a person is
kept and listed as stale, one by auto-fix gives way. And auto-fix taking back its own results that behave differently."""
import hashlib, json, os, re, shutil, subprocess, sys, tempfile
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); B = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else R + '/build/reverseme'
M = 'tpl_fixture.dll'; D = ['--dll', R + '/tests/templ/fixture/' + M]
read = lambda p: open(p, encoding='latin1', newline='').read()
def write(p, s):
    os.makedirs(os.path.dirname(p), exist_ok=True); open(p, 'w', encoding='latin1', newline='').write(s)
def region_of(d, va):
    for m in (json.loads(l) for l in open(d + '/manifest.jsonl')):
        if int(m['va'], 16) == va: text = read(d + '/' + m['file']); break
    a = text.index('/* RM:fn 0x%X */' % va); b = text.find('\n/* RM:fn ', a + 1)
    return re.split(r'\n/\* 0x[0-9A-F]+  \[', text[a:b if b > 0 else None])[0].rstrip() + '\n'
def definition(text):
    ls = text.split('\n'); i = 0
    while re.match(r'/\* .*\*/$|RM_PROBE\(|RM_EHA$|RM_GS\(|RM_GS_STRICT_ON$', ls[i]): i += 1
    return '\n'.join(ls[i:ls.index('RM_GS_STRICT_OFF') if 'RM_GS_STRICT_OFF' in ls else None])
with tempfile.TemporaryDirectory(dir=os.path.expanduser('~/.cache') if os.path.isdir(os.path.expanduser('~/.cache')) else None) as t:
    os.environ.update(REVERSEME_CACHE_DIR=t + '/cache', REVERSEME_ANNOT_DIR=t + '/annot', REVERSEME_QUIET_NAMES='1'); d = t + '/p'
    def run(*a):
        r = subprocess.run([B, *a], capture_output=True, text=True, errors='replace'); assert r.returncode == 0, (a, r.stdout[-800:], r.stderr[-800:]); return r.stdout + r.stderr
    emit = lambda: run('emit', M, '--out', d, '--target', 'msvc', '--bytes', 'none', *D)
    run('decompile-all', M, '--out', d, *D); emit()
    base = int(json.load(open(d + '/meta.json'))['base'], 16); found = []
    for m in (json.loads(l) for l in open(d + '/manifest.jsonl')):
        va = int(m['va'], 16) if isinstance(m['va'], str) else m['va']
        try: gen = definition(region_of(d, va)).strip() + '\n'
        except (ValueError, UnboundLocalError): continue
        ls = gen.split('\n'); body = [i for i, l in enumerate(ls) if re.match(r'  \S.*;$', l) and not re.match(r'  [\w ]+\**\w+(\[\d+\])?;$', l)]
        if len(body) >= 6: found.append((va, ls, body))
        if len(found) == 4: break
    assert len(found) == 4, len(found)
    line = lambda ls, i, s: '\n'.join(ls[:i] + [s] + ls[i + 1:])
    e = lambda va: d + '/edits/%08X' % (va - base)
    was = '  old_output();'; mine = '  my_version();'
    def edit(k, same, auto):
        va, ls, body = found[k]; first, last = body[0], body[-1]
        b = line(ls, first, was); ed = line(b.split('\n'), first if same else last, mine)
        write(e(va) + '.base.c', b); write(e(va) + '.c', ed)
        if auto: write(d + '/autovar-quick/%X.c' % va, ed)
        return va, ls
    clean, conflict, auto, autoclean = edit(0, False, False), edit(1, True, False), edit(2, True, True), edit(3, False, True)
    # the source as the earlier output had it, with the edits in: no hand edit made since
    log = emit(); now = lambda va: region_of(d, va)
    for va, ls in (clean, autoclean):
        assert mine in now(va) and was not in now(va), now(va); assert read(e(va) + '.base.c').strip() == '\n'.join(ls).strip()
    va, ls = conflict; assert mine in now(va) and 'STALE' in now(va), now(va)
    assert read(d + '/edits/stale.txt').split() == ['%08X' % (va - base)]
    va, ls = auto; assert mine not in now(va) and '\n'.join(ls).strip() in now(va), now(va)
    assert not os.path.exists(e(va) + '.c') and mine in read(e(va) + '.old.c')
    # results that behave differently: auto-fix takes its own back (also after a merge), never a person's
    os.makedirs(d + '/build/tree', exist_ok=True); shutil.copy(d + '/externs.h', d + '/build/tree/externs.h')
    def autofix(rows, *a):
        json.dump(rows, open(t + '/rows.json', 'w')); return run('autofix', M, d, '--rows', t + '/rows.json', '--list', *a, *D)
    def undo(verdict): return 'earlier results' in autofix([{'va': v, 'behave': verdict} for v in (clean[0], autoclean[0])], '--quick')
    assert not undo('ok')
    # not shown to be right: taken back only when a search changed more than how the C is optimised
    def steps(*f): write(d + '/autovar-quick/%X.json' % autoclean[0], json.dumps({'steps': [{'family': x} for x in f]}))
    steps('flags', 'scope'); assert not undo('partial')
    steps('flags', 'local'); assert undo('uncheckable')
    assert mine not in now(autoclean[0]) and '\n'.join(autoclean[1]).strip() in now(autoclean[0]); assert mine in now(clean[0])
    assert os.path.exists(e(autoclean[0]) + '.old.c') and not os.path.exists(e(autoclean[0]) + '.c')
    assert not undo('differs')   # nothing of its own is left: the person's edit stays
    assert mine in now(clean[0])
    # what a run has finished: a review search and a quick one do not stand in for each other, unless the function is byte-exact; a
    # function whose C changed since is searched again; a half written last line is dropped
    vas = [f[0] for f in found]; context = '3|%s|%s' % (os.environ.get('RM_MSVC_VER', ''), '\n'.join(l for l in open(d + '/Makefile').read().split('\n') if re.match(r'(?:MSVC_VER|MSVC_CL_BUILD|CFLAGS) \?=|obj/src/.*FILE_', l)))
    key = lambda va: hashlib.sha1((context + '\0' + now(va).strip()).encode('latin1')).hexdigest()[:16]
    row = lambda va, v, **k: json.dumps(dict({'va': '0x%X' % va, 'start': {'verdict': 'differs'}, 'best': {'verdict': v}, 'key': key(va)}, **k)) + '\n'
    done = row(vas[0], 'differs') + row(vas[1], 'differs', review=True) + row(vas[2], 'exact', review=True) + row(vas[3], 'differs', key='other')
    rows = [{'va': v, 'ni_orig': 9, 'behave': 'uncheckable'} for v in vas]; left = lambda *a: {int(x, 16) for x in re.findall(r'^0x[0-9A-F]+$', autofix(rows, '--resume', *a), re.M)}
    write(d + '/autovar-quick/summary.jsonl', done + '{"va": "0x18'); assert left('--quick') == {vas[1], vas[3]}, left('--quick')
    assert read(d + '/autovar-quick/summary.jsonl') == done; assert left('--review') == {vas[0], vas[3]}
print('ok    edits: merged, kept or replaced as they should be; only wrong auto-fix results are undone')
