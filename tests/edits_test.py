#!/usr/bin/env python3
"""Edits when the decompiler's output changes (src/emit/EmitWrite.cpp): merged where they can be; a conflicting one by a person is
kept and listed as stale, one by auto-fix gives way. And auto-fix taking back its own results that behave differently."""
import json, os, re, subprocess, sys, tempfile
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); B = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else R + '/build/reverseme'
sys.path[:0] = [R + '/tools/edit_model', R + '/tools/permute']
import autovar
M = 'tpl_fixture.dll'; D = ['--dll', R + '/tests/templ/fixture/' + M]
read = lambda p: open(p, encoding='latin1', newline='').read()
def write(p, s):
    os.makedirs(os.path.dirname(p), exist_ok=True); open(p, 'w', encoding='latin1', newline='').write(s)
with tempfile.TemporaryDirectory(dir=os.path.expanduser('~/.cache') if os.path.isdir(os.path.expanduser('~/.cache')) else None) as t:
    os.environ.update(REVERSEME_CACHE_DIR=t + '/cache', REVERSEME_ANNOT_DIR=t + '/annot', REVERSEME_QUIET_NAMES='1'); d = t + '/p'
    def run(*a):
        r = subprocess.run([B, *a], capture_output=True, text=True, errors='replace'); assert r.returncode == 0, (a, r.stdout[-800:], r.stderr[-800:]); return r.stdout + r.stderr
    emit = lambda: run('emit', M, '--out', d, '--target', 'msvc', '--bytes', 'none', *D)
    run('decompile-all', M, '--out', d, *D); emit()
    base = int(json.load(open(d + '/meta.json'))['base'], 16); found = []
    for m in (json.loads(l) for l in open(d + '/manifest.jsonl')):
        va = int(m['va'], 16) if isinstance(m['va'], str) else m['va']
        try: gen = autovar.split_region(autovar.lf.region_of(d, va))[1].strip() + '\n'
        except BaseException: continue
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
    log = emit(); now = lambda va: autovar.lf.region_of(d, va)
    for va, ls in (clean, autoclean):
        assert mine in now(va) and was not in now(va), now(va); assert read(e(va) + '.base.c').strip() == '\n'.join(ls).strip()
    va, ls = conflict; assert mine in now(va) and 'STALE' in now(va), now(va)
    assert read(d + '/edits/stale.txt').split() == ['%08X' % (va - base)]
    va, ls = auto; assert mine not in now(va) and '\n'.join(ls).strip() in now(va), now(va)
    assert not os.path.exists(e(va) + '.c') and mine in read(e(va) + '.old.c')
    # results that behave differently: auto-fix takes its own back (also after a merge), never a person's
    class A: tree = d
    rows = [{'va': v, 'behave': 'differs'} for v in (clean[0], autoclean[0])]
    assert autovar.undo_wrong(A, [dict(r, behave='ok') for r in rows]) == set()
    # not shown to be right: taken back only when a search changed more than how the C is optimised
    def steps(*f):
        os.makedirs(os.path.join(A.tree, 'autovar-quick'), exist_ok=True)
        json.dump({'steps': [{'family': x} for x in f]}, open(os.path.join(A.tree, 'autovar-quick', '%X.json' % autoclean[0]), 'w'))
    steps('flags', 'scope'); assert not autovar.unproven(A, autoclean[0]); assert autovar.undo_wrong(A, [dict(r, behave='partial') for r in rows]) == set()
    steps('flags', 'local'); assert autovar.unproven(A, autoclean[0])
    assert autovar.undo_wrong(A, [dict(r, behave='uncheckable') for r in rows]) == {autoclean[0]}
    assert mine not in now(autoclean[0]) and '\n'.join(autoclean[1]).strip() in now(autoclean[0]); assert mine in now(clean[0])
    assert os.path.exists(e(autoclean[0]) + '.old.c') and not os.path.exists(e(autoclean[0]) + '.c')
# a review search and a quick one do not stand in for each other, unless the function is byte-exact
with tempfile.TemporaryDirectory() as t:
    s = t + '/s.jsonl'; row = lambda va, v, **k: json.dumps(dict({'va': '0x%X' % va, 'start': {'verdict': 'differs'}, 'best': {'verdict': v}, 'key': 'k'}, **k)) + '\n'
    write(s, row(1, 'differs') + row(2, 'differs', review=True) + row(3, 'exact', review=True)); key = lambda va: 'k'
    assert autovar.completed_addresses(s, key) == {1, 3}; assert autovar.completed_addresses(s, key, True) == {2, 3}
print('ok    edits: merged, kept or replaced as they should be; only wrong auto-fix results are undone')
