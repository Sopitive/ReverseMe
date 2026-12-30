"""region -- one function's C in an emit tree (standard library only: the auto fix runs without the permuter's parser)."""
import json, os, re

FN_COMMENT = re.compile(r'^/\* 0x[0-9A-Fa-f]+[ \t]')

VA_KEY = re.compile(r'"va":\s*"0x([0-9A-Fa-f]+)"')
_FILES = {}   # manifest path -> (its size and time, va -> source file): a batch asks for thousands of functions of one tree

def source_file_of(man, va):
    st = os.stat(man); stamp = (st.st_size, st.st_mtime_ns)
    if _FILES.get(man, (None,))[0] != stamp:
        files = {}
        with open(man) as f:
            for l in f:
                m = VA_KEY.search(l)
                if m: files.setdefault(int(m.group(1), 16), json.loads(l)['file'])
        _FILES[man] = (stamp, files)
    return _FILES[man][1].get(va)

def region_of(emit, va):
    man = os.path.join(emit, 'manifest.jsonl')
    src = source_file_of(man, va)
    if not src: raise SystemExit('0x%X not in %s' % (va, man))
    lines = open(os.path.join(emit, src), encoding='latin1').read().split('\n')
    # The region starts at the function's `/* RM:fn 0x<VA> */` marker. Trees emitted before that marker existed only have
    # the block header `/* 0x<VA>  [how] */`; start there instead (recomp1 does the same).
    mark = '/* RM:fn 0x%X */' % va
    have_mark = mark in lines
    def header_va(l):
        return int(l[3:].split()[0], 16) if FN_COMMENT.match(l) else None
    def is_start(l):
        return l == mark if have_mark else header_va(l) == va
    out, on = [], False
    for l in lines:
        if not on:
            if is_start(l): on = True
            else: continue
        elif not is_start(l) and ((FN_COMMENT.match(l) and (have_mark or header_va(l) != va)) or l.startswith('/* RM:fn ')): break
        out.append(l)
    if not out: raise SystemExit('no region for 0x%X in %s' % (va, src))
    return '\n'.join(out).rstrip() + '\n'
