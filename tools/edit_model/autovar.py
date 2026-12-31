#!/usr/bin/env python3
"""autovar -- no-model variant search for functions that rebuild close to, but not exactly, the original.

For each function: recompile dc's C (recomp1 --lines), take the first piece (hunk) of the aligned diff that is still
wrong, generate every known variant of the C lines that produced it, compile them all in batches, keep the best one
that makes real progress (the same rules as localfix: more of the original's instructions reproduced, nothing that
matched gets worse, still behaves like the original), and repeat -- singles first, then pairs of the variants that
compiled without harm -- until the function matches or every combination for every piece has been tried.

Variant families (each a text -> text transform):
  args     an argument the original passes and the C does not (sized delete), or the other way round
  ret      this function's return type (every integer width / sign; byte returns also drop dc's `x & ~0xFF | c`)
  local    a local's or parameter's integer type
  callee   a called function's parameter type (applied to every call of it here)
  icall    a parameter type inside an indirect call's function-pointer cast
  cast     a call argument wrapped in an integer cast
  rule     idiom rewrites: unfolded range checks, swapped compare operands, split wide constant stores, `!= 0` forms
  store    compiler barriers and speed optimization for groups of constant stores
  simd     compiler barriers after vector loads and shared vector-store addresses
  bool     return a condition directly instead of materializing a temporary
  bitcast  load floating-point values directly from memory or a stack argument
  fp-varargs restore Win64 floating-point variadic register pairs
  tail-scope end an out-parameter temporary before a tail call
  fence    restore a stack-based store fence
  flags    compile the function for speed (/O2) when the module's flags are for size, and the other way round
  compare  vary the load order of a comparison between two pointer parameters

  autovar.py --module reach_tag_test.exe --tree <emit dir> 0x140A75880 ...
  autovar.py --module reach_tag_test.exe --tree <emit dir> --rows rows.json --max-insns 200 -j 6
"""
import argparse, glob, hashlib, itertools, json, os, re, subprocess, sys, time
from concurrent.futures import ProcessPoolExecutor, as_completed

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import localfix as lf

INT_TYPES = ['char', 'unsigned __int8', '__int16', 'unsigned __int16', 'int', 'unsigned int', '__int64', 'unsigned __int64']
INTISH = re.compile(r'^(?:(?:unsigned|signed)\s+)?(?:char|short|int|long|long long|__int8|__int16|__int32|__int64)$|^_(?:BYTE|WORD|DWORD|QWORD|BOOL\d)$')
BATCH = 48
ENGINE = 3   # raised when the search learns something new: --resume then tries again what an older search gave up on
# edits that cannot change what the C does (how it is optimised, where a scope ends): the only ones a function gets whose behaviour
# could not be shown to be the original's. `local v4 as char` cut a vtable pointer to a byte in one the check could not run
HARMLESS = {'flags', 'scope', 'fence'}
BEHAVES = {'differs': 0, 'uncheckable': 1, 'partial': 2, 'ok': 3}

# ------------------------------------------------------------------------------------------------------- generators
def sig_index(L):
    b = next((i for i, l in enumerate(L) if l == '{'), None)
    return None if b is None else b - 1

def gen_ret(text, own):
    L = text.split('\n'); si = sig_index(L)
    if si is None: return
    m = re.match(r'(.*?)(\s+(?:__fastcall|__cdecl|__stdcall)?\s*%s\s*\()' % re.escape(own), L[si]) if own else None
    if not m: return
    pre = m.group(1); keep = ''
    mm = re.match(r'((?:RM_\w+\s+|extern "C"\s+)*)(.*)$', pre)   # RM_NOGS / RM_GS(...) markers stay in front
    keep, cur = mm.group(1), mm.group(2).strip()
    if cur == 'void' or cur.endswith('*') or cur in ('float', 'double'): return
    for t in INT_TYPES:
        if t == cur: continue
        def f(x, t=t):
            L2 = x.split('\n'); L2[si] = keep + t + L2[si][len(pre):]
            y = '\n'.join(L2)
            if t in ('char', 'unsigned __int8'):   # dc's "only the low byte is set" returns become plain values
                y = re.sub(r'return\s+[^;]*?&\s*0x[Ff]+00(?:u?i64|ULL|LL|u|U)?\s*\|\s*([^;]+);', r'return \1;', y)
                y = re.sub(r'return\s+[^;]*?&\s*0x[Ff]+00(?:u?i64|ULL|LL|u|U)?\s*;', 'return 0;', y)
            return y
        yield ('ret', 'return %s' % t), f

def decl_types(text):
    """name -> (line index, type, kind) for simple integer locals and parameters."""
    L = text.split('\n'); si = sig_index(L); out = {}
    if si is None: return out
    m = re.search(r'\((.*)\)', L[si])
    if m:
        for p in m.group(1).split(','):
            mm = re.match(r'\s*(.*?)\s*\b([A-Za-z_]\w*)\s*$', p)
            if mm and INTISH.match(mm.group(1)): out[mm.group(2)] = (si, mm.group(1), 'param')
    for i in range(si + 2, len(L)):
        if not L[i].strip(): break                     # (the declarations end at the first blank line)
        mm = re.match(r'\s+([A-Za-z_][\w ]*?)\s+([A-Za-z_]\w*);\s*$', L[i])
        if not mm: continue                            # (a pointer / array / aligned local: not an integer)
        if INTISH.match(mm.group(1)): out[mm.group(2)] = (i, mm.group(1), 'local')
    return out

def gen_local(text, win):
    used = set(re.findall(r'\b[A-Za-z_]\w*\b', win))
    for n, (i, cur, kind) in decl_types(text).items():
        if n not in used: continue
        for t in INT_TYPES:
            if t == cur: continue
            def f(x, i=i, n=n, cur=cur, t=t, kind=kind):
                L = x.split('\n')
                if kind == 'local': L[i] = re.sub(r'^(\s+)%s(\s+)%s;' % (re.escape(cur), n), r'\g<1>%s\g<2>%s;' % (t, n), L[i])
                else: L[i] = re.sub(r'(?<=[(,])(\s*)%s(\s+)%s\b' % (re.escape(cur), n), r'\g<1>%s\g<2>%s' % (t, n), L[i])
                return '\n'.join(L)
            yield ('local', '%s %s as %s' % (kind, n, t)), f

def proto_parts(p):
    m = re.match(r'\s*(.*?)\s*(?:__fastcall|__cdecl|__stdcall)?\s*\b([A-Za-z_]\w*)\s*\((.*)\)\s*;', re.sub(r'/\*.*?\*/', '', p))
    if not m: return None
    ret = m.group(1).replace('__fastcall', '').strip() or 'void'
    ps = [] if m.group(3).strip() in ('', 'void') else [re.sub(r'\s*\b[A-Za-z_]\w*\s*$', '', x.strip()) or x.strip() for x in m.group(3).split(',')]
    return ret, ps

def gen_callee(text, win, ext, own):
    for p in ext.protos(win, own):
        pp = proto_parts(p); m = re.search(r'\b([A-Za-z_]\w*)\s*\(', re.sub(r'/\*.*?\*/', '', p).split('(')[0] + '(')
        if not pp or not m: continue
        ret, ps = pp; n = m.group(1)
        if '...' in ps: continue
        for k, cur in enumerate(ps):
            if not INTISH.match(cur): continue
            for t in INT_TYPES:
                if t == cur: continue
                ps2 = list(ps); ps2[k] = t
                act = {'action': 'callee_type', 'name': n, 'returns': ret, 'params': ', '.join(ps2)}
                def f(x, act=act):
                    y, _ = lf.apply(x, {'actions': [act]}, (0, 0, 0, -1)); return y
                yield ('callee', '%s param %d as %s' % (n, k + 1, t)), f

ARG_TOKEN = re.compile(r'''/\*.*?\*/|//.*|"(?:(?:\\.)|[^"\\])*"|'(?:(?:\\.)|[^'\\])*'|[()[\]{},]''')


def split_args(s, start):
    """Return the arguments and closing offset of a single-line parenthesized list."""
    if start >= len(s) or s[start] != '(':
        return None, None
    closers = [')']
    opens = {'(': ')', '[': ']', '{': '}'}
    args = []
    pos = start + 1
    for match in ARG_TOKEN.finditer(s, pos):
        token = match[0]
        if token in opens:
            closers.append(opens[token])
        elif token in (')', ']', '}'):
            if token != closers.pop():
                return None, None
            if not closers:
                args.append(s[pos:match.start()])
                return args, match.start()
        elif token == ',' and len(closers) == 1:
            args.append(s[pos:match.start()])
            pos = match.end()
    return None, None

def bitcast_load_spans(line):
    """Find integer loads passed directly to the floating-point bitcast macros."""
    widths = {'FLOAT': ('DWORD', 'float'), 'DOUBLE': ('QWORD', 'double')}
    for cast in re.finditer(r'\bCOERCE_(FLOAT|DOUBLE)\(', line):
        args, end = split_args(line, cast.end() - 1)
        if not args or len(args) != 1:
            continue
        width, ty = widths[cast[1]]
        load = re.fullmatch(r'\*\(_' + width + r' \*\)(.+)', args[0].strip())
        if not load:
            continue
        addr = load[1].strip()
        if addr.startswith('('):
            _, addr_end = split_args(addr, 0)
            if addr_end != len(addr) - 1:
                continue
        elif not re.fullmatch(r'\w+', addr):
            continue
        yield cast.start(), end + 1, f'*({ty} *){addr}'


def gen_line_rules(text, lo, hi):
    L = text.split('\n')
    for li in range(lo, hi + 1):
        if li < 1 or li > len(L): continue
        line = L[li - 1]
        def at(new, li=li):
            def f(x):
                L2 = x.split('\n'); L2[li - 1] = new; return '\n'.join(L2)
            return f
        for start, end, replacement in bitcast_load_spans(line):
            yield ('bitcast', 'L%d load float directly' % li), at(line[:start] + replacement + line[end:])
        # indirect-call pointer casts: vary each integer parameter type
        for m in re.finditer(r'\(__fastcall \*\*?\)\(([^()]*)\)', line):
            ps = [x.strip() for x in m.group(1).split(',')]
            for k, cur in enumerate(ps):
                if not INTISH.match(cur): continue
                for t in INT_TYPES:
                    if t == cur: continue
                    ps2 = list(ps); ps2[k] = t
                    yield ('icall', 'L%d icall param %d as %s' % (li, k + 1, t)), at(line[:m.start(1)] + ', '.join(ps2) + line[m.end(1):])
        # call arguments: wrap each in an integer cast
        for m in re.finditer(r'\b([A-Za-z_]\w*)\s*(?=\()', line):
            if m.group(1) in ('if', 'while', 'for', 'switch', 'return', 'sizeof'): continue
            args, end = split_args(line, m.end())
            if not args: continue
            pos = m.end() + 1
            for k, a in enumerate(args):
                s = a.strip()
                if s and not re.match(r'\(\s*_?[A-Za-z_][\w ]*\*', s):   # pointers are not cast
                    for t in INT_TYPES:
                        off = pos + a.index(s)
                        yield ('cast', 'L%d %s arg %d as (%s)' % (li, m.group(1), k + 1, t)), at(line[:off] + '(%s)(%s)' % (t, s) + line[off + len(s):])
                pos += len(a) + 1
        # (unsigned)(x + c1) > c2  ->  x > c2-c1 || x < -c1   (MSVC folds the two-sided check into one unsigned compare)
        N = r'(0x[0-9A-Fa-f]+|\d+)'
        for m in re.finditer(r'\(unsigned (?:int|__int64)\)\((\w+) ([+-]) ' + N + r'\) (>|<=|>=|<) ' + N, line):
            x, sg, c1, op, c2 = m.group(1), m.group(2), int(m.group(3), 0), m.group(4), int(m.group(5), 0)
            c1 = c1 if sg == '+' else -c1            # (unsigned)(x + c1) op c2: x in [-c1, c2 - c1] is the "inside" range
            if op in ('>=', '<'): c2 -= 1; op = '>' if op == '>=' else '<='
            lo_, hi_ = -c1, c2 - c1
            new = '%s > %d || %s < %d' % (x, hi_, x, lo_) if op == '>' else '%s >= %d && %s <= %d' % (x, lo_, x, hi_)
            yield ('rule', 'L%d unfold range check' % li), at(line[:m.start()] + '(' + new + ')' + line[m.end():])
        # swapped compare operands
        for m in re.finditer(r'(?<![\w.>)\]])([A-Za-z_]\w*|\d+|0x[0-9A-Fa-f]+) (==|!=) ([A-Za-z_]\w*|\d+|0x[0-9A-Fa-f]+)(?![\w(\[])', line):
            yield ('rule', 'L%d swap %s' % (li, m.group(0))), at(line[:m.start()] + '%s %s %s' % (m.group(3), m.group(2), m.group(1)) + line[m.end():])
        # `x != 0` -> `x`,  `x == 0` -> `!x` and back
        for m in re.finditer(r'\(\s*([^()]+?)\s*\)\s*!= 0\b', line):
            yield ('rule', 'L%d drop != 0' % li), at(line[:m.start()] + '(' + m.group(1) + ')' + line[m.end():])

CONSTANT_STORE = re.compile(
    r'(?P<indent> *)\*\(_(?P<width>BYTE|WORD|DWORD|QWORD) \*\)'
    r'(?:\((?P<base>\w+) \+ (?P<offset>0x[0-9A-Fa-f]+|[0-9]+)\)|(?P<direct>\w+))'
    r' = (?P<value>-?(?:0x[0-9A-Fa-f]+|[0-9]+)); *'
)
STORE_WIDTH = {'BYTE': 1, 'WORD': 2, 'DWORD': 4, 'QWORD': 8}


def replace_lines(start, original, replacement):
    """Apply a line edit only while the source it was generated for still matches."""
    def apply(candidate):
        lines = candidate.split('\n')
        end = start + len(original)
        if lines[start:end] != original:
            return candidate
        lines[start:end] = replacement
        return '\n'.join(lines)
    return apply


def gen_store_shapes(text, lo, hi):
    """Try an intrinsic zero fill or split a constant into two half-width stores."""
    lines = text.split('\n')
    for i in range(max(0, lo - 1), min(len(lines), hi)):
        original = lines[i]
        store = CONSTANT_STORE.fullmatch(original)
        if not store:
            continue
        offset = store['offset']
        address = store['direct'] if offset is None else f"({store['base']} + {offset})"
        literal = store['value']
        value = int(literal, 16 if literal.lstrip('-').startswith('0x') else 10)
        width = STORE_WIDTH[store['width']]
        indent = store['indent']

        if value == 0:
            fill = f'{indent}memset((void *)({address}), 0, {width});'
            yield ('store', f'L{i + 1} zero store as memset'), replace_lines(i, [original], [fill])

        half_type = {'WORD': '_BYTE', 'DWORD': '_WORD', 'QWORD': '_DWORD'}.get(store['width'])
        if half_type is None:
            continue
        half_bytes = width // 2
        half_mask = (1 << (half_bytes * 8)) - 1
        low = f'*({half_type} *)({address}) = 0x{value & half_mask:X};'
        high = f'*({half_type} *)((char *)({address}) + {half_bytes}) = 0x{(value >> (half_bytes * 8)) & half_mask:X};'
        yield ('store', f'L{i + 1} split store lo,hi'), replace_lines(i, [original], [f'{indent}{{ {low} {high} }}'])
        yield ('store', f'L{i + 1} split store hi,lo'), replace_lines(i, [original], [f'{indent}{{ {high} {low} }}'])


def disjoint_stores(stores):
    if not all(stores):
        return False
    if len({(store['indent'], store['base'] or store['direct']) for store in stores}) != 1:
        return False
    spans = []
    for store in stores:
        offset = store['offset'] or '0'
        start = int(offset, 16 if offset.startswith('0x') else 10)
        spans.append((start, start + STORE_WIDTH[store['width']]))
    spans.sort()
    return all(end <= start for (_, end), (start, _) in zip(spans, spans[1:]))


def gen_store_order(text, lo, hi):
    """Try keeping disjoint stores in source order during MSVC scheduling."""
    lines = text.split('\n')
    stores = [CONSTANT_STORE.fullmatch(line) for line in lines]
    for i in range(max(1, lo - 2), min(len(lines) - 1, hi + 1)):
        group = stores[i - 1:i + 2]
        if not disjoint_stores(group):
            continue
        before, middle, after = group
        if middle['width'] != 'BYTE' or 'BYTE' in (before['width'], after['width']):
            continue
        bracketed = middle['indent'] + '_ReadWriteBarrier(); ' + lines[i].strip() + ' _ReadWriteBarrier();'
        yield ('store', 'L%d bracket byte store with compiler barriers' % (i + 1)), replace_lines(
            i - 1, lines[i - 1:i + 2], [lines[i - 1], bracketed, lines[i + 1]])

    for i in range(max(0, lo - 2), min(len(lines) - 1, hi)):
        if disjoint_stores(stores[i:i + 2]):
            yield ('store', 'L%d keep neighboring stores ordered' % (i + 1)), replace_lines(
                i, lines[i:i + 2], [lines[i].rstrip() + ' _ReadWriteBarrier();', lines[i + 1]])


VECTOR_LOAD = re.compile(r'( +)(\w+) = _mm_loadu_ps\(\(const float \*\)(\w+)\);')
VECTOR_STORE = re.compile(
    r'( +)_mm_storeu_ps\(\(float \*\)(\((\w+) \+ (0x[0-9A-Fa-f]+)\)), '
    r'_mm_loadu_ps\(\(const float \*\)(?:\w+|\(\w+ \+ 0x[0-9A-Fa-f]+\))\)\);')


def gen_simd(text, lo, hi):
    lines = text.split('\n')
    si = sig_index(lines)
    if si is None:
        return
    for i in range(max(0, lo - 3), min(len(lines) - 2, hi)):
        load = VECTOR_LOAD.fullmatch(lines[i])
        if load:
            indent, var, buffer = load.groups()
            aligned = re.search(r'^ +__RM_ALIGN_16 \w+ %s\[\d+\];$' % re.escape(buffer), text, re.M)
            scalar = re.fullmatch(r'\*\w+ = -?(?:0x[\dA-Fa-f]+|\d+);', lines[i + 1][len(indent):])
            vector = re.fullmatch(r'_mm_storeu_si128\(.*?, _mm_castps_si128\(%s\)\);' % re.escape(var),
                                  lines[i + 2][len(indent):])
            if aligned and scalar and vector and all(line.startswith(indent) for line in lines[i + 1:i + 3]):
                original = lines[i:i + 3]
                yield ('simd', 'L%d separate aligned-buffer load from output stores' % (i + 1)), replace_lines(
                    i, original, [original[0] + ' _ReadWriteBarrier();', *original[1:]])

        first, second = map(VECTOR_STORE.fullmatch, lines[i:i + 2])
        if not first or not second or first.group(1, 3) != second.group(1, 3):
            continue
        indent, address, base, offset = first.groups()
        if int(second[4], 16) - int(offset, 16) != 16:
            continue
        if not re.search(r'\b_UNKNOWN \*\s*%s\b' % re.escape(base), lines[si]):
            continue
        call = re.escape(indent) + r'\w+\(\(_QWORD \*\)\(' + re.escape(base) + r'\), '
        call += r'\(_UNKNOWN \*\)' + re.escape(address) + r'\);'
        if not re.fullmatch(call, lines[i + 2]):
            continue
        name = 'rm_store_dst_%d' % (i + 1)
        if re.search(r'\b%s\b' % name, text):
            continue
        original = lines[i:i + 3]
        replacement = [
            indent + '_UNKNOWN *%s = %s; ' % (name, address) + original[0].strip().replace(address, name, 1),
            original[1].replace(second[2], '(%s + 0x10)' % name, 1),
            original[2].replace(address, name),
        ]
        yield ('simd', 'L%d share vector-store destination with following call' % (i + 1)), replace_lines(
            i, original, replacement)


def units(L, lo, hi):
    """Statement units in lines lo..hi (1-based): (first, last) -- one statement line, or `if (..)` + its unbraced body."""
    out, i = [], lo
    while i <= hi and i <= len(L):
        s = L[i - 1].strip()
        if not s or s in ('{', '}') or s.startswith(('//', '/*', 'else', 'do', 'while', 'for', 'switch', 'case', 'default')):
            i += 1; continue
        if re.match(r'if\s*\(', s) and not s.endswith(';'):
            if i + 1 <= len(L) and L[i].strip().endswith(';') and L[i].strip() != '{' and not L[i].strip().startswith('if'):
                if not (i + 2 <= len(L) and L[i + 1].strip().startswith('else')): out.append((i, i + 1))
            i += 2; continue
        if s.endswith(';'): out.append((i, i))
        i += 1
    return out

def gen_shape(text, lo, hi):
    """Shapes learned from the Haiku runs (2026-11-21): hoisted call arguments, widened bit-test masks, reordered statements."""
    L = text.split('\n')
    def repl(a, b, new):
        def f(x):
            L2 = x.split('\n'); L2[a - 1:b] = new; return '\n'.join(L2)
        return f
    for li in range(max(1, lo), min(hi, len(L)) + 1):
        line = L[li - 1]; ind = re.match(r'\s*', line).group(0)
        # a call's argument that is itself a call: compute it first into a temporary (0x1409DAB40)
        m = re.match(r'\s*([A-Za-z_]\w*)\s*\(', line)
        if m and line.rstrip().endswith(');') and not line.lstrip().startswith(('if', 'while', 'return')):
            args, end = split_args(line, m.end() - 1)
            for k, a in enumerate(args or []):
                s = a.strip()
                cm = re.match(r'\(\s*([A-Za-z_][\w ]*\*?)\s*\)\s*\((.*\(.*\))\)$', s) or re.match(r'\(\s*([A-Za-z_][\w ]*\*?)\s*\)\s*(\w+\(.*\))$', s)
                if not cm and re.match(r'\w+\(.*\)$', s): cm = None; ty, val = '__int64', s
                elif cm: ty, val = cm.group(1).strip(), cm.group(2)
                else: continue
                off = line.index(a, m.end()) if a in line[m.end():] else -1
                if off < 0: continue
                new = line[:off] + (' ' if a.startswith(' ') else '') + 'rm_t' + line[off + len(a):]
                yield ('hoist', 'L%d hoist arg %d' % (li, k + 1)), repl(li, li, [ind + '{ %s rm_t = (%s)(%s); %s }' % (ty, ty, val, new.strip())])
        # `(x & 0x80) != 0` on a byte: the mask widened so MSVC keeps `test` instead of a sign compare (0x140F047C0);
        # and the sign-compare spellings of the same test
        for m in re.finditer(r'\((\*\(_BYTE \*\)\([^()]*\)|\w+) & (0x[0-9A-Fa-f]+|\d+)\) (!=|==) 0', line):
            x, c, op = m.group(1), int(m.group(2), 0), m.group(3)
            alts = [(c | 0xFF00, 'mask 0x%X' % (c | 0xFF00)), (c | 0xFFFFFF00, 'mask 0x%X' % (c | 0xFFFFFF00))]
            for c2, d in alts:
                yield ('mask', 'L%d %s' % (li, d)), repl(li, li, [line[:m.start()] + '(%s & 0x%X) %s 0' % (x, c2, op) + line[m.end():]])
            if c == 0x80:
                yield ('mask', 'L%d sign compare' % li), repl(li, li, [line[:m.start()] + '(char)%s %s 0' % (x, '<' if op == '!=' else '>=') + line[m.end():]])
        for m in re.finditer(r'\(char\)(\*\(_BYTE \*\)\([^()]*\)|\w+) (<|>=) 0\b', line):
            yield ('mask', 'L%d bit test' % li), repl(li, li, [line[:m.start()] + '(%s & 0x80) %s 0' % (m.group(1), '!=' if m.group(2) == '<' else '==') + line[m.end():]])
    # adjacent statements swapped (0x1414422E0: `v1 = 0;` after the early return, not before it)
    us = units(L, max(1, lo - 1), min(len(L), hi + 1))
    for (a1, b1), (a2, b2) in zip(us, us[1:]):
        if a2 != b1 + 1: continue
        A, B = L[a1 - 1:b1], L[a2 - 1:b2]
        if any(L[x - 1].strip().startswith('return') for x in (a1, a2)): continue   # a plain return moved up would cut code off
        yield ('reorder', 'swap L%d-%d with L%d-%d' % (a1, b1, a2, b2)), repl(a1, b2, B + A)

def block_end(L, i):
    """L[i] (0-based) opens a statement body: the index of its last line -- a `{ ... }` block or one line."""
    if L[i].strip() == '{':
        d = 0
        for j in range(i, len(L)):
            d += L[j].count('{') - L[j].count('}')
            if d == 0: return j
        return None
    return i if L[i].strip().endswith(';') else None

def negate(c):
    m = re.fullmatch(r'\s*(.+?) (<=|>=|==|!=|<|>) (.+?)\s*', c)
    if m and not re.search(r'&&|\|\||\?', c):
        return '%s %s %s' % (m.group(1), {'<': '>=', '>=': '<', '>': '<=', '<=': '>', '==': '!=', '!=': '=='}[m.group(2)], m.group(3))
    return '!(%s)' % c.strip()

def gen_ifelse(text, lo, hi):
    """`if (c) A else B` -> `if (!c) B else A` (0x141032450: the branch sense picks MSVC's cmov direction and block order)."""
    L = text.split('\n')
    for i in range(max(0, lo - 1), min(len(L), hi)):
        m = re.match(r'(\s*)if \( (.*) \)$', L[i])
        if not m or i + 1 >= len(L): continue
        a1 = i + 1; a2 = block_end(L, a1)
        if a2 is None or a2 + 1 >= len(L) or L[a2 + 1].strip() != 'else': continue
        b1 = a2 + 2
        if b1 >= len(L) or L[b1].strip().startswith('if'): continue   # (else-if chains: leave)
        b2 = block_end(L, b1)
        if b2 is None: continue
        ind = m.group(1)
        new = [ind + 'if ( %s )' % negate(m.group(2))] + L[b1:b2 + 1] + [ind + 'else'] + L[a1:a2 + 1]
        def f(x, i=i, b2=b2, new=new):
            X = x.split('\n'); X[i:b2 + 1] = new; return '\n'.join(X)
        yield ('ifelse', 'L%d invert if/else' % (i + 1)), f

# ------------------------------------------------------------------------- whole-function restructures (0x141032450)
# accepted on the total difference + behaviour, not per piece: they move the whole function's code at once
ABS = re.compile(r'\((\w+) \^ (\w+)\) - \2\b')

BOOLEAN_RETURN = re.compile(
    r'(?m)^(?P<indent>[ \t]+)(?P<var>v\d+) = (?P<initial>[01]);\n'
    r'(?P=indent)if \( (?P<condition>.+) \)\n'
    r'[ \t]+(?P=var) = (?P<assigned>[01]);\n(?P=indent)return (?P=var);\n^\}'
)


def gen_boolean_return(text):
    """Return a tail condition directly when its temporary has no other uses."""
    match = BOOLEAN_RETURN.search(text)
    if not match or match['initial'] == match['assigned']:
        return
    var = match['var']
    if len(re.findall(r'\b' + var + r'\b', text)) != 4:
        return
    local = decl_types(text).get(var)
    if not local or local[2] != 'local':
        return
    lines = text.split('\n')
    signature = lines[sig_index(lines)]
    return_type = re.match(r'(?:RM_NOGS )?([\w ]+?)\s+(?:__fastcall|__cdecl|__stdcall)\s+\w+\(', signature)
    if not return_type or not INTISH.fullmatch(return_type[1]):
        return

    decl = lines[local[0]] + '\n'
    result = match['indent'] + f"return ({match['condition']}) ? {match['assigned']} : {match['initial']};\n}}"

    def collapse(candidate):
        if match[0] not in candidate or decl not in candidate:
            return candidate
        if len(re.findall(r'\b' + var + r'\b', candidate)) != 4:
            return candidate
        return candidate.replace(decl, '', 1).replace(match[0], result, 1)

    yield ('bool', 'return boolean condition directly'), collapse


def prefer_speed(candidate):
    lines = candidate.split('\n')
    si = sig_index(lines)
    if si is None or re.search(r'^\s*#\s*pragma\s+optimize\b', candidate, re.M):
        return candidate
    lines.insert(si, '#pragma optimize("t", on)')
    return '\n'.join(lines).rstrip('\n') + '\n#pragma optimize("", on)\n'


def prefer_size(candidate):
    return prefer_speed(candidate).replace('#pragma optimize("t", on)', '#pragma optimize("s", on)', 1)


def other_optimization(a, text):
    """The function under the optimisation goal its file is NOT built with. One image mixes both: every static library
    keeps the flags it was built with, and a function built for speed repeats its epilogue, unrolls and aligns."""
    return prefer_size(text) if a.speed_default else prefer_speed(text)


def isolate(a, ext, original, text, own, own_file):
    """A definition whose return or parameter types changed no longer agrees with its declaration in externs.h, and every
    other caller is compiled against that: the whole file would be rejected (C2556 / C2668) and the function lost. Compile
    it as <own>__rm and let the linker resolve <own> to it: same code, no caller sees the difference."""
    lo, ln = original.split('\n'), text.split('\n'); so, sn = sig_index(lo), sig_index(ln)
    if so is None or sn is None or lo[so] == ln[sn] or '#define %s ' % own in text: return text
    # a helper private to its file: its callers see it as `static` and keep registers across it, which an alias cannot give
    if re.search(r'\bstatic\b', lo[so]): return None
    head = next((i for i, l in enumerate(ln) if i and not re.match(r'/\*.*\*/$|RM_PROBE\(|RM_EHA$|RM_GS_STRICT|RM_GS\([^)]*\)$', l)), sn)
    ln[sn] = ('' if os.path.splitext(os.path.basename(own_file or ''))[0] in a.c_files else 'extern "C" ') + re.sub(r'\bstatic\s+', '', ln[sn])   # (externs.h declares <own> with C linkage; <own>__rm it does not know)
    out = ln[:head] + ['#pragma comment(linker, "/alternatename:%s=%s__rm")' % (own, own), '#define %s %s__rm' % (own, own)]
    out += '\n'.join(ln[head:]).rstrip('\n').split('\n') + ['#undef ' + own]
    if not ext.by.get(own):   # only its own file calls it, and declared it by defining it
        out.append(re.sub(r'\bstatic\s+|^(?:RM_\w+(?:\([^)]*\))?\s+)+', '', lo[so].rstrip()) + ';')
    return '\n'.join(out) + '\n'


CALL = re.compile(r'(?<![\w.>])([A-Za-z_]\w*)\s*(?=\()')
ARG_REG = {'ecx': 0, 'rcx': 0, 'edx': 1, 'rdx': 1, 'dl': 1, 'r8d': 2, 'r8': 2, 'r9d': 3, 'r9': 3}
NOT_CALLS = {'if', 'while', 'for', 'switch', 'return', 'sizeof', 'LODWORD', 'HIDWORD', 'LOBYTE', 'HIBYTE'}

def gen_arg_count(text, h, lo, hi):
    """The original loads an argument the C does not pass (`operator delete(p, size)`: `mov edx, 38h` before the call), or
    does not load one the C passes (a trailing 0): call with that many arguments, through a cast of the function."""
    miss = [m for l in h['listing'].split('\n') for m in [re.match(r'-.*?\bmov (edx|r8d|r9d), (0x[0-9a-f]+|\d+)\s*(?:;|$)', l.strip())] if m]
    zero = [m for l in h['listing'].split('\n') for m in [re.match(r'-.*?\bxor (edx|r8d|r9d), \1\b', l.strip())] if m]
    extra = any(re.match(r'\+.*?\bxor (edx|r8d|r9d), \1\b', l.strip()) for l in h['listing'].split('\n'))
    if not (miss or zero or extra): return
    L = text.split('\n')
    for i in range(max(0, lo - 3), min(len(L), hi + 2)):
        for m in CALL.finditer(L[i]):
            if m[1] in NOT_CALLS or m[1].startswith('_') or not L[i].startswith(' '): continue
            args, end = split_args(L[i], m.end())
            if args is None: continue
            args = [x.strip() for x in args if x.strip()]
            def call(new, i=i, m=m, end=end, line=L[i]):
                kinds = ', '.join('__int64' for _ in new) or 'void'
                y = line[:m.start()] + '((__int64 (__fastcall *)(%s))%s)(%s)' % (kinds, m[1], ', '.join('(__int64)(%s)' % x for x in new)) + line[end + 1:]
                return replace_lines(i, [line], [y])
            for r, v in [(x[1], x[2]) for x in miss] + [(x[1], '0') for x in zero]:
                if ARG_REG[r] == len(args): yield ('args', 'L%d pass %s to %s as argument %d' % (i + 1, v, m[1], len(args) + 1)), call(args + [v])
            if extra:
                k = len(args)
                while k and re.fullmatch(r'(?:\([\w *]+\))?\(?0(?:i64|LL|u|U)?\)?', args[k - 1]):
                    k -= 1
                    yield ('args', 'L%d call %s with %d arguments' % (i + 1, m[1], k)), call(args[:k])

def gen_return_same(text):
    """`if ( p ) { ...; return p; } return 0;`: the original returns p on both paths (it is 0 there anyway)."""
    L = text.split('\n')
    names = set(re.findall(r'if \( (\w+) (?:!=|==) 0 \)', text))
    for i, l in enumerate(L):
        m = re.match(r'(\s*return )(\([^;]*\)\()?0\)?;$', l)
        if not m: continue
        for n in sorted(names):
            same = next((x.strip() for x in L if re.match(r'\s*return (?:\([\w *]+\))?\(?%s\)?;$' % re.escape(n), x)), None)
            if same: yield ('ret', 'L%d return %s for 0' % (i + 1, n)), replace_lines(i, [l], [re.match(r'\s*', l)[0] + same])


def gen_one_exit(text):
    """`if ( p ) { ...; return p; } return 0;` printed for a function with one exit: `if ( p ) { ... } return p;`, or with the
    0 assigned (`else p = 0;`)."""
    L = text.split('\n')
    for i in range(3, len(L) - 1):
        if not (re.match(r'\s*return (?:\([^;]*\)\()?0\)?;$', L[i]) and L[i - 1].strip() == '}'): continue
        m = re.match(r'\s*return (?:\([\w *]+\))?\(?(\w+)\)?;$', L[i - 2])
        if not m or m[1].isdigit(): continue
        ind = re.match(r'\s*', L[i])[0]; ret = ind + L[i - 2].strip(); old = L[i - 2:i + 1]
        yield ('exit', 'L%d one return of %s' % (i + 1, m[1])), replace_lines(i - 2, old, [L[i - 1], ret])
        yield ('exit', 'L%d one return, %s = 0 otherwise' % (i + 1, m[1])), replace_lines(i - 2, old, [L[i - 1], ind + 'else %s = 0;' % m[1], ret])
    for i in range(len(L) - 4):                            # and the other way: `if (c) v = A; else v = B; return v;` with two exits
        a, b, z = (re.fullmatch(p, L[i + k]) for k, p in ((1, r'\s+(\w+) = (.*);'), (3, r'\s+(\w+) = (.*);'), (4, r'\s*return (?:\([\w *]+\))?\(?(\w+)\)?;')))
        if L[i].strip().startswith('if (') and L[i + 2].strip() == 'else' and a and b and z and a[1] == b[1] == z[1]:
            ind = re.match(r'\s*', L[i])[0]
            yield ('exit', 'L%d return from both branches' % (i + 1)), replace_lines(i, L[i:i + 5], [L[i], '%s  return %s;' % (ind, a[2]), '%sreturn %s;' % (ind, b[2])])


INDIRECT = re.compile(r'\(\*\((\w[\w ]*\**) \((?:__fastcall|__cdecl) \*\*\)\(([^()]*)\)\)')

def statement_start(L, i):
    """A line before which a declaration or statement may go: not the body of a brace-less if / else / loop."""
    p = L[i - 1].strip() if i else ''
    return L[i][:1] == ' ' and (p in ('{', '}', '') or p.endswith(';')) and not L[i].strip().startswith(('else', 'while', '}'))

def gen_call_pointer(text, h, lo, hi):
    """The original loads the function pointer before the arguments (`mov rax, [..]` ... `call rax`): fetch it first."""
    if not re.search(r'^[-~]\s*L\d+\s+(?:call|jmp) r\w+\s*(?:$|\|)', h['listing'], re.M): return
    L = text.split('\n')
    for i in range(max(0, lo - 2), min(len(L), hi + 1)):
        for m in INDIRECT.finditer(L[i]):
            if not statement_start(L, i): continue
            j, depth = m.end(), 1                          # the address expression, to the `)` that closes `(*`
            while j < len(L[i]) and depth: depth += {'(': 1, ')': -1}.get(L[i][j], 0); j += 1
            if depth or L[i][j:j + 1] != '(': continue
            f = 'rm_fn_%d' % (i + 1); ind = re.match(r'\s*', L[i])[0]
            if f in text: continue
            load = '%s%s (__fastcall *%s)(%s) = %s;' % (ind, m[1], f, m[2], L[i][m.start() + 1:j - 1])
            new = L[i][:m.start()] + f + L[i][j:]
            yield ('callptr', 'L%d load the function pointer first' % (i + 1)), replace_lines(i, [L[i]], [load, new])
            yield ('callptr', 'L%d load the function pointer first, kept apart' % (i + 1)), replace_lines(i, [L[i]], [load + ' _ReadWriteBarrier();', new])


LOADED = re.compile(r'(\*\([\w ]+\*+\)\([^()]*\)|\*\([\w ]+\*+\)\w+|\*\w+|\b\w+(?:->\w+)*\[[^\[\]]+\]|\b\w+->\w+(?:\.\w+)*) (?:==|!=|<=|>=|<|>|&) ')

def gen_loaded_first(text, h, lo, hi):
    """The original loads a value into a register and then compares it, where the C compares it in memory."""
    if not re.search(r'\|\s+(?:cmp|test) (?:byte|word|dword|qword) ptr \[', h['listing']): return
    L = text.split('\n')
    for i in range(max(0, lo - 2), min(len(L), hi + 1)):
        for m in LOADED.finditer(L[i]):
            v = 'rm_load_%d_%d' % (i + 1, m.start())
            if v in text or not statement_start(L, i): continue
            ind = re.match(r'\s*', L[i])[0]
            yield ('load', 'L%d load %s before comparing' % (i + 1, m[1])), replace_lines(
                i, [L[i]], ['%sauto %s = %s; _ReadWriteBarrier();' % (ind, v, m[1]), L[i][:m.start(1)] + v + L[i][m.end(1):]])


LOOP_END = re.compile(r'^(\s*(?:for \( [^;]*; |(?:\} )?while \( ))(?:\(__int64\))?([A-Za-z_]\w*) != (?:\(__int64\))?([A-Za-z_]\w*)(?= &&|;| \))')

def gen_loop_bound(text, win):
    """A loop to an end address (`cmp rbx, rdi; jne`). cl counts the rounds first where it can (`(end - begin + 7) >> 3`), and
    no other type of the two changes that; written as an exclusive or it leaves the compare alone."""
    L = text.split('\n')
    for i, l in enumerate(L):
        m = LOOP_END.match(l)
        if not m or l.strip() not in win: continue
        yield ('loop', 'L%d end of the loop not counted' % (i + 1)), replace_lines(i, [l], ['%s((__int64)%s ^ (__int64)%s) != 0%s' % (m[1], m[2], m[3], l[m.end():])])


def gen_narrow_param(text, own):
    """A parameter narrower than the C says (`mov ebx, edx`, `movzx ebx, dl`). It is often only passed along by calls that do
    not take it (dc sees the untouched register as an argument), so those stop passing it."""
    L = text.split('\n'); si = sig_index(L)
    if si is None: return
    names = [re.search(r'(\w+)\s*$', x)[1] for x in re.search(r'\((.*)\)', L[si])[1].split(',') if re.search(r'\w+\s+\**\w+\s*$', x)] if '(' in L[si] else []
    for n, (i, cur, kind) in decl_types(text).items():
        if kind != 'param' or n not in names or not names.index(n): continue
        k = names.index(n)
        def drop(x, k=k, n=n):
            X = x.split('\n')
            for q in range(si + 1, len(X)):
                for m in reversed(list(CALL.finditer(X[q]))):
                    if m[1] in NOT_CALLS or m[1].startswith('_') or X[q][:1] != ' ': continue
                    args, end = split_args(X[q], m.end())
                    if not args or len(args) <= k or [y.strip() for y in args[k:]] != names[k:len(args)]: continue
                    keep = [y.strip() for y in args[:k]]
                    X[q] = X[q][:m.start()] + '((__int64 (__fastcall *)(%s))%s)(%s)' % (', '.join('__int64' for _ in keep), m[1], ', '.join('(__int64)(%s)' % y for y in keep)) + X[q][end + 1:]
            return '\n'.join(X)
        for t in ('int', 'unsigned int', 'char', 'unsigned __int8', 'bool', '__int64'):
            def f(x, t=t, cur=cur, n=n, k=k):
                y = drop(x).split('\n')
                if t != cur: y[si] = re.sub(r'(?<=[(,])(\s*)%s(\s+)%s\b' % (re.escape(cur), n), r'\g<1>%s\g<2>%s' % (t, n), y[si])
                y = '\n'.join(y)
                return y if y != x else x
            if t != cur or drop(text) != text: yield ('narrow', 'param %s as %s, not passed along' % (n, t)), f
            if t != cur:
                yield ('narrow', 'param %s as %s, for speed' % (n, t)), lambda x, f=f: prefer_speed(f(x))
                yield ('narrow', 'param %s as %s, for size' % (n, t)), lambda x, f=f: prefer_size(f(x))


def gen_cleanup_scope(text, h):
    """C++ code whose unwinding state dc has no object for: `mov [rsp+20h], -2` at the top and a `nop` after a call mark a
    scope that ends there. An object with an empty destructor around those statements gives the same state."""
    if not re.search(r'^-\s*L\d+\s+(?:nop\b|mov qword ptr \[r[sb]p [+-] \w+\], (?:0xfffffffffffffffe|-2)\b)', h['listing'], re.M): return
    L = text.split('\n'); si = sig_index(L)
    if si is None: return
    calls = [i for i in range(si + 2, len(L)) if re.match(r'\s+[^;]*[\w)]\(.*\);$', L[i]) and not L[i].strip().startswith(('else', 'while', 'if')) and not re.match(r'\s+(?:return|goto|case)\b|\s+__RM_', L[i])]
    n = 'rm_scope_%d' % text.count('struct rm_scope_')
    guard = 'struct %s { ~%s() { _ReadWriteBarrier(); } } %s_;' % (n, n, n)
    for x, i in enumerate(calls[:12]):
        ind = re.match(r'\s*', L[i])[0]
        if not statement_start(L, i):                      # the body of an `if` without braces
            yield ('scope', 'L%d in a C++ scope' % (i + 1)), replace_lines(i, [L[i]], [ind + '{ ' + guard, L[i], ind + '}'])
            continue
        for j in calls[x:x + 4]:
            block = L[i:j + 1]
            if any(re.match(r'\s*', y)[0] != ind or not y.rstrip().endswith(';') for y in block): break
            yield ('scope', 'L%d-%d in a C++ scope' % (i + 1, j + 1)), replace_lines(i, block, [ind + '{ ' + guard, *block, ind + '}'])
    for i in range(si + 2, len(L)):                        # the whole tail returns through it
        m = re.match(r'(\s+)return (.*\w\)?\(.*\));$', L[i])
        if m and statement_start(L, i): yield ('scope', 'L%d return in a C++ scope' % (i + 1)), replace_lines(i, [L[i]], ['%s{ %s return %s; }' % (m[1], guard, m[2])])


def gen_cleanup_pointer(text, h):
    """The same, for unwinding that needs a value: it is stored to the stack where it becomes known (`new T(..)`: the memory to
    free when the constructor throws). An object holding that value from there on."""
    if not re.search(r'^-\s*L\d+\s+mov qword ptr \[r[sb]p [+-] \w+\], r\w+\b', h['listing'], re.M) or not re.search(r'RM_EHA|rm_scope_', text): return
    L = text.split('\n'); si = sig_index(L)
    if si is None: return
    n = 'rm_hold_%d' % text.count('struct rm_hold_')
    hold = lambda v: '  struct %s { void *volatile p; ~%s() { _ReadWriteBarrier(); } } %s_ = { (void *)(%s) };' % (n, n, n, v)
    for m in re.finditer(r'(\w+)\s*(?=[,)])', re.search(r'\((.*)\)', L[si])[0] if '(' in L[si] else ''):
        body = si + 2
        while body < len(L) and re.match(r'\s+[\w ]+[ *]+\w+(?:\[\w+\])*;$', L[body]): body += 1
        if m[1] != 'void': yield ('scope', 'a C++ object holding %s' % m[1]), replace_lines(body, L[body:body + 1], [hold(m[1]), *L[body:body + 1]])
    for i in range(si + 2, len(L) - 1):
        m = re.match(r'  (\w+) = .*;$', L[i])
        if m: yield ('scope', 'L%d a C++ object holding %s' % (i + 1, m[1])), replace_lines(i, [L[i]], [L[i], hold(m[1])])


def gen_varargs(text, h):
    """The original stores its register arguments at the top (`mov [rsp+18h], r8`): it takes `...`."""
    homed = [int(x, 16) for x in re.findall(r'^-\s*L\d+\s+mov qword ptr \[rsp \+ (0x10|0x18|0x20)\], (?:rdx|r8|r9)\b', h['listing'], re.M)]
    L = text.split('\n'); si = sig_index(L)
    if si is None or 0x20 not in homed or '...' in L[si]: return
    m = re.match(r'(.*?\w\()(.*)\)$', L[si])
    if not m: return
    ps = [x.strip() for x in m[2].split(',') if x.strip() and x.strip() != 'void']
    for k in range(max(1, min(homed) // 8 - 1), min(4, len(ps) + 1)):
        gone = [re.search(r'(\w+)$', x)[1] for x in ps[k:]]
        if any(re.search(r'\b%s\b' % g, '\n'.join(L[si + 1:])) for g in gone): continue
        yield ('varargs', 'takes ... after %d parameters' % k), replace_lines(si, [L[si]], [m[1] + ', '.join(ps[:k]) + ', ...)'])


def gen_global(text, own):
    yield from gen_boolean_return(text)
    L = text.split('\n')
    # abs(): dc prints MSVC's inline abs (cdq / xor / sub) as `(x ^ s) - s` with s = x >> 31 in a temporary or inline
    sx = {m.group(1): m.group(2) for m in re.finditer(r'(\w+) = (\w+) >> 0x1F;', text)}
    if any(sx.get(m.group(2)) == m.group(1) for m in ABS.finditer(text)) or re.search(r'\((\w+) \^ \(\1 >> 0x1F\)\) - \(\1 >> 0x1F\)', text):
        def f(x):
            y = ABS.sub(lambda m: 'abs(%s)' % m.group(1) if sx.get(m.group(2)) == m.group(1) else m.group(0), x)
            y = re.sub(r'\((\w+) \^ \(\1 >> 0x1F\)\) - \(\1 >> 0x1F\)', r'abs(\1)', y)
            return y.replace('\n', '\nint __cdecl abs(int);\n', 1) if y != x else x
        yield ('global', 'abs()'), f
    # MSVC's 4x unroll printed literally: `if ( N - i >= 4 ) { ... }` before the remainder loop -- drop it, the remainder
    # loop alone is the source loop (MSVC unrolls it again)
    for i, l in enumerate(L):
        m = re.match(r'\s*if \( (\w+) - (\w+) >= 4 \)$', l)
        if not m or i + 1 >= len(L) or L[i + 1].strip() != '{': continue
        e = block_end(L, i + 1)
        if e is None or not any(re.search(r'\b%s \+= .*\* 4;' % m.group(2), x) for x in L[i:e + 1]): continue
        def f(x, i=i, e=e):
            X = x.split('\n'); del X[i:e + 1]; return '\n'.join(X)
        yield ('global', 'reroll L%d-%d' % (i + 1, e + 1)), f
    # induction / index variables MSVC widened: dc's `__int64 vN` locals used as loop counters, as int
    for n, (i, cur, kind) in decl_types(text).items():
        if kind == 'local' and cur == '__int64' and re.search(r'(\+\+%s\b|\b%s\+\+|\b%s \+= )' % (n, n, n), text):
            def f(x, i=i, n=n):
                X = x.split('\n'); X[i] = re.sub(r'__int64(\s+)%s;' % n, r'int\g<1>%s;' % n, X[i]); return '\n'.join(X)
            yield ('global', '%s as int (loop counter)' % n), f
    si = sig_index(L)
    if si is not None and not re.search(r'^\s*#\s*pragma\s+optimize\b', text, re.M):
        body = [line for line in L[si + 2:] if line.strip()]
        if body and body[-1] == '}':
            stores = body[:-1]
            if stores and stores[-1].lstrip().startswith('return '):
                stores = stores[:-1]
            if len(stores) >= 2 and all(CONSTANT_STORE.fullmatch(line) for line in stores):
                yield ('global', 'favor speed for constant stores'), lambda candidate: prefer_speed(candidate) if candidate == text else candidate

VARARG_FP_LANES = {'rcx': 0, 'rdx': 1, 'r8': 2, 'r9': 3}


def gen_fp_varargs(text, hunk, lo, hi, ext, own):
    """Restore a double passed through the Win64 variadic register pair."""
    lanes = {}
    for match in re.finditer(
        r'^[-~]\s+L(\d+)\s+movq\s+(rcx|rdx|r8|r9),\s*xmm([0-3])\b',
        hunk['listing'], re.MULTILINE,
    ):
        line, gpr, xmm = match.groups()
        slot = int(xmm)
        if VARARG_FP_LANES[gpr] == slot:
            lanes.setdefault(int(line), set()).add(slot)
    if not lanes:
        return

    lines = text.split('\n')
    for li in range(lo, hi + 1):
        if li not in lanes:
            continue
        line = lines[li - 1]
        for proto in ext.protos(line, own):
            name = re.search(r'\b([A-Za-z_]\w*)\s*\(', proto)
            parts = proto_parts(proto)
            if not name or not parts or not parts[1] or parts[1][-1] != '...':
                continue
            fixed = len(parts[1]) - 1
            for call in re.finditer(r'\b' + re.escape(name[1]) + r'\s*(?=\()', line):
                args, _ = split_args(line, call.end())
                offset = call.end() + 1
                for slot, arg in enumerate(args or []):
                    value = arg.strip()
                    prefix = 'COERCE_UNSIGNED_INT64'
                    if (
                        fixed <= slot and slot in lanes[li]
                        and value.startswith(prefix + '((double)')
                    ):
                        coerced, end = split_args(value, len(prefix))
                        if coerced and len(coerced) == 1 and end == len(value) - 1:
                            start = offset + len(arg) - len(arg.lstrip())
                            updated = line[:start] + coerced[0] + line[start + len(value):]

                            yield ('fp-varargs', 'L%d restore FP vararg %d' % (li, slot + 1)), replace_lines(
                                li - 1, [line], [updated])
                    offset += len(arg) + 1


def gen_stack_float(text, hunk):
    """Try loading a stack-carried float directly while keeping the original signature."""
    names = set(re.findall(
        r'^[-~]\s+L\d+\s+movss\s+xmm\d+,\s*dword ptr \[rsp[^\]]*\][^\n|]*?=\s+(\w+)\b',
        hunk['listing'], re.M,
    ))
    if not names:
        return
    lines = text.split('\n')
    si = sig_index(lines)
    if si is None:
        return
    signature = lines[si]
    lp = signature.find('(')
    if lp == -1:
        return
    args, _ = split_args(signature, lp)
    if not args:
        return
    body = lines[si + 1:]
    for name in sorted(names):
        declaration = r'\s*(?:int|unsigned int|__int32|unsigned __int32)\s+' + re.escape(name) + r'\s*'
        if not any(re.fullmatch(declaration, arg) for arg in args[4:]):
            continue
        coercion = r'\bCOERCE_FLOAT\(\s*' + re.escape(name) + r'\s*\)'
        source = '\n'.join(body)
        remaining, count = re.subn(coercion, '', source)
        if not count or re.search(r'\b' + re.escape(name) + r'\b', remaining):
            continue
        replacement = re.sub(coercion, '(*(const float *)&%s)' % name, source).split('\n')
        yield ('bitcast', 'load floating stack parameter ' + name), replace_lines(si, lines[si:], [signature, *replacement])


def gen_tail_scope(text, hunk):
    """End an out-parameter buffer's lifetime before the final tail call."""
    listing = hunk['listing']
    if not (
        re.search(r'^-\s+L\d+\s+jmp\s+T\b', listing, re.MULTILINE)
        and re.search(r'^\+\s+L\d+\s+\|\s+call\s+T\b', listing, re.MULTILINE)
        and re.search(r'^\+\s+L\d+\s+\|\s+ret\b', listing, re.MULTILINE)
    ):
        return

    match = re.search(
        r'^\{\n(?P<indent> +)int (?P<local>v\d+);\n\n'
        r'(?P=indent)\*\(float \*\)&(?P=local) = 0\.0f;\n'
        r'(?P=indent)[A-Za-z_]\w*\([^;\n]*\(_DWORD \*\)\(&(?P=local)\)[^;\n]*\);\n'
        r'(?P=indent)return [^;\n]*\(double\)\*\(float \*\)&(?P=local)[^;\n]*;\n^\}',
        text, re.MULTILINE,
    )
    if not match or re.search(r'\brm_tail_value\b', text):
        return
    local = match['local']
    indent = match['indent']
    _, declaration, blank, init, call, ret, _ = match[0].splitlines()
    if len(re.findall(r'\b' + local + r'\b', match[0])) != 4:
        return
    access = '*(float *)&' + local
    replacement = '\n'.join((
        '{',
        indent + 'float rm_tail_value;',
        indent + '{',
        '  ' + declaration,
        blank,
        '  ' + init,
        '  ' + call,
        indent + '  rm_tail_value = ' + access + ';',
        indent + '}',
        ret.replace('(double)' + access, '(double)rm_tail_value'),
        '}',
    ))

    def apply(candidate):
        if candidate.count(match[0]) != 1 or re.search(r'\brm_tail_value\b', candidate):
            return candidate
        return candidate.replace(match[0], replacement, 1)

    yield ('tail-scope', 'end out-parameter lifetime before tail return'), apply


def gen_fence(text, hunk, lo, hi):
    """Replace a locked operation on an otherwise unused stack local with the fence intrinsic."""
    listing = hunk['listing']
    if not re.search(r'^[-~]\s+L\d+\s+lock or dword ptr \[rsp\],', listing, re.M):
        return
    lines = text.split('\n')
    declared = decl_types(text)
    for i in range(lo - 1, hi):
        call = re.fullmatch(r'( +)_InterlockedOr\(\(volatile long \*\)&(v\d+), 0\);', lines[i])
        if not call:
            continue
        indent, name = call.groups()
        local = declared.get(name)
        refs = r'\b' + name + r'\b'
        if not local or local[2] != 'local' or len(re.findall(refs, text)) != 2:
            continue
        di = local[0]
        if not re.search(r'\|\s+lock or dword ptr \[rsp \+ [^\]]+\],[^\n]*=\s+' + name + r'\b', listing):
            continue

        def restore(candidate, i=i, di=di, refs=refs, indent=indent):
            current = candidate.split('\n')
            if i >= len(current) or current[i] != lines[i] or current[di] != lines[di]:
                return candidate
            if len(re.findall(refs, candidate)) != 2:
                return candidate
            current[i] = indent + '__faststorefence();'
            del current[di]
            return '\n'.join(current)

        yield ('fence', 'L%d restore stack store fence' % (i + 1)), restore


def integer_pointer_params(signature):
    return {name: ty for ty, name in re.findall(
        r'(?<=[(,])\s*(_(?:BYTE|WORD|DWORD|QWORD))\s*\*\s*(a\d+)(?=\s*[,)])',
        signature,
    )}


def gen_memory_compare(text, hunk, lo, hi):
    if not re.search(r'^[-~]\s+L\d+\s+cmp\s+\w+,\s+\w+ ptr \[', hunk['listing'], re.M):
        return
    lines = text.split('\n')
    si = sig_index(lines)
    if si is None:
        return
    params = integer_pointer_params(lines[si])
    for i in range(lo - 1, hi):
        match = re.fullmatch(r'( +)if \( \*(a\d+) (==|!=) \*(a\d+) \)', lines[i])
        if not match:
            continue
        indent, left, op, right = match.groups()
        if left == right or left not in params or params[left] != params.get(right):
            continue
        yield ('compare', 'L%d swap memory compare operands' % (i + 1)), replace_lines(
            i, [lines[i]], [f'{indent}if ( *{right} {op} *{left} )'])
        temporary = 'rm_compare_%d' % (i + 1)
        if re.search(r'\b' + temporary + r'\b', text):
            continue
        for first, second in ((left, right), (right, left)):
            condition = f'({temporary} = *{first}, _ReadWriteBarrier(), {temporary} {op} *{second})'
            start = si + 2
            original = lines[start:i + 1]
            rewritten = [f'  {params[first]} {temporary};', *original[:-1], f'{indent}if ( {condition} )']
            yield ('compare', f'L{i + 1} read {first} before comparison'), replace_lines(start, original, rewritten)


def gen_clear_store(text, hunk):
    """Try speed optimization when the original uses mov instead of and to clear memory."""
    listing = hunk['listing']
    operand = r'((?:byte|word|dword|qword) ptr \[[^\]\n]+\]), (?:0|0x0)\b'
    moves = set(re.findall(r'^[-~]\s+L\d+\s+mov\s+' + operand, listing, re.M))
    clears = set(re.findall(r'\|\s+and\s+' + operand, listing))
    if moves & clears and prefer_speed(text) != text:
        yield ('store', 'favor speed for memory clear'), prefer_speed


INDEXED_ZERO = re.compile(r'( +)(?:\*(a\d+)|(a\d+)\[(\d+|0x[\dA-Fa-f]+)\]) = 0;')


def gen_indexed_store(text, hunk, lo, hi):
    """Recover separate array stores or express a typed array clear as memset."""
    listing = hunk['listing']
    merged = re.search(r'\|\s+mov qword ptr \[', listing)
    if not re.search(r'^[-~]\s+L\d+\s+mov dword ptr \[', listing, re.M):
        return
    lines = text.split('\n')
    si = sig_index(lines)
    if si is None:
        return
    params = integer_pointer_params(lines[si])
    for i in range(max(si + 2, lo - 3), hi):
        store = INDEXED_ZERO.fullmatch(lines[i])
        if not store:
            continue
        indent, direct, base, index = store.groups()
        base = base or direct
        if params.get(base) != '_DWORD':
            continue
        if i >= lo - 1:
            address = f'{base} + {index}' if index else base
            yield ('store', f'L{i + 1} indexed zero store as memset'), replace_lines(
                i, [lines[i]], [f'{indent}memset({address}, 0, 4);'])
        if not merged:
            continue

        offsets = {int(index or '0', 16 if index and index.startswith('0x') else 10)}
        for end in range(i + 1, min(i + 4, len(lines))):
            next_store = INDEXED_ZERO.fullmatch(lines[end])
            if not next_store:
                break
            next_indent, next_direct, next_base, next_index = next_store.groups()
            offset = int(next_index or '0', 16 if next_index and next_index.startswith('0x') else 10)
            if next_indent != indent or (next_base or next_direct) != base or offset in offsets:
                break
            offsets.add(offset)
            if end < lo - 1:
                continue
            original = lines[i:end + 1]
            separated = [line + ' _ReadWriteBarrier();' for line in original[:-1]] + [original[-1]]
            yield ('store', f'keep indexed stores L{i + 1}-{end + 1} separate'), replace_lines(i, original, separated)


def variants(text, h, ext, own):
    lo, hi, _ = lf.window(text, h)
    L = text.split('\n'); win = '\n'.join(L[lo - 1:hi])
    yield from gen_ret(text, own)
    yield from gen_local(text, win)
    yield from gen_callee(text, win, ext, own)
    yield from gen_fp_varargs(text, h, lo, hi, ext, own)
    yield from gen_stack_float(text, h)
    yield from gen_tail_scope(text, h)
    yield from gen_arg_count(text, h, lo, hi)
    yield from gen_return_same(text)
    yield from gen_line_rules(text, lo, hi)
    yield from gen_store_order(text, lo, hi)
    yield from gen_store_shapes(text, lo, hi)
    yield from gen_simd(text, lo, hi)
    yield from gen_shape(text, lo, hi)
    yield from gen_ifelse(text, lo, hi)
    yield from gen_memory_compare(text, h, lo, hi)
    yield from gen_fence(text, h, lo, hi)
    yield from gen_clear_store(text, h)
    yield from gen_indexed_store(text, h, lo, hi)
    yield from gen_one_exit(text)
    yield from gen_call_pointer(text, h, lo, hi)
    yield from gen_loaded_first(text, h, lo, hi)
    yield from gen_narrow_param(text, own)
    yield from gen_loop_bound(text, win)
    yield from gen_cleanup_scope(text, h)
    yield from gen_cleanup_pointer(text, h)
    yield from gen_varargs(text, h)

# ----------------------------------------------------------------------------------------------------------- search
def compile_all(a, va, texts):
    out = []
    for i in range(0, len(texts), BATCH): out += lf.recomp(a.module, a.tree, va, texts[i:i + BATCH])
    return out

def context_key(a):
    """What a search result depends on besides the function's own C: the engine, the toolset and the tree's flags."""
    try: make = open(os.path.join(a.tree, 'Makefile'), encoding='utf-8', errors='replace').read()
    except OSError: make = ''
    keep = [l for l in make.split('\n') if re.match(r'(?:MSVC_VER|MSVC_CL_BUILD|CFLAGS) \?=|obj/src/.*FILE_', l)]
    return '%d|%s|%s' % (ENGINE, os.environ.get('RM_MSVC_VER', ''), '\n'.join(keep))

def c_language_files(a):
    """The source files (stems) the tree's Makefile compiles as C; everything else is C++."""
    try: make = open(os.path.join(a.tree, 'Makefile'), encoding='utf-8', errors='replace').read()
    except OSError: return set()
    return set(re.findall(r'^obj/src/(.+)\.obj: FILE_LANG = .*(?:MSVC_LANG_C|/TC)', make, re.M))

def text_key(a, text):
    """The C a result belongs to (a definition's text; layout around it does not count)."""
    return hashlib.sha1((a.context + '\0' + text.strip()).encode('latin1', 'replace')).hexdigest()[:16]

def fix_one(a, va, behaved=None):
    try: rec = fix_one_(a, va, behaved)
    except BaseException as e:   # one function's failure never ends the run
        print('0x%X FAILED %s: %s' % (va, type(e).__name__, str(e)[:200]), flush=True)
        rec = {'va': '0x%X' % va, 'name': '', 'start': None, 'best': None, 'compiled': 0, 'error': '%s: %s' % (type(e).__name__, str(e)[:200])}
    # every function gets a <VA>.json, so a caller (the GUI) can always tell what happened: matched, improved, nothing to
    # do (already exact / does not compile), or failed with this error -- not just silence
    try:
        os.makedirs(a.out_dir, exist_ok=True)
        json.dump(rec, open(os.path.join(a.out_dir, '%X.json' % va), 'w'), indent=1)
    except OSError: pass
    return rec

def fix_one_(a, va, behaved=None):
    ext = lf.Externs(a.tree); ext.load_file(a.tree, va)
    text = lf.region_of(a.tree, va)
    own = next((m.group(1) for l in text.split('\n')[1:] for m in [re.search(r'\b([A-Za-z_]\w*)\s*\(', l)] if m and not l.startswith('RM_GS(')), '')
    m = re.search(r'(?:__fastcall|__cdecl|__stdcall)\s+([A-Za-z_]\w*)\s*\(', text) or re.search(r'\b([A-Za-z_]\w*)\s*\(', text.split('\n{\n')[0].split('\n')[-1])
    own = m.group(1) if m else own
    base = lf.recomp(a.module, a.tree, va, [text])[0]
    def score(result):
        return {k: result[k] for k in ('verdict', 'edits', 'matching_bytes', 'score') if k in result}

    rec = {'va': '0x%X' % va, 'name': own, 'start': score(base), 'steps': [], 'compiled': 0, 'key': text_key(a, text)}
    say = lambda s: print('0x%X %s' % (va, s), flush=True)
    if base['verdict'] == 'compile-error':
        rec['compile_error'] = (base.get('error') or '')[:400]; say('its C does not compile: %s' % rec['compile_error'])
    if base['verdict'] in lf.DONE or base['verdict'] == 'compile-error':
        rec['best'] = rec['start']; return rec
    quick = getattr(a, 'quick', False)
    if quick and 'matching_bytes' not in base:
        raise ValueError('Quick mode requires a ReverseMe backend that reports matching_bytes')
    say('%s: %s, %d edits in %d pieces' % (own, base['verdict'], base['edits'], len(base.get('hunks', []))))
    original = text
    baseline_behavior = None
    accepted_behavior = None

    def acceptable(candidate, result):
        nonlocal baseline_behavior, accepted_behavior
        if result['verdict'] in lf.DONE or quick or not a.behave:
            accepted_behavior = None
            return True
        if baseline_behavior is None:
            baseline_behavior, _ = lf.behave(a.module, a.tree, va, original)
            say('  baseline behavior: %s' % baseline_behavior)
        if baseline_behavior not in ('ok', 'partial'):
            return True
        verdict, _ = lf.behave(a.module, a.tree, va, candidate)
        if verdict in ('ok', 'partial'):
            accepted_behavior = verdict
            return True
        return False

    def better_bytes(result, baseline):
        return result['matching_bytes'] > baseline['matching_bytes']

    def rank(result):
        return (result['verdict'] not in lf.DONE, -result['matching_bytes'] if quick else result['edits'], result['edits'])

    t0 = time.time(); skipped = set(); moved_since = False
    # a review search is after one thing: C that does what the original does. The first version shown to is the result,
    # however far its bytes are, and a function that already does (the check has improved since) needs no search at all
    review = getattr(a, 'review', False); seen = {}; probes = [24]
    def behaves(t):
        if t not in seen: seen[t] = lf.behave(a.module, a.tree, va, t)[0]
        return seen[t]
    def settled():
        return review and (base['verdict'] == 'regs_only' or behaves(text) == 'ok')
    if review:
        rec['review'] = rec['quick'] = True
        behaved = rec['start']['behavior'] = 'ok' if base['verdict'] == 'regs_only' else behaves(text)
        if behaved == 'ok':
            rec['best'] = dict(rec['start']); rec['seconds'] = round(time.time() - t0); say('  it already behaves the same')
            return rec
    trail = [(text, base, 0)]   # every state the search moved to, for the behaviour check at the end of a quick search
    # loops cl would count first: a wrong optimisation goal can look better than such a loop does
    t2 = text
    for d, f in list(gen_loop_bound(text, text)): t2 = f(t2)
    if t2 != text:
        j = lf.recomp(a.module, a.tree, va, [t2])[0]; rec['compiled'] += 1
        if j and j['verdict'] != 'compile-error' and (j['verdict'] in lf.DONE or (better_bytes(j, base) and j['edits'] < base['edits'])) and acceptable(t2, j):
            say('  %s: %d edits' % (d[1], j['edits']))
            rec['steps'].append({'piece': None, 'by': d[1], 'family': 'loop', 'edits': [base['edits'], j['edits']], 'tried': 1})
            text, base = t2, j; trail.append((text, base, len(rec['steps'])))
    # the optimisation goal first: under the wrong one no change of the C can match
    if not re.search(r'^\s*#\s*pragma\s+optimize\b', text, re.M):
        t2 = other_optimization(a, text)
        if t2 != text:
            j = lf.recomp(a.module, a.tree, va, [t2])[0]; rec['compiled'] += 1
            if j and j['verdict'] != 'compile-error' and (j['verdict'] in lf.DONE or (better_bytes(j, base) if quick else j['edits'] < base['edits'])) and acceptable(t2, j):
                by = 'built for size' if a.speed_default else 'built for speed'
                rec['steps'].append({'piece': None, 'by': by, 'family': 'flags', 'edits': [base['edits'], j['edits']], 'tried': 1})
                say('  %s: %d edits' % (by, j['edits']))
                text, base = t2, j; trail.append((text, base, len(rec['steps'])))
    def global_pass(text, base):
        """every subset (up to 3) of the whole-function restructures; kept on a lower total + same behaviour"""
        gl = list(gen_global(text, own)) + list(gen_ifelse(text, 1, len(text.split('\n'))))
        if not gl: return text, base, False
        combos = []
        for r in range(1, min(len(gl), 3) + 1):
            for c in itertools.combinations(gl, r):
                t2 = text
                try:
                    for _, f in c: t2 = f(t2)
                except Exception: continue
                if t2 != text: combos.append((('global', ' + '.join(d[1] for d, _ in c)), None, t2))
        combos = combos[:a.max_pairs]
        res = compile_all(a, va, [t for _, _, t in combos]); rec['compiled'] += len(combos)
        ok = sorted((rank(j), k) for k, j in enumerate(res) if j and j['verdict'] != 'compile-error' and
                    (j['verdict'] in lf.DONE or (better_bytes(j, base) if quick else j['edits'] < base['edits'])))
        for _, k in ok[:4]:
            d, _, t2 = combos[k]; j = res[k]
            if not acceptable(t2, j): continue
            rec['steps'].append({'piece': None, 'by': d[1], 'family': 'global', 'edits': [base['edits'], j['edits']], 'tried': len(combos)})
            say('  whole function: %s -> %d edits (%d tried)' % (d[1], j['edits'], len(combos)))
            return t2, j, True
        return text, base, False
    for _ in range(6):
        text, base, moved = global_pass(text, base)
        if moved: trail.append((text, base, len(rec['steps'])))
        if not moved or base['verdict'] in lf.DONE or settled(): break
    while base['verdict'] not in lf.DONE and not settled():
        if time.time() - t0 > a.budget_s: say('  budget of %ds spent' % a.budget_s); rec['budget'] = True; break
        hs = [h for h in base.get('hunks', []) if h['listing'] not in skipped]
        if not hs and skipped and moved_since and base['edits'] <= 6:   # nearly there: what could not be helped before may be now
            skipped.clear(); moved_since = False; continue
        if not hs: break
        h = hs[0]
        vs = list(variants(text, h, ext, own))
        singles = []
        for (fam, desc), f in vs:
            try: t2 = f(text)
            except Exception: t2 = None
            if t2 and t2 != text: singles.append(((fam, desc), f, t2))
        res = compile_all(a, va, [t for _, _, t in singles]); rec['compiled'] += len(singles)
        cands = [(d, f, t, j) for (d, f, t), j in zip(singles, res) if j and j['verdict'] != 'compile-error']
        best = pick(cands, base, text, acceptable, rank, better_bytes if quick else None)
        tried = len(singles)
        if review and not best:   # nothing brings the bytes closer: does one of the nearest ones do the right thing all the same?
            same = lambda j: (j['matching_bytes'], j['edits'], j.get('hunks')) == (base['matching_bytes'], base['edits'], base.get('hunks'))
            for c in sorted((c for c in cands if c[0][0] not in HARMLESS and not same(c[3])), key=lambda c: rank(c[3]))[:6]:
                if probes[0] <= 0: break
                probes[0] -= 1
                if behaves(c[2]) == 'ok': best = c; break
        if not best and a.pairs:
            # pairs of variants that compiled without making anything worse
            neutral = sorted(
                (c for c in cands if (c[3]['matching_bytes'] >= base['matching_bytes'] if quick else not lf.regress(c[3], base))),
                key=lambda c: rank(c[3]),
            )[:a.pair_pool]
            pairs = []
            for (d1, f1, t1, _), (d2, f2, _, _) in itertools.combinations(neutral, 2):
                if d1[0] == d2[0] == 'ret': continue
                try: t3 = f2(t1)
                except Exception: t3 = None
                if t3 and t3 != t1 and t3 != text: pairs.append(((d1[0] + '+' + d2[0], d1[1] + ' + ' + d2[1]), None, t3))
            pairs = pairs[:a.max_pairs]
            res = compile_all(a, va, [t for _, _, t in pairs]); rec['compiled'] += len(pairs); tried += len(pairs)
            cands = [(d, f, t, j) for (d, f, t), j in zip(pairs, res) if j and j['verdict'] != 'compile-error']
            best = pick(cands, base, text, acceptable, rank, better_bytes if quick else None)
        if best:
            d, _, t2, j = best
            rec['steps'].append({'piece': [h['lo'], h['hi']], 'by': d[1], 'family': d[0], 'edits': [base['edits'], j['edits']], 'tried': tried})
            say('  piece L%s-%s: %s -> %d edits (%d tried)' % (h['lo'], h['hi'], d[1], j['edits'], tried))
            text, base = t2, j
            trail.append((text, base, len(rec['steps']))); moved_since = True
            if base['verdict'] not in lf.DONE and not settled():
                text, base, moved = global_pass(text, base)
                if moved: trail.append((text, base, len(rec['steps'])))
        else:
            skipped.add(h['listing'])
            say('  piece L%s-%s: nothing of %d variants helped' % (h['lo'], h['hi'], tried))
    # a quick search only looks at bytes, a full one lets a step of an untestable function through. Before the result may replace the C, it must behave at least as well as the C it
    # replaces: step back to the last state that does (a byte-exact one needs no check)
    if a.behave and text != original and base['verdict'] not in lf.DONE:
        if behaved not in BEHAVES: behaved = behaves(original)
        text, base = original, trail[0][1]
        for t2, j, done in reversed(trail[1:]):
            verdict = behaves(t2)
            # (a registers-only difference counts as right by itself: what replaces it must be proven, not just partly run)
            need = 'ok' if trail[0][1]['verdict'] == 'regs_only' and j['verdict'] != 'regs_only' else behaved
            proven = verdict == 'ok' or all(s['family'] in HARMLESS for s in rec['steps'][:done])
            if BEHAVES.get(verdict, 0) >= BEHAVES[need] and proven:
                text, base, accepted_behavior = t2, j, verdict
                break
            rec['unsafe'] = rec.get('unsafe', 0) + 1
        if text == original: say('  the byte gains changed what it does: kept the original C')
    rec['best'] = score(base)
    if text != original:
        apart = isolate(a, ext, original, text, own, lf.source_file_of(os.path.join(a.tree, 'manifest.jsonl'), va))
        if apart is None:
            text, rec['best'], rec['isolate'] = original, rec['start'], 'a file-private function keeps its signature'
        elif apart != text:
            j = lf.recomp(a.module, a.tree, va, [apart])[0]
            if j and rank(j) == rank(base): text = apart
            else: text, rec['best'], rec['isolate'] = original, rec['start'], (j or {}).get('error', 'different code')
    rec['result_key'] = text_key(a, text)
    if accepted_behavior:
        rec['best']['behavior'] = accepted_behavior
    rec['quick'] = quick
    rec['seconds'] = round(time.time() - t0)
    os.makedirs(a.out_dir, exist_ok=True)
    candidate_path = os.path.join(a.out_dir, '%X.c' % va)
    if not quick or text != original:
        with open(candidate_path + '.tmp', 'w', encoding='latin1', errors='replace') as candidate_file:
            candidate_file.write(text)
        os.replace(candidate_path + '.tmp', candidate_path)
    elif os.path.exists(candidate_path):   # no result of this run; when it is the C now in place, <VA>.applied.c goes on saying whose edit that is
        with open(candidate_path, encoding='latin1') as kept: earlier = kept.read()
        if split_region(earlier)[1].strip() == split_region(original)[1].strip(): os.replace(candidate_path, candidate_path[:-2] + '.applied.c')
        else: os.unlink(candidate_path)
    # what the search started from: whoever applies the result can tell that nobody edited the function meanwhile
    with open(os.path.join(a.out_dir, '%X.start.c' % va), 'w', encoding='latin1', errors='replace') as start_file:
        start_file.write(original)
    json.dump(rec, open(os.path.join(a.out_dir, '%X.json' % va), 'w'), indent=1)
    say('DONE %s/%d -> %s/%d, %d compiled, %ds' % (rec['start']['verdict'], rec['start']['edits'], base['verdict'], base['edits'], rec['compiled'], rec['seconds']))
    return rec

def pick(cands, base, text, acceptable, rank, better_bytes):
    def net(c):   # a big net win (the total drops by at least twice what it breaks) counts too, behaviour-gated
        j = c[3]
        if better_bytes:
            return j['verdict'] in lf.DONE or better_bytes(j, base)
        r = lf.regress(j, base)
        return lf.progress(j, base, c[2], text) or (r and j['edits'] <= base['edits'] - max(4, 2 * r))
    ok = sorted((c for c in cands if net(c)), key=lambda c: rank(c[3]))
    for c in ok[:4]:
        if acceptable(c[2], c[3]):
            return c
    return None


def sweep(a):
    """Build the whole tree once under the other optimisation goal and compare it (seconds, against hours of one-function
    compiles): which functions that alone fixes, and how close the others get. {va: row}, empty when the build fails."""
    work = os.path.join(a.tree, 'build', 'sweep'); rows = os.path.join(work, 'rows.json')
    flags = ' '.join({'/O1': '/O2', '/O2': '/O1'}.get(f, f) for f in a.cflags)
    if flags == ' '.join(a.cflags): return {}
    print('Trying %s on the whole module' % ('/O1' if a.speed_default else '/O2'), flush=True)
    os.makedirs(work, exist_ok=True)
    for cmd in ([lf.RM, 'msvcbuild', a.tree, work, '--jobs', str(max(a.j, 4)), '--flags', flags],
                [lf.RM, 'bytecmp', a.module, a.tree, os.path.join(work, 'obj'), '--rows', rows]):
        r = subprocess.run(cmd, capture_output=True, text=True, errors='replace')
        if r.returncode:
            print('  sweep skipped: %s' % (r.stderr.strip().split('\n')[-1][:200]), flush=True)
            return {}
    try: return {int(r['va']): r for r in json.load(open(rows))}
    except (OSError, ValueError): return {}


def compiler_made(a):
    """Functions no source line stands for: C++ cleanup and catch code cut out of its function (from the unwind data)."""
    r = subprocess.run([lf.RM, 'sdk', 'funclets', a.module, '--csv'], capture_output=True, text=True, errors='replace')
    try: base = int(json.load(open(os.path.join(a.tree, 'meta.json')))['base'], 16)
    except (OSError, ValueError, KeyError): return set()
    out = set()
    for l in r.stdout.split('\n')[1:]:
        if re.match(r'0x[0-9A-Fa-f]+,', l): out.add(base + int(l.split(',')[0], 16))
    return out


def repair(a):
    """An earlier version changed the signature of file-private functions too, and the compiler then rejects their whole file.
    Put back the C each one had (edits/<RVA>.base.c)."""
    try: base = int(json.load(open(os.path.join(a.tree, 'meta.json')))['base'], 16)
    except (OSError, ValueError, KeyError): return
    for kept in glob.glob(os.path.join(a.tree, 'edits', '*.base.c')):
        edit = kept[:-7] + '.c'
        try: now, before = (open(p, encoding='latin1', newline='').read() for p in (edit, kept))
        except OSError: continue
        if not return_type_only(now, before): continue
        va = base + int(os.path.basename(edit)[:-2], 16)
        path = os.path.join(a.tree, lf.source_file_of(os.path.join(a.tree, 'manifest.jsonl'), va) or '')
        src = open(path, encoding='latin1', newline='').read() if os.path.isfile(path) else ''
        if src.count(now.strip()) != 1: continue
        with open(path + '.tmp', 'w', encoding='latin1', newline='') as f: f.write(src.replace(now.strip(), before.strip()))
        os.replace(path + '.tmp', path); os.replace(edit, edit[:-2] + '.old.c'); os.remove(kept)
        print('0x%X: put back its earlier C (its new return type contradicts its declaration)' % va, flush=True)
    for path in glob.glob(os.path.join(a.tree, 'src', '*.c')):
        text = new = open(path, encoding='latin1', newline='').read()
        for name in re.findall(r'^#define (\w+) \1__rm$', text, re.M):
            if not re.search(r'^static [^;{}\n]*\b%s\(' % name, text, re.M): continue
            apart = re.search(r'^(?:#pragma optimize\("\w", on\)\n)?#pragma comment\(linker, "/alternatename:%s=%s__rm"\)\n(?:.*\n)*?#undef %s\n(?:[^\n]*\b%s\([^\n]*;\n)?' % ((name,) * 4), new, re.M)
            va = apart and [int(x, 16) for x in re.findall(r'^/\* RM:fn 0x([0-9A-F]+) \*/$', new[:apart.start()], re.M)][-1:]
            if not va: continue
            kept = os.path.join(a.tree, 'edits', '%08X' % (va[0] - base))
            try: old = open(kept + '.base.c', encoding='latin1', newline='').read()
            except OSError: continue
            new = new[:apart.start()] + old.rstrip('\n') + '\n' + new[apart.end():]
            with open(kept + '.c', 'w', encoding='latin1', newline='') as f: f.write(old)
            print('0x%X: put back its earlier C (a file-private function keeps its signature)' % va[0], flush=True)
        if new != text:
            with open(path + '.tmp', 'w', encoding='latin1', newline='') as f: f.write(new)
            os.replace(path + '.tmp', path)


ANNOTATION = re.compile(r'/\* .*\*/$|RM_PROBE\(|RM_EHA$|RM_GS\(|RM_GS_STRICT_ON$')

def return_type_only(edit, before):
    """The edit changes nothing but the return type: every other file declares the old one, and C++ rejects the definition."""
    e, b = edit.strip().split('\n'), before.strip().split('\n')
    sig = re.compile(r'^(.*?)\b(__fastcall|__cdecl|__stdcall|__vectorcall)\b(.*)$')
    m, n = sig.match(e[0]), sig.match(b[0])
    return bool(m and n and m.group(1) != n.group(1) and m.group(3) == n.group(3) and e[1:] == b[1:])


def split_region(text):
    """(annotation lines, definition, what follows it) of a function's region -- the emitter's own rule (EmitWrite.cpp DefinitionOf)."""
    ls = text.split('\n'); i = 0
    while i < len(ls) and ANNOTATION.match(ls[i]): i += 1
    j = next((k for k in range(i, len(ls)) if ls[k] == 'RM_GS_STRICT_OFF'), len(ls))
    return ls[:i], '\n'.join(ls[i:j]), ls[j:]


def unproven(a, va):
    """Did a search put more into this function than edits that cannot change what it does?"""
    for d in ('autovar', 'autovar-quick'):
        try: steps = json.load(open(os.path.join(a.tree, d, '%X.json' % va))).get('steps') or []
        except (OSError, ValueError, AttributeError): continue
        if any(s.get('family') not in HARMLESS for s in steps): return True
    return False


def undo_wrong(a, rows):
    """Earlier results that do not do what the original does (the behaviour check has become stricter since): put back the C each
    started from. Only what auto-fix itself wrote: an edit a person made or changed stays. Returns the functions to search again."""
    try: base = int(json.load(open(os.path.join(a.tree, 'meta.json')))['base'], 16)
    except (OSError, ValueError, KeyError): return set()
    read = lambda p: open(p, encoding='latin1', newline='').read()
    undone = set()
    for r in rows:
        if r.get('exact_reloc') or r.get('exact') or r.get('regs_only') or r.get('behave') not in BEHAVES or r['behave'] == 'ok': continue
        va = int(r['va'])
        if r['behave'] != 'differs' and not unproven(a, va): continue
        edit = os.path.join(a.tree, 'edits', '%08X' % (va - base))
        try: now, before = read(edit + '.c'), read(edit + '.base.c')
        except OSError: continue
        mine = False
        for d, name in ((d, n) for d in ('autovar', 'autovar-quick') for n in ('%X.c', '%X.applied.c')):
            try: mine = mine or split_region(read(os.path.join(a.tree, d, name % va)))[1].strip() == now.strip()
            except OSError: pass
        path = os.path.join(a.tree, lf.source_file_of(os.path.join(a.tree, 'manifest.jsonl'), va) or '')
        if not mine or not os.path.isfile(path): continue
        src = read(path)
        if src.count(now.strip()) != 1: continue
        with open(path + '.tmp', 'w', encoding='latin1', newline='') as f: f.write(src.replace(now.strip(), before.strip()))
        os.replace(path + '.tmp', path)
        os.replace(edit + '.c', edit + '.old.c'); os.remove(edit + '.base.c')
        undone.add(va)
    if undone: print('%d earlier results do not behave like the original: put back the C they started from' % len(undone), flush=True)
    return undone


def completed_addresses(summary, current=None, review=False):
    """Read checkpoints, dropping only an interrupted final write. With `current` (va -> key of its C now) a function is
    done only if that C is what the search started from or what it ended with. A review search stops at the first C that behaves
    the same, a quick one never looks for that: neither counts as the other's."""
    done = set()
    with open(summary, 'rb+') as history:
        while True:
            offset = history.tell()
            line = history.readline()
            if not line:
                break
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except (json.JSONDecodeError, UnicodeDecodeError):
                if line.endswith(b'\n'):
                    raise
                history.seek(offset)
                history.truncate()
                break
            exact = (record.get('best') or {}).get('verdict') in lf.DONE
            if not record.get('error') and record.get('start') and (exact or bool(record.get('review')) == review):
                va = int(record['va'], 16)
                if (record.get('best') or {}).get('verdict') == 'compile-error':   # nothing was searched
                    done.discard(va)
                elif current is None or (record.get('key') and current(va) in (record['key'], record.get('result_key'))):
                    done.add(va)
                else:
                    done.discard(va)
            if not line.endswith(b'\n'):
                history.write(b'\n')
                break
    return done


def stop_workers():
    import multiprocessing
    for p in multiprocessing.active_children(): p.kill()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--module', required=True); ap.add_argument('--tree', required=True); ap.add_argument('vas', nargs='*')
    ap.add_argument('--rows', help='census rows.json: take every function that is not byte-exact but behaves ok')
    ap.add_argument('--min-sim', type=float, default=0.9, help='with --rows: only functions at least this similar (default 0.9)')
    ap.add_argument('--max-insns', type=int, default=200, help='with --rows: only functions this small (default 200 instructions)')
    ap.add_argument('--limit', type=int, default=0); ap.add_argument('-j', type=int, default=1)
    ap.add_argument('--no-pairs', dest='pairs', action='store_false'); ap.add_argument('--pair-pool', type=int, default=24)
    ap.add_argument('--max-pairs', type=int, default=200)
    ap.add_argument('--no-behave', dest='behave', action='store_false'); ap.add_argument('--out-dir')
    ap.add_argument('--quick', action='store_true', help='search all nonexact compiled rows by bytes alone, and check behavior once, on the result')
    ap.add_argument('--review', action='store_true', help='with --rows: only functions not shown to behave like the original (of --vas-file, if given), each until one version does')
    ap.add_argument('--vas-file', help='a file of addresses (whitespace separated)')
    ap.add_argument('--resume', action='store_true', help='skip functions already in <out-dir>/summary.jsonl')
    ap.add_argument('--budget-s', type=int, default=600, help='stop searching a function after this many seconds (default 600)')
    a = ap.parse_args()
    a.quick = a.quick or a.review
    a.tree = os.path.abspath(os.path.expanduser(a.tree))
    a.out_dir = a.out_dir or os.path.join(a.tree, 'autovar-quick' if a.quick else 'autovar')
    make = os.path.join(a.tree, 'Makefile')
    try: a.cflags = next((l[10:].split() for l in open(make, encoding='utf-8', errors='replace') if l.startswith('CFLAGS ?= ')), [])
    except OSError: a.cflags = []
    a.speed_default = '/O2' in a.cflags
    a.c_files = c_language_files(a)
    a.context = context_key(a)
    if a.quick: repair(a)
    vas = [int(v, 0) for v in a.vas]; behaved = {}; library = set(); undone = set()
    try:   # functions whose published source already gives the original's bytes (tools/libmatch): nothing left to search
        for l in open(os.path.join(a.tree, 'library', 'matches.jsonl')):
            m = json.loads(l)
            if m.get('exact'): library.add(int(m['va'], 16))
    except OSError: pass
    if a.rows:
        queue = {int(v, 0) for v in open(a.vas_file).read().split()} if a.review and a.vas_file else None
        if a.quick: undone = undo_wrong(a, json.load(open(a.rows)))
        for r in json.load(open(a.rows)):
            behaved[int(r['va'])] = None if int(r['va']) in undone else r.get('behave')
            if r.get('exact_reloc') or r.get('exact') or not (r.get('ni_orig') or 0) or int(r['va']) in library:
                continue
            if a.review and (int(r['va']) not in queue if queue is not None else r.get('regs_only') or r.get('behave') == 'ok'): continue
            if a.quick or (r.get('behave') in ('ok', 'partial') and (r.get('sim') or 0) >= a.min_sim
                           and r['ni_orig'] <= a.max_insns):
                vas.append((r.get('ni_orig') or 0, int(r['va'])))
        vas = [v for _, v in sorted(x if isinstance(x, tuple) else (0, x) for x in vas)]
    if a.vas_file and not (a.review and a.rows): vas += [int(v, 0) for v in open(a.vas_file).read().split()]
    vas = list(dict.fromkeys(vas))
    summary = os.path.join(a.out_dir, 'summary.jsonl')
    if a.resume and os.path.exists(summary):
        def current(va):
            try: return text_key(a, lf.region_of(a.tree, va))
            except BaseException: return None
        done_ = completed_addresses(summary, current, a.review)
        vas = [v for v in vas if v not in done_ or v in undone]
    if a.limit: vas = vas[:a.limit]
    print('%d functions' % len(vas), flush=True)
    if a.rows and a.review:   # what is known to be wrong first, small before big
        at = {int(r['va']): r for r in json.load(open(a.rows))}
        vas.sort(key=lambda va: (at.get(va, {}).get('behave') != 'differs', at.get(va, {}).get('ni_orig') or 0))
    elif a.rows and len(vas) >= 200:
        # likely wins first: what the other optimisation goal alone fixes, then the closest and smallest
        made = compiler_made(a); other = sweep(a); mine = {int(r['va']): r for r in json.load(open(a.rows))}
        def order(va):
            o, m = other.get(va, {}), mine.get(va, {})
            sim = max(o.get('sim') or 0, m.get('sim') or 0)
            # last: what only the compiler itself writes, C++ cleanup code and `this` adjusting jumps
            settled = m.get('sim') == 1 and m.get('ni_orig') == m.get('ni_new') and (m.get('ni_orig') or 0) <= 4 and m.get('orig') != m.get('new')
            settled = settled or (m.get('ni_orig') or 9) <= 2 or va in made
            return (settled, not o.get('exact_reloc'), round((1 - sim) * (m.get('ni_orig') or 0)), m.get('ni_orig') or 0)
        vas.sort(key=order)
    os.makedirs(a.out_dir, exist_ok=True)
    with open(summary, 'a') as log:
        tally = {'done': 0, 'failed': 0}
        def done(rec):
            tally['done'] += 1; tally['failed'] += bool(rec.get('error'))
            if tally['done'] == tally['failed'] == 24:   # nothing works: say why now, not after thousands of functions
                print('stopped: the first 24 functions all failed: %s' % rec['error'], file=sys.stderr, flush=True)
                stop_workers(); os._exit(1)
            record = json.dumps({k: rec.get(k) for k in ('va', 'name', 'start', 'best', 'compiled', 'seconds', 'steps', 'error', 'key', 'result_key', 'unsafe', 'review')})
            log.write(record + '\n')
            log.flush()
            print('[autovar-result] ' + record, flush=True)
        if a.j <= 1:
            for v in vas: done(fix_one(a, v, behaved.get(v)))
        else:
            with ProcessPoolExecutor(a.j) as ex:
                pending = [ex.submit(fix_one, a, va, behaved.get(va)) for va in vas]
                for future in as_completed(pending):
                    done(future.result())

if __name__ == '__main__':
    main()
