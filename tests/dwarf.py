#!/usr/bin/env python3
"""tests/dwarf.py <engine> <workdir> <llvm-dwarfdump> <program>... -- what `dwarf` prints, against LLVM's reader: every function
(address, length, name, types), every struct, union and enum (size, offsets, bit positions, member types, values), every global and
every row of the line tables. Prints one line per program; exit 1 on any difference."""
import re, subprocess, sys, os
ENG, W, DD = sys.argv[1:4]
TAG = re.compile(r'^(0x[0-9a-f]+):(\s+)(DW_TAG_\w+|NULL)'); AT = re.compile(r'^\s+(DW_AT_\w+)\s+\((.*)\)$')

def run(*a, ok=(0,)):
    p = subprocess.run(a, capture_output=True, text=True, errors='replace')
    if p.returncode not in ok: raise SystemExit(f'FAIL  {" ".join(a)}: exit {p.returncode}\n{p.stderr[-2000:]}')
    return p.stdout

SEC = 1 << 60; SIGS = {}
class Die:
    __slots__ = ('off', 'tag', 'at', 'kids', 'up', 'addr')
    def name(s): return (s.at.get('DW_AT_name') or '""')[1:-1]

def load(path, extra=()):
    dies, stack, cur, ver, units, more, sec = {}, [], None, 0, [], None, 0
    addr, at, end = {}, None, 0                                    # .debug_addr, for DW_OP_addrx
    for l in run(DD, '--debug-addr', path).split('\n'):
        m = re.match(r'^Address table header: length = (0x[0-9a-f]+), format = DWARF(\d+)', l)
        if m: at = end + (16 if m[2] == '64' else 8); end += int(m[1], 16) + (12 if m[2] == '64' else 4); addr[at] = []
        elif re.match(r'^0x[0-9a-f]+$', l): addr[at].append(int(l, 16))
    for l in run(DD, '--debug-info', '--debug-types', *extra, path).split('\n'):
        if l.startswith('.debug_types'): sec = SEC
        elif l.startswith('.debug_info'): sec = 0
        m = re.search(r'type_signature = (0x[0-9a-f]+), type_offset = (0x[0-9a-f]+)', l)
        if m: SIGS[int(m[1], 16)] = sec + int(l.split(':')[0], 16) + int(m[2], 16)
        m = TAG.match(l)
        if m:
            more = None
            if m[3] == 'NULL': continue
            d = Die(); d.off, d.tag, d.at, d.kids, d.addr = sec + int(m[1], 16), m[3][7:], {}, [], None; depth = len(m[2]) // 2
            del stack[depth:]
            while len(stack) < depth: stack.append(None)
            d.up = next((x for x in reversed(stack) if x), None); stack.append(d)
            if d.up: d.up.kids.append(d)
            else: units.append(d)
            dies[d.off] = d; cur = d; continue
        m = AT.match(l)
        if m and cur: cur.at[m[1]] = m[2]; more = None; continue
        m = re.match(r'^\s+(DW_AT_\w+)\s+\((.*)$', l)
        if m and cur: more = m[1]; cur.at[more] = m[2]; continue
        if more and cur: cur.at[more] += '\n' + l.strip().rstrip(')'); continue
        m = re.match(r'^0x[0-9a-f]+: (?:Compile|Type|Skeleton|Partial)? ?Unit: .*version = 0x000(\d)', l)
        if m: ver = int(m[1])
    for d in dies.values():
        if d.tag == 'variable' and 'DW_OP_addrx' in d.at.get('DW_AT_location', ''):
            u = d
            while u.up: u = u.up
            d.addr = addr.get(num(u.at.get('DW_AT_addr_base', '8')))
    return dies, units

def num(s): return int(s.split()[0], 0)
def refof(s, d): return (d.off & SEC) + int(re.match(r'(?:cu \+ 0x[0-9a-f]+ => \{)?(0x[0-9a-f]+)', s)[1], 16)
def typename(s): m = re.search(r'"(.*)"$', s, re.S); return m[1] if m else None

class Truth:
    def __init__(s, path, extra=()):
        s.d, s.units = load(path, extra)
        s.all = list(s.d.values()); s.byTypedef = {}
        for d in s.all:                                    # `typedef struct { } name;`
            if d.tag == 'typedef' and 'DW_AT_type' in d.at: s.byTypedef.setdefault(refof(d.at['DW_AT_type'], d), d)
    def link(s, d, k):
        for _ in range(9):
            if k in d.at: return d.at[k]
            l = d.at.get('DW_AT_abstract_origin') or d.at.get('DW_AT_specification')
            if not l: return None
            d = s.d.get(refof(l, d))
            if not d: return None
    def full(s, d):
        l = d.at.get('DW_AT_specification') or d.at.get('DW_AT_abstract_origin')
        if l and refof(l, d) in s.d: return s.full(s.d[refof(l, d)])
        n = d.name(); g = d.at.get('DW_AT_signature')
        if not n and g and SIGS.get(num(g)) in s.d: return s.full(s.d[SIGS[num(g)]])
        if not n and d.off in s.byTypedef: return s.full(s.byTypedef[d.off])
        if not n: n = '(anonymous namespace)' if d.tag == 'namespace' else None
        if n is None: return None
        u = d.up
        while u and u.tag not in ('namespace', 'structure_type', 'class_type', 'union_type', 'subprogram', 'enumeration_type', 'module'): u = u.up
        if not u: return n
        o = s.full(u); return n if not o else o + '::' + n
    def ranges(s, d):
        if 'DW_AT_ranges' in d.at: return [(int(a, 16), int(b, 16)) for a, b in re.findall(r'\[(0x[0-9a-f]+), (0x[0-9a-f]+)\)?', d.at['DW_AT_ranges'])]
        if 'DW_AT_low_pc' in d.at and 'DW_AT_high_pc' in d.at: return [(num(d.at['DW_AT_low_pc']), num(d.at['DW_AT_high_pc']))]
        return []

def squash(t):
    t = re.sub(r'\b(struct|class|union|enum) ', '', t); return re.sub(r'\s+', '', t)
def declare(t, n):                                        # llvm-dwarfdump's type text with the name put in its place
    m = re.search(r'\((?:[\w:<>, ]*::)?[*&]+', t)
    if m: return t[:m.end()] + n + t[m.end():]
    i = t.find('[') if '[' in t and '<' not in t else -1
    return t[:i] + n + t[i:] if i >= 0 else t + ' ' + n

bad = 0
def diff(what, a, b, show=6):
    global bad
    x, y = sorted(a - b, key=str)[:show], sorted(b - a, key=str)[:show]
    if x or y: bad += 1; print(f'    {what}: {len(a - b)} only in llvm-dwarfdump, {len(b - a)} only in ours'); [print('      llvm:', i) for i in x]; [print('      ours:', i) for i in y]
    return len(a)

def check(path, dump=None, extra=(), base=0, skip_names=False):
    """dump: the file llvm-dwarfdump reads (a .dwp or a dSYM's inner file), when it is another one"""
    t = Truth(dump or path, extra); out = run(ENG, 'dwarf', path, '--funcs', '--globals', '--types'); before = bad
    secs = []; 
    for l in run('llvm-readobj', '-S', '--expand-relocs', path).split('Section {')[1:]:
        g = lambda k: (re.search(k + r': (\S+)', l) or [0, '0'])[1]
        if 'SHF_EXECINSTR' in l: secs.append((int(g('Address'), 0), int(g('Address'), 0) + int(g('Size'), 0)))
        elif 'IMAGE_SCN_MEM_EXECUTE' in l: secs.append((base + int(g('VirtualAddress'), 0), base + int(g('VirtualAddress'), 0) + int(g('VirtualSize'), 0)))
        elif 'SomeInstructions' in l: secs.append((int(g('Address'), 0), int(g('Address'), 0) + int(g('Size'), 0)))
    live = lambda a: any(x <= a < y for x, y in secs)
    # functions
    want, got = {}, {}
    for d in t.all:
        if d.tag != 'subprogram' or 'DW_AT_declaration' in d.at: continue
        r = t.ranges(d)
        if not r or not live(r[0][0]): continue
        n = t.full(d) or ''
        want.setdefault(r[0][0] - base, set()).add((r[0][1] - r[0][0], n))
    for m in re.finditer(r'^  0x([0-9A-F]{8,}) +(\d+)  (?!  part of)(?:static )?(.*)$', out.split('\n  globals\n')[0], re.M): got[int(m[1], 16)] = (int(m[2]), m[3])
    nf = diff('function addresses', set(want), set(got))
    wrong = [(hex(a), want[a], got[a]) for a in want if a in got and not any(got[a][0] == n and (skip_names or squash(w) + '(' in squash(got[a][1])) for n, w in want[a])]
    if wrong: globals()['bad'] += 1; print(f'    {len(wrong)} functions differ in length or name'); [print('     ', w) for w in wrong[:6]]
    # types
    ours, enums, cur = {}, {}, None
    for l in out.split('\n  types\n')[1].split('\n'):
        m = re.match(r'^  (struct|union) (.*)  // size 0x([0-9A-F]+)$', l)
        if m: cur = []; ours.setdefault(re.sub(r'__\d+$', '', m[2]), []).append((int(m[3], 16), cur)); continue
        m = re.match(r'^  enum (.*) : .* \{  // size 0x([0-9A-F]+)$', l)
        if m: cur = []; enums.setdefault(re.sub(r'__\d+$', '', m[1]), []).append((int(m[2], 16), cur)); continue
        m = re.match(r'^      \+0x([0-9A-F]+)(?::(-?\d+))?  (.*)$', l)
        if m and cur is not None:
            s = re.sub(r'  // (base class|when the .*)$', '', m[3]); b = None
            if m[2] is not None: s, b = s.rsplit(' : ', 1)
            cur.append((int(m[1], 16) * 8 + int(m[2] or 0), int(b) if b else None, squash(re.sub(r'(?<=\w)__\d+(?=[ *&\[>,])', '', s)))); continue
        m = re.match(r'^      (\S+) = (-?\d+)$', l)
        if m and cur is not None: cur.append((m[1], int(m[2]) & (1 << 64) - 1))
    A, B, nm = set(), set(), 0
    def size(d):
        for _ in range(20):
            if 'DW_AT_byte_size' in d.at: return num(d.at['DW_AT_byte_size'])
            if 'DW_AT_type' not in d.at: return 0
            d = t.d.get(refof(d.at['DW_AT_type'], d))
            if not d: return 0
        return 0
    def rows(d):
        for k in d.kids:
            if k.tag == 'variant_part':
                c = k.at.get('DW_AT_discr')
                if c: m = t.d[refof(c, k)]; yield 8 * num(m.at.get('DW_AT_data_member_location', '0')), None, '*'
                for v in k.kids:
                    if v.tag == 'variant': yield from rows(v)
            if k.tag not in ('member', 'inheritance') or 'DW_AT_external' in k.at or 'DW_AT_declaration' in k.at: continue
            loc = k.at.get('DW_AT_data_member_location', '0'); m = re.search(r'DW_OP_plus_uconst (0x[0-9a-f]+)$', loc)
            if m: loc = m[1]
            if not re.match(r'^(0x[0-9a-f]+|\d+)$', loc): continue          # a virtual base
            o, b = num(loc) * 8, None
            if 'DW_AT_bit_size' in k.at:
                b = num(k.at['DW_AT_bit_size'])
                if 'DW_AT_data_bit_offset' in k.at: o += num(k.at['DW_AT_data_bit_offset'])
                elif 'DW_AT_bit_offset' in k.at: o += size(k) * 8 - num(k.at['DW_AT_bit_offset']) - b
            ty = typename(k.at.get('DW_AT_type', ''))
            if ty and ty.startswith('void *'):                       # LLVM before 20 prints this for a pointer to a type in a type unit; a real `void *` names no type
                p = t.d.get(refof(k.at['DW_AT_type'], k))
                if p and p.tag == 'pointer_type' and 'DW_AT_type' in p.at: ty = None
            yield o, b, (squash(declare(ty, k.name())) if ty and not re.search(r'\(unnamed|(^|::)(structure|union|enumeration|class|struct|enum)[ *\[\]0-9]*$', ty) else '*')
    E, F = set(), set()
    for d in t.all:
        if d.tag == 'enumeration_type' and 'DW_AT_declaration' not in d.at and 'DW_AT_signature' not in d.at and t.full(d):
            E.add((t.full(d), size(d), tuple((k.name(), num(k.at['DW_AT_const_value']) & (1 << 64) - 1) for k in d.kids if k.tag == 'enumerator')))
        if d.tag not in ('structure_type', 'class_type', 'union_type') or 'DW_AT_declaration' in d.at or 'DW_AT_signature' in d.at: continue
        n = t.full(d)
        if not n: continue
        A.add((n, num(d.at.get('DW_AT_byte_size', '0')), tuple((o, b, x) for o, b, x in rows(d))))
    for n, v in enums.items():
        for z, c in v:
            if n.find('unnamed_') < 0: F.add((n, z, tuple(c)))
    # type text is compared after the spelling differences of the two tools are evened out; where llvm gives none only places count
    def even(x): return re.sub(r'decltype\(nullptr\)', 'nullptr_t', x) if 'decltype' in x else re.sub(r'\(anonymousnamespace\)::|volatile|const|[\w$]+::|\(void\)|unnamed_\w+|\(unnamed\w*at[^)]*\)|restrict', lambda m: '()' if m[0] == '(void)' else '', x)
    def bare(x):
        while re.search(r'<[^<>]*>', x): x = re.sub(r'<[^<>]*>', '', x)
        return sorted(x)
    same = (lambda x, y: x == y or bare(x) == bare(y) or '(' in y) if skip_names else (lambda x, y: x == y or y.endswith('::' + x))     # Rust: llvm adds type arguments and has no syntax for its pointers
    L, M = {}, {}
    for n, z, r in A: L.setdefault((n, z, tuple((o, b) for o, b, _ in r)), set()).add(tuple(even(x) if x != '*' else '*' for _, _, x in r)); nm += len(r)
    for n, v in ours.items():
        for z, c in v:
            k = (n, z, tuple((o, b) for o, b, _ in c))
            if 'unnamed_' in n and k not in L: continue
            M.setdefault(k, set()).add(tuple(even(x) for _, _, x in c))
    ns = diff('struct layouts', set(L), set(M)); ne = diff('enums', E, F); texts = 0
    for k in L:
        for a in M.get(k, ()):
            if not any(all(x == '*' or same(x, y) for x, y in zip(b, a)) for b in L[k]):
                texts += 1
                if texts < 5: b = next(iter(L[k])); print('      member text:', k[0], [(x, y) for x, y in zip(b, a) if x != y and x != '*'][:3])
    if texts: globals()['bad'] += 1; print(f'    {texts} structs with other member types or names')
    # globals
    G = set(); H = {int(m[1], 16) for m in re.finditer(r'^  0x([0-9A-F]{8,})  ', out.split('\n  globals\n')[1].split('\n  types\n')[0], re.M)}
    for d in t.all:
        if d.tag != 'variable': continue
        loc = d.at.get('DW_AT_location', ''); m = re.match(r'^DW_OP_addr(x?) (0x[0-9a-f]+)(, DW_OP_plus_uconst 0x[0-9a-f]+)?$', loc)
        if not m: continue
        v = int(m[2], 16)
        if m[1]: v = d.addr[v]
        v += int(m[3].split()[-1], 16) if m[3] else 0
        if v > base and t.full(d): G.add(v - base)
    ng = diff('global addresses', {hex(x) for x in G}, {hex(x) for x in H})
    # line rows: address, file name, line
    R, S, names, run_, tab = [], [], {}, [], None
    for l in run(DD, '--debug-line', path if not dump or dump.endswith('.dwp') else dump).split('\n'):
        m = re.match(r'^file_names\[\s*(\d+)\]:', l)
        if m: tab = int(m[1]); continue
        if l.startswith('Line table prologue') or l.startswith('debug_line['): names = {}
        m = re.match(r'^\s+name: "(.*)"$', l)
        if m and tab is not None: names[tab] = os.path.basename(m[1]); continue
        m = re.match(r'^0x([0-9a-f]{8,})\s+(\d+)\s+\d+\s+(\d+)\s+\d+\s+\d+\s+(.*)$', l)
        if m:
            if 'end_sequence' in m[4]:
                if run_ and live(run_[0][0]): R += run_
                run_ = []
            else: run_.append((int(m[1], 16), names.get(int(m[3]), '?'), int(m[2])))
    for m in re.finditer(r'^  0x([0-9A-F]{8,})  (.*):(\d+)$', run(ENG, 'dwarf', path, '--lines').split('\n  lines\n')[1], re.M): S.append((int(m[1], 16) + base, os.path.basename(m[2]), int(m[3])))
    if sorted(R) != sorted(S): diff('line rows', set(R), set(S)); globals()['bad'] += 1; print(f'    line rows: llvm {len(R)}, ours {len(S)}')
    print(f'{"ok  " if bad == before else "FAIL"}  {os.path.basename(path)}: {nf} functions, {ns} struct layouts with {nm} members, {ne} enums, {ng} globals, {len(R)} line rows', flush=True)

if __name__ == '__main__':
    for p in sys.argv[4:]:
        f, *o = p.split(','); o = dict(x.split('=', 1) for x in o)
        check(f, o.get('dump'), tuple(o.get('extra', '').split()), int(o.get('base', '0'), 0), 'skip' in o)
    sys.exit(bad != 0)
