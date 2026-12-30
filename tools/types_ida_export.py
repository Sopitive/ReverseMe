# types_ida_export.py <idb-copy> <out.jsonl> <n> [seed] -- Hex-Rays ground truth for tools/types_score.py: per function param
# shapes + param-relative accesses (run under the idalib venv: IDADIR=~/ida-pro-9.3 ~/.cache/reverseme/idavenv/bin/python). Opens a COPY; never saves.
import sys, json, random, time
import idapro
idapro.open_database(sys.argv[1], run_auto_analysis=False)
import idautils, ida_funcs, ida_hexrays, ida_typeinf, idaapi, ida_nalt, ida_segment
out = open(sys.argv[2], "w"); N = int(sys.argv[3]); seed = int(sys.argv[4]) if len(sys.argv) > 4 else 1
base = idaapi.get_imagebase()
fns = [ea for ea in idautils.Functions() if not (ida_funcs.get_func(ea).flags & (ida_funcs.FUNC_LIB | ida_funcs.FUNC_THUNK))]
random.Random(seed).shuffle(fns)
fns = fns[:N]
ida_hexrays.init_hexrays_plugin()

def strip(e):
    while e.op == ida_hexrays.cot_cast: e = e.x
    return e

def psize(t):
    if t.is_ptr():
        s = t.get_pointed_object().get_size()
        return s if s not in (0, idaapi.BADSIZE) else 1
    return 1

class V(ida_hexrays.ctree_visitor_t):
    def __init__(self, cf, argmap):
        super().__init__(ida_hexrays.CV_FAST); self.cf = cf; self.argmap = argmap; self.acc = []
    def addr(self, e, d=0):
        if d > 8: return None
        if e.op == ida_hexrays.cot_cast: return self.addr(e.x, d + 1)
        if e.op == ida_hexrays.cot_var:
            i = self.argmap.get(e.v.idx); return None if i is None else (i, 0)
        if e.op in (ida_hexrays.cot_add, ida_hexrays.cot_sub):
            x, y = e.x, e.y
            if strip(x).op == ida_hexrays.cot_num: x, y = y, x
            if strip(y).op != ida_hexrays.cot_num: return None
            a = self.addr(x, d + 1)
            if a is None: return None
            k = strip(y).numval() * psize(x.type)
            if k >= 1 << 63: k -= 1 << 64
            return (a[0], a[1] + (k if e.op == ida_hexrays.cot_add else -k))
        if e.op == ida_hexrays.cot_ref:
            inner = e.x
            if inner.op == ida_hexrays.cot_memptr:
                a = self.addr(inner.x, d + 1); return None if a is None else (a[0], a[1] + inner.m)
            if inner.op == ida_hexrays.cot_idx and strip(inner.y).op == ida_hexrays.cot_num:
                a = self.addr(inner.x, d + 1); return None if a is None else (a[0], a[1] + strip(inner.y).numval() * max(1, inner.type.get_size()))
        return None
    def rec(self, a, e):
        if a is None: return
        t = e.type; sz = t.get_size()
        if sz in (0, idaapi.BADSIZE): sz = 0
        self.acc.append((a[0], a[1], sz, 1 if t.is_floating() else 0, 1 if t.is_ptr() else 0))
    def visit_expr(self, e):
        try:
            if e.op == ida_hexrays.cot_ptr: self.rec(self.addr(e.x), e)
            elif e.op == ida_hexrays.cot_idx and strip(e.y).op == ida_hexrays.cot_num:
                a = self.addr(e.x)
                if a is not None: self.rec((a[0], a[1] + strip(e.y).numval() * max(1, e.type.get_size())), e)
            elif e.op == ida_hexrays.cot_memptr:
                a = self.addr(e.x)
                if a is not None: self.rec((a[0], a[1] + e.m), e)
        except Exception: pass
        return 0

def tdesc(t):
    d = {"t": str(t), "size": t.get_size() if t.get_size() != idaapi.BADSIZE else 0, "ptr": 1 if t.is_ptr() else 0, "float": 1 if t.is_floating() else 0}
    if t.is_ptr():
        p = t.get_pointed_object()
        if p.is_udt(): d["struct"] = p.get_type_name() or str(p); d["ssize"] = p.get_size()
    return d

t0 = time.time(); done = 0
for ea in fns:
    rec = {"rva": ea - base}
    try:
        cf = ida_hexrays.decompile(ea, flags=ida_hexrays.DECOMP_NO_WAIT)
    except Exception as ex:
        cf = None; rec["error"] = str(ex)[:200]
    if cf is None:
        out.write(json.dumps(rec) + "\n"); continue
    lv = cf.get_lvars()
    argmap = {}
    for pos, li in enumerate(cf.argidx): argmap[li] = pos
    rec["params"] = [tdesc(lv[li].type()) for li in cf.argidx]
    ft = ida_typeinf.tinfo_t(); cf.get_func_type(ft)
    rec["ret"] = tdesc(ft.get_rettype())
    v = V(cf, argmap); v.apply_to(cf.body, None)
    rec["acc"] = sorted(set(v.acc))
    out.write(json.dumps(rec) + "\n"); done += 1
    if done % 200 == 0: print(done, "in", round(time.time() - t0), "s", flush=True); out.flush()
out.close()
idapro.close_database(False)
