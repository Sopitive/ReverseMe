#!/usr/bin/env python3
"""find_bitstream_users.py -- functions of halo3.dll whose first parameter is handed to the c_bitstream writers
(sub_180110FF0 / sub_1801111E0), as a mapping.json for make_mapped_db.py (the benchmark corpus of
tools/typemap/bench_parity.py).  Works on a SCRATCH COPY of the database.

    IDADIR=~/ida-pro-9.3 ~/.cache/reverseme/idavenv/bin/python tools/typemap/find_bitstream_users.py COPY.i64 out.json [N]
"""
import json, os, sys
os.environ.setdefault("IDADIR", os.path.expanduser("~/ida-pro-9.3"))
import idapro
db, out = sys.argv[1], sys.argv[2]
limit = int(sys.argv[3]) if len(sys.argv) > 3 else 300
if os.path.abspath(db).startswith("/mnt/"):
    raise SystemExit("refusing: pass a scratch copy")
idapro.open_database(db, run_auto_analysis=False)
import ida_funcs, ida_hexrays, ida_idaapi, ida_nalt, idautils, ida_ua
base = ida_nalt.get_imagebase()
TARGETS = {base + 0x110FF0, base + 0x1111E0}
SEEDS = set(TARGETS)
res = {}
class V(ida_hexrays.ctree_visitor_t):
    def __init__(self, targets):
        ida_hexrays.ctree_visitor_t.__init__(self, ida_hexrays.CV_FAST)
        self.hit = False; self.targets = targets
    def visit_expr(self, e):
        if e.op == ida_hexrays.cot_call and e.x.op == ida_hexrays.cot_obj and e.x.obj_ea in self.targets and e.a.size() >= 1:
            a0 = e.a[0]
            while a0.op == ida_hexrays.cot_cast:
                a0 = a0.x
            if a0.op == ida_hexrays.cot_var and a0.v.idx == 0:
                self.hit = True
        return 0
seen = set()
frontier = set(TARGETS)
for rnd in range(4):
    callers = set()
    for t in frontier:
        for ref in idautils.CodeRefsTo(t, 0):
            f = ida_funcs.get_func(ref)
            if f and f.start_ea not in seen:
                callers.add(f.start_ea)
    new = set()
    for ea in sorted(callers):
        if len(res) >= limit:
            break
        seen.add(ea)
        try:
            cf = ida_hexrays.decompile(ea)
        except Exception:
            cf = None
        if not cf:
            continue
        v = V(TARGETS | set(res.keys()) | {base + r for r in []})
        v.apply_to(cf.body, None)
        if v.hit:
            res[ea] = {"rva": ea - base, "proto": "__int64 __fastcall f(c_bitstream *packet, __int64 a2, __int64 a3)"}
            new.add(ea)
    print("round", rnd, "callers", len(callers), "hits", len(new))
    if not new or len(res) >= limit:
        break
    frontier = new
res = list(res.values())
json.dump(res, open(out, "w"), indent=0)
print("%d functions pass a1 to the writers (transitively) -> %s" % (len(res), out))
idapro.close_database(save=False)
