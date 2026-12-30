#!/usr/bin/env python3
"""Dump every IDA function with its FUNC_LIB (FLIRT) flag, for tools/sigs_eval.py.

    ~/.cache/reverseme/idavenv/bin/python tools/ida_libfuncs.py <COPY of db.i64> out.json

ALWAYS run it on a COPY: idalib unpacks the database next to itself. Nothing is saved.
Output: {"base":..., "sigs":[FLIRT sets applied], "funcs":[{"rva","size","name","lib","thunk","user","demangled"}]}
"""
import json, os, sys
os.environ.setdefault("IDADIR", os.path.expanduser("~/ida-pro-9.3"))
import idapro
db, out = sys.argv[1], sys.argv[2]
rc = idapro.open_database(db, run_auto_analysis=False)
assert rc == 0, rc
import ida_funcs, ida_name, idaapi, idautils, ida_bytes, ida_nalt
base = idaapi.get_imagebase()
res = []
for ea in idautils.Functions():
    f = ida_funcs.get_func(ea)
    nm = ida_name.get_ea_name(ea)
    fl = ida_bytes.get_flags(ea)
    res.append({"rva": ea - base, "size": f.end_ea - f.start_ea, "name": nm,
                "lib": bool(f.flags & ida_funcs.FUNC_LIB), "thunk": bool(f.flags & ida_funcs.FUNC_THUNK),
                "user": bool(ida_bytes.has_user_name(fl)),
                "demangled": ida_name.get_demangled_name(ea, 0, 0) or ""})
sigs = []
try:
    import ida_funcs as F
    for i in range(F.get_idasgn_qty()):
        d = F.get_idasgn_desc_with_matches(i)
        sigs.append(str(d))
except Exception as e:
    sigs.append("err %s" % e)
json.dump({"base": base, "sigs": sigs, "funcs": res}, open(out, "w"))
print(len(res), sum(1 for r in res if r["lib"]), sigs)
idapro.close_database(save=False)
