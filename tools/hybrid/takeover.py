#!/usr/bin/env python3
"""takeover.py -- the hybrid pipeline's command-line entry point: take over one or more functions of a module,
on a COPY, by compiling a source file over the top of their original byte span (or, when the recompile is
bigger, falling through into a jmp to the rest in newly appended executable space -- a jmp-hook only when not
even the original function's first basic block fits). See docs/HYBRID.md for the design and what each
strategy means; `reverseme hybrid` (src/HybridVerb.h) is the normal way to run this.

Usage (same shape `reverseme hybrid` invokes it with):
    python3 -I takeover.py <module.dll> <funcs.txt> <src.c> <out.dll> --functions f1,f2,... \\
            [--syms <emit tree's syms.tsv>] [--map <lld-link /MAP, a stand-in when there is no syms.tsv>] \\
            [--report <path.json>] [--json]

<funcs.txt> is `reverseme funcs <module> --all` output (rva/name/size for every function `reverseme` already
knows). Never run on a real module without --out pointing somewhere OTHER than the original file -- this
script does not check that itself; the caller (src/HybridVerb.h) refuses to invoke it that way without
--apply.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from rmh.areas import Area
from rmh.build import apply_units
from rmh.classify import Facts, classify
from rmh.image import ImageView
from rmh.pdata import read_table, Unwind
from rmh.peimg import PE
from rmh.pewrite import finalize
from rmh.plan import plan_all, probe
from rmh.symbols import read_funcs, Syms
from rmh.toolchain import c_to_asm
from rmh.asmparse import parse_asm
from rmh.unit import Unit, STATUS_CANDIDATE, STATUS_BUILT


def read_map_data_symbols(path, base):
    """lld-link /MAP rows: `  sec:off  name  va  object`. A stand-in for an emit tree's syms.tsv "data" rows
    when there is none (docs/HYBRID.md "Not built yet")."""
    import re
    out, row = {}, re.compile(r"^\s*[0-9a-fA-F]{4}:[0-9a-fA-F]+\s+(\S+)\s+([0-9a-fA-F]{16})\s")
    for line in open(path):
        m = row.match(line)
        if m:
            out[m.group(1)] = int(m.group(2), 16) - base
    return out


def main(argv):
    if len(argv) < 5:
        print(__doc__, file=sys.stderr)
        return 2
    dll_path, funcs_txt, src_path, out_path = argv[1:5]
    opts = {}
    args = argv[5:]
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("--functions", "--syms", "--map", "--report") and i + 1 < len(args):
            opts[a[2:]] = args[i + 1]
            i += 2
        elif a == "--json":
            opts["json"] = True
            i += 1
        else:
            print("takeover: unknown argument %r" % a, file=sys.stderr)
            return 2
    functions = [f for f in opts.get("functions", "").split(",") if f]
    if not functions:
        print("takeover: --functions name[,name...] is required", file=sys.stderr)
        return 2

    data = open(dll_path, "rb").read()
    pe = PE(data)
    base = pe.base
    funcs_all = read_funcs(funcs_txt, base)
    by_name = {n: (r, s) for r, s, n in funcs_all}
    missing = [f for f in functions if f not in by_name]
    if missing:
        print("takeover: not in %s: %s" % (os.path.basename(dll_path), ", ".join(missing)), file=sys.stderr)
        return 2

    view = ImageView(pe, [(r, s) for r, s, n in funcs_all])
    facts = Facts()
    syms = Syms(funcs_all)
    syms.map = {n: r for r, s, n in funcs_all}
    if "syms" in opts:
        syms.load_tsv(opts["syms"])                             # merges into syms.map in place
    if "map" in opts:
        syms.map.update(read_map_data_symbols(opts["map"], base))

    units, workdir = [], os.path.dirname(os.path.abspath(out_path)) or "."
    workdir = os.path.join(workdir, ".rmh_" + os.path.basename(out_path) + ".work")
    os.makedirs(workdir, exist_ok=True)
    for name in functions:
        rva, size = by_name[name]
        u = Unit(len(units), rva, name, size)
        reasons = classify(view, facts, rva)
        if reasons:
            u.refuse(reasons)
        else:
            end, pad = view.extent(rva)
            u.original_span = pad - rva
        units.append(u)

    s_path = os.path.join(workdir, "cand.s")
    text = c_to_asm(src_path, [], "-O0", s_path)
    cfuncs, rest = parse_asm(text)
    name_to_fi = {f.name: i for i, f in enumerate(cfuncs)}
    for u in units:
        if u.status == STATUS_CANDIDATE:
            if u.name not in name_to_fi:
                u.refuse([("not-compiled", "%s has no function named %s" % (src_path, u.name))])
            else:
                u.fi = name_to_fi[u.name]

    sizes = probe(cfuncs, rest, workdir, "probe")
    rmx = Area("rmx")
    plan_all(units, cfuncs, rest, sizes, rmx, workdir, "plan")

    pe2 = PE(bytes(data))
    changes = apply_units(pe2, units, syms, rmx, workdir, "build")
    built = [u for u in units if u.status == STATUS_BUILT]

    ok = True
    if built:
        pe3 = PE(finalize(pe2))
        why = []   # each failed safety check, said (the report used to say only "a check failed")
        for rva, (before, after) in changes.items():
            if pe3.read(rva, len(after)) != after: ok = False; why.append("byte-diff: 0x%X does not read back as written (%d bytes)" % (rva, len(after)))
            elif before == after: ok = False; why.append("byte-diff: 0x%X unchanged by its patch" % rva)
        table = read_table(pe3)
        if table != sorted(table): ok = False; why.append("exception table: not sorted")
        for i in range(len(table) - 1):
            if table[i][1] > table[i + 1][0]:
                ok = False; why.append("exception table: [0x%X,0x%X) overlaps [0x%X,0x%X)" % (table[i][0], table[i][1], table[i + 1][0], table[i + 1][1]))
        for b, e, uw in table:
            if not (uw & 1):
                try:
                    Unwind(pe3, uw)
                except Exception as ex:
                    ok = False; why.append("unwind: entry [0x%X,0x%X) unwind 0x%X does not parse (%s)" % (b, e, uw, ex))
        for w in why[:40]: print("  SAFETY " + w)
        if len(why) > 40: print("  SAFETY ... %d more" % (len(why) - 40))

    report = {"module": os.path.basename(dll_path), "out": out_path if (built and ok) else None,
              "functions": [{"name": u.name, "status": u.status, "strategy": u.strategy,
                              "bytes": [c.size for c in u.chunks] if u.chunks else None,
                              "reason": ["%s: %s" % r for r in u.reason] or None} for u in units]}
    if built and ok:
        with open(out_path, "wb") as f:
            f.write(finalize(pe2))

    if opts.get("json"):
        print(json.dumps(report))
    else:
        print("== %s ==" % report["module"])
        for u in units:
            print("  " + u.describe())
        if not built:
            print("nothing to write: every requested function was refused or failed to build")
        elif not ok:
            print("BUILT BUT REFUSED TO WRITE: a safety check (byte-diff / exception table) failed -- see above")
        else:
            print("wrote %s (%d function(s) taken over)" % (out_path, len(built)))
    if "report" in opts:
        with open(opts["report"], "w") as f:
            json.dump(report, f)
    return 0 if (built and ok) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
