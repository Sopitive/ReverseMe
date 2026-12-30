#!/usr/bin/env python3
"""project_cli.py -- the persistent, multi-class hybrid project (docs/HYBRID.md "Project layout"):
functions grouped into user-named classes, one shared source file per class, accumulated across many runs
instead of handed to `hybrid` fresh every time. `reverseme hybrid project ...` is the normal way to run this.

    project_cli.py init    <project-dir> <module> --dll <path>
    project_cli.py class-add <project-dir> <name> [--desc TEXT]
    project_cli.py add     <project-dir> <class> <function> [<function> ...]
    project_cli.py status  <project-dir>
    project_cli.py build   <project-dir> --out <path>

Every subcommand but `init` takes `--reverseme <path>` (default: alongside this script's own tools/ root's
build/reverseme, else "reverseme" on PATH) and, the first time, provisions its own REVERSEME_ROOT/
REVERSEME_ANNOT_DIR under the project directory (never the user's real annotation store) unless
--reverseme-root/--annot-dir say otherwise.
"""
import json
import os
import subprocess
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
from rmh.symbols import Syms
from rmh.toolchain import c_to_asm
from rmh.asmparse import parse_asm
from rmh.unit import Unit, STATUS_CANDIDATE, STATUS_BUILT
from rmh.project import Project, ProjectError


def default_reverseme():
    for cand in (os.path.join(HERE, "..", "..", "build", "reverseme"),):
        if os.path.exists(cand):
            return os.path.abspath(cand)
    return "reverseme"


def provision_env(project, module, module_path, reverseme_root, annot_dir):
    root = reverseme_root or os.path.join(project.dir, "root")
    annot = annot_dir or os.path.join(project.dir, "annot")
    os.makedirs(os.path.join(root, ".reverseme"), exist_ok=True)
    os.makedirs(annot, exist_ok=True)
    dllpaths = os.path.join(root, ".reverseme", "dllpaths.txt")
    line = "%s\t%s\n" % (module, module_path)
    existing = open(dllpaths).read() if os.path.exists(dllpaths) else ""
    if line not in existing:
        with open(dllpaths, "a") as f:
            f.write(line)
    env = dict(os.environ, REVERSEME_ROOT=root, REVERSEME_ANNOT_DIR=annot)
    return env


def cmd_init(args):
    project_dir, module = args.project_dir, args.module
    if not args.dll:
        print("init: --dll <path to the module, a scratch copy -- never the original> is required", file=sys.stderr)
        return 2
    p = Project(project_dir)
    try:
        p.init(module, args.dll)
    except ProjectError as e:
        print("init: %s" % e, file=sys.stderr)
        return 2
    print("initialised %s for %s (%s)" % (project_dir, module, os.path.abspath(args.dll)))
    return 0


def cmd_class_add(args):
    p = Project(args.project_dir)
    try:
        p.add_class(args.name, args.desc or "")
    except ProjectError as e:
        print("class-add: %s" % e, file=sys.stderr)
        return 2
    print("class %r created: %s" % (args.name, p.get_class(args.name).src_path))
    return 0


def cmd_add(args):
    p = Project(args.project_dir)
    try:
        meta = p.load()
    except ProjectError as e:
        print("add: %s" % e, file=sys.stderr)
        return 2
    env = provision_env(p, meta["module"], meta["module_path"], args.reverseme_root, args.annot_dir)
    ok = True
    for fn in args.functions:
        try:
            result = p.add_function(args.reverseme, args.class_name, fn, env=env)
            print("  %-28s %s" % (fn, result))
        except ProjectError as e:
            print("  %-28s FAILED: %s" % (fn, e), file=sys.stderr)
            ok = False
    return 0 if ok else 1


def _resolve_and_classify(reverseme_bin, module, module_path, env, names):
    r = subprocess.run([reverseme_bin, "funcs", module, "--all", "--dll", module_path],
                        env=env, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError("funcs --all failed: %s" % (r.stdout + r.stderr)[-1000:])
    pe = PE(open(module_path, "rb").read())
    funcs_all = read_funcs_from_text(r.stdout, pe.base)
    by_name = {n: (rva, size) for rva, size, n in funcs_all}
    view = ImageView(pe, [(rva, size) for rva, size, n in funcs_all])
    facts = Facts()
    results = {}
    for n in names:
        if n not in by_name:
            results[n] = (None, None, [("not-found", "no function named %r" % n)])
            continue
        rva, size = by_name[n]
        reasons = classify(view, facts, rva)
        results[n] = (rva, size, reasons)
    return pe, funcs_all, results


def read_funcs_from_text(text, base):
    import re
    out = []
    pat = re.compile(r"^\s*0x([0-9A-Fa-f]+)\s+(\S+)\s+\S+\+0x[0-9A-Fa-f]+\s+(\d+) b")
    for ln in text.splitlines():
        m = pat.match(ln)
        if m:
            out.append((int(m.group(1), 16) - base, int(m.group(3)), m.group(2).rstrip("?")))
    return out


def cmd_status(args):
    p = Project(args.project_dir)
    try:
        meta = p.load()
    except ProjectError as e:
        print("status: %s" % e, file=sys.stderr)
        return 2
    env = provision_env(p, meta["module"], meta["module_path"], args.reverseme_root, args.annot_dir)
    pairs = p.status(args.reverseme)
    if not pairs:
        print("no classes / functions yet (`class-add` then `add`)")
        return 0
    pe, funcs_all, results = _resolve_and_classify(args.reverseme, meta["module"], meta["module_path"], env,
                                                    [fn for _, fn in pairs])
    print("== %s (%s) ==" % (meta["module"], args.project_dir))
    by_class = {}
    for cls, fn in pairs:
        by_class.setdefault(cls, []).append(fn)
    for cls in sorted(by_class):
        print("class %s  (%s)" % (cls, p.get_class(cls).src_path))
        for fn in by_class[cls]:
            rva, size, reasons = results[fn]
            if reasons:
                print("  %-28s refused: %s" % (fn, "; ".join("%s (%s)" % r for r in reasons)))
            else:
                print("  %-28s ok  rva=0x%X  size=%d" % (fn, rva, size))
    ok_count = sum(1 for _, fn in pairs if not results[fn][2])
    print("%d of %d function(s) takeable; %d class(es)" % (ok_count, len(pairs), len(by_class)))
    return 0


def cmd_build(args):
    p = Project(args.project_dir)
    try:
        meta = p.load()
    except ProjectError as e:
        print("build: %s" % e, file=sys.stderr)
        return 2
    env = provision_env(p, meta["module"], meta["module_path"], args.reverseme_root, args.annot_dir)
    module, module_path = meta["module"], meta["module_path"]
    pairs = p.status(args.reverseme)
    if not pairs:
        print("build: no classes / functions yet", file=sys.stderr)
        return 2

    pe, funcs_all, results = _resolve_and_classify(args.reverseme, module, module_path, env,
                                                    [fn for _, fn in pairs])
    syms = Syms(funcs_all)
    syms.map = {n: r for r, s, n in funcs_all}
    syms_tsv = os.path.join(p.decomp_dir, "syms.tsv")
    if os.path.exists(syms_tsv):
        syms.load_tsv(syms_tsv)

    workdir = os.path.join(p.dir, "build")
    os.makedirs(workdir, exist_ok=True)
    rmx = Area("rmx")
    units = []
    by_class = {}
    for cls, fn in pairs:
        by_class.setdefault(cls, []).append(fn)

    for cls, fns in sorted(by_class.items()):
        src = p.get_class(cls).src_path
        s_path = os.path.join(workdir, "%s.s" % cls)
        text = c_to_asm(src, [p.decomp_dir], "-O0", s_path)
        cfuncs, rest = parse_asm(text)
        name_to_fi = {f.name: i for i, f in enumerate(cfuncs)}
        sizes = probe(cfuncs, rest, workdir, cls + "_probe")
        class_units = []
        for fn in fns:
            rva, size, reasons = results[fn]
            if reasons:
                u = Unit(0, rva or 0, fn, size or 0)
                u.class_name = cls
                u.refuse(reasons)
                units.append(u)
                continue
            if fn not in name_to_fi:
                u = Unit(0, rva, fn, size)
                u.class_name = cls
                u.refuse([("not-compiled", "class %s's src.c has no function named %s" % (cls, fn))])
                units.append(u)
                continue
            u = Unit(name_to_fi[fn], rva, fn, size)
            u.class_name = cls
            pe_for_extent = pe
            view = ImageView(pe_for_extent, [(r, s) for r, s, n in funcs_all])
            end, pad = view.extent(rva)
            u.original_span = pad - rva
            units.append(u)
            class_units.append(u)
        if class_units:
            plan_all(class_units, cfuncs, rest, sizes, rmx, workdir, cls + "_plan")

    pe2 = PE(open(module_path, "rb").read())
    changes = apply_units(pe2, units, syms, rmx, workdir, "build")
    built = [u for u in units if u.status == STATUS_BUILT]

    ok = True
    if built:
        pe3 = PE(finalize(pe2))
        for rva, (before, after) in changes.items():
            if pe3.read(rva, len(after)) != after or before == after:
                ok = False
        table = read_table(pe3)
        if table != sorted(table) or any(table[i][1] > table[i + 1][0] for i in range(len(table) - 1)):
            ok = False
        for b, e, uw in table:
            if not (uw & 1):
                try:
                    Unwind(pe3, uw)
                except Exception:
                    ok = False

    report = {"module": module, "out": args.out if (built and ok) else None,
              "classes": {cls: [{"name": u.name, "status": u.status, "strategy": u.strategy,
                                  "bytes": [c.size for c in u.chunks] if u.chunks else None,
                                  "reason": ["%s: %s" % r for r in u.reason] or None}
                                 for u in units if u.class_name == cls] for cls in by_class}}
    if built and ok:
        with open(args.out, "wb") as f:
            f.write(finalize(pe2))

    if args.json:
        print(json.dumps(report))
    else:
        for cls in sorted(by_class):
            print("class %s" % cls)
            for u in units:
                if u.class_name == cls:
                    print("  " + u.describe())
        if not built:
            print("nothing to write: every function was refused or failed to build")
        elif not ok:
            print("BUILT BUT REFUSED TO WRITE: a safety check failed -- see above")
        else:
            print("wrote %s (%d function(s) across %d class(es))" % (args.out, len(built), len(by_class)))
    return 0 if (built and ok) else 1


def main():
    import argparse
    ap = argparse.ArgumentParser(prog="project_cli.py")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init")
    s.add_argument("project_dir")
    s.add_argument("module")
    s.add_argument("--dll", required=True)
    s.set_defaults(func=cmd_init)

    s = sub.add_parser("class-add")
    s.add_argument("project_dir")
    s.add_argument("name")
    s.add_argument("--desc", default="")
    s.set_defaults(func=cmd_class_add)

    s = sub.add_parser("add")
    s.add_argument("project_dir")
    s.add_argument("class_name")
    s.add_argument("functions", nargs="+")
    s.add_argument("--reverseme", default=default_reverseme())
    s.add_argument("--reverseme-root", default=None)
    s.add_argument("--annot-dir", default=None)
    s.set_defaults(func=cmd_add)

    s = sub.add_parser("status")
    s.add_argument("project_dir")
    s.add_argument("--reverseme", default=default_reverseme())
    s.add_argument("--reverseme-root", default=None)
    s.add_argument("--annot-dir", default=None)
    s.set_defaults(func=cmd_status)

    s = sub.add_parser("build")
    s.add_argument("project_dir")
    s.add_argument("--out", required=True)
    s.add_argument("--reverseme", default=default_reverseme())
    s.add_argument("--reverseme-root", default=None)
    s.add_argument("--annot-dir", default=None)
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_build)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
