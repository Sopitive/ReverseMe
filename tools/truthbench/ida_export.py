"""IDA 9.3 / Hex-Rays export for the truthbench: pseudocode plus IDA's own declaration of every object
each function references, so the text can be compiled as IDA wrote it.

    IDADIR=~/ida-pro-9.3 ~/.cache/reverseme/idavenv/bin/python tools/truthbench/ida_export.py \
        <exe> --rvas rvas.txt --out ida.jsonl --types ida_types.h [--db-dir DIR] [--i64 existing.i64]

<exe> is analysed into a fresh database in --db-dir (default: beside --out) and that pristine analysis is
saved there for the next run (the forced starts are not saved); --i64 opens a COPY of an existing database
(never saved back). The PE has no debug directory (build.sh
zeroes it) and the PDB is not beside it, so IDA cannot load it; `-Opdb:off` is passed as well.
Every listed RVA is made a function start when IDA has none there (`native: false` in the record); a
start inside another function's chunk is split off first. One JSON line per RVA:
  rva, name, native, proto, pseudocode, decls [{name, ea, kind: func|import|data, decl}], helpers [names],
  error
--types: IDA's local types (print_decls), the header every unit includes.
"""
import argparse, json, os, shutil, sys, time


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("exe"); ap.add_argument("--rvas", required=True); ap.add_argument("--out", required=True)
    ap.add_argument("--types", required=True); ap.add_argument("--db-dir"); ap.add_argument("--i64")
    a = ap.parse_args()
    rvas = [int(l.split()[0], 16) for l in open(a.rvas) if l.strip() and not l.startswith("#")]
    d = a.db_dir or os.path.dirname(os.path.abspath(a.out))
    os.makedirs(d, exist_ok=True)
    if a.i64:
        db = os.path.join(d, os.path.basename(a.i64))
        shutil.copyfile(a.i64, db)
        analyse = False
    elif os.path.exists(os.path.join(d, os.path.basename(a.exe) + ".i64")):
        db = os.path.join(d, os.path.basename(a.exe) + ".i64")      # this exporter's own earlier analysis
        analyse = False
    else:
        db = os.path.join(d, os.path.basename(a.exe))
        shutil.copyfile(a.exe, db)
        analyse = True
    import idapro
    t0 = time.time()
    if idapro.open_database(db, run_auto_analysis=analyse, args="-Opdb:off") != 0:
        sys.exit("ida_export: cannot open " + db)
    import ida_auto, ida_funcs, ida_hexrays, ida_lines, ida_name, ida_nalt, ida_segment, ida_typeinf, idc
    ida_auto.auto_wait()
    if not ida_hexrays.init_hexrays_plugin():
        sys.exit("ida_export: no Hex-Rays")
    base = ida_nalt.get_imagebase()
    native = {}
    for r in rvas:
        ea = base + r
        f = ida_funcs.get_func(ea)
        native[r] = f is not None and f.start_ea == ea
        if native[r]:
            continue
        if f is not None and f.start_ea != ea:
            if ida_funcs.get_fchunk(ea) is not None and ida_funcs.get_fchunk(ea).start_ea == ea and f.start_ea != ea:
                ida_funcs.remove_func_tail(f, ea)
            elif not ida_funcs.is_func_tail(ida_funcs.get_fchunk(ea)):
                ida_funcs.set_func_end(f.start_ea, ea)
        ida_funcs.add_func(ea)
    ida_auto.auto_wait()
    sys.stderr.write("ida_export: %s open+analysis %.1fs, %d of %d starts native\n"
                     % (db, time.time() - t0, sum(native.values()), len(rvas)))
    # IDA's local types, as C
    try:
        n = ida_typeinf.get_ordinal_limit()
    except AttributeError:
        n = ida_typeinf.get_ordinal_qty(None) + 1
    flags = getattr(ida_typeinf, "PDF_INCL_DEPS", 1) | getattr(ida_typeinf, "PDF_DEF_FWD", 2)
    decls = idc.print_decls(",".join(str(i) for i in range(1, n)), flags) or ""
    with open(a.types, "w") as f:
        f.write("/* IDA local types (print_decls) */\n" + decls + "\n")

    def is_import(ea):
        s = ida_segment.getseg(ea)
        return s is not None and (s.type == ida_segment.SEG_XTRN or ida_segment.get_segm_name(s) in (".idata", "extern"))

    def tprint(tif, name):
        try:
            return tif._print(name, ida_typeinf.PRTYPE_1LINE)
        except Exception:
            return None

    class V(ida_hexrays.ctree_visitor_t):
        def __init__(self):
            super().__init__(ida_hexrays.CV_FAST)
            self.objs, self.helpers = {}, set()

        def visit_expr(self, e):
            if e.op == ida_hexrays.cot_obj:
                ea = e.obj_ea
                if ea not in self.objs:
                    self.objs[ea] = (ida_lines.tag_remove(e.print1(None)), e.type)
            elif e.op == ida_hexrays.cot_helper:
                self.helpers.add(e.helper)
            return 0

    def one(r):
        ea = base + r
        rec = {"rva": r, "name": ida_name.get_name(ea), "native": native[r], "proto": "", "pseudocode": "",
               "decls": [], "helpers": [], "error": None}
        f = ida_funcs.get_func(ea)
        if f is None or f.start_ea != ea:
            rec["error"] = "no function at the rva"
            return rec
        try:
            cf = ida_hexrays.decompile(ea, None, ida_hexrays.DECOMP_NO_WAIT)
        except Exception as ex:
            rec["error"] = "decompile failed: %s" % ex
            return rec
        if cf is None:
            rec["error"] = "decompile returned None"
            return rec
        rec["proto"] = ida_lines.tag_remove(cf.print_dcl())
        rec["pseudocode"] = "\n".join(ida_lines.tag_remove(sl.line) for sl in cf.get_pseudocode())
        v = V()
        v.apply_to(cf.body, None)
        for oea, (printed, tif) in sorted(v.objs.items()):
            if oea == ea:
                continue
            g = ida_funcs.get_func(oea)
            imp = is_import(oea)
            kind = "import" if imp else "func" if (g is not None and g.start_ea == oea) else "data"
            own = ida_typeinf.tinfo_t()
            if kind == "func" and ida_nalt.get_tinfo(own, oea):
                tif = own
            elif kind == "data" and (ida_nalt.get_tinfo(own, oea) or ida_typeinf.guess_tinfo(own, oea) == ida_typeinf.GUESS_FUNC_OK):
                tif = own       # the item's own (or guessed) type: an `off_` array, not its decayed pointer
            elif kind == "func":
                g_cf = None
                try:
                    g_cf = ida_hexrays.decompile(oea, None, ida_hexrays.DECOMP_NO_WAIT)
                except Exception:
                    pass
                if g_cf is not None:
                    tif = g_cf.type
            if printed.startswith("&"):
                printed = printed[1:]
            if printed.startswith(("\"", "L\"")):     # a string object prints as its literal, but an
                printed = ida_name.get_name(oea)       # indexed or cast use prints its name
            d = tprint(tif, printed) if tif is not None and not tif.empty() else None
            if kind == "import" and tif is not None and tif.is_ptr() and tif.get_pointed_object().is_func():
                d = tprint(tif.get_pointed_object(), printed)
            rec["decls"].append({"name": printed, "ea": oea, "kind": kind, "decl": d})
        rec["helpers"] = sorted(v.helpers)
        return rec

    t1, nerr = time.time(), 0
    with open(a.out, "w") as out:
        for r in rvas:
            try:
                rec = one(r)
            except Exception as ex:
                rec = {"rva": r, "name": "", "native": native.get(r), "error": "exporter: %r" % ex}
            nerr += bool(rec.get("error"))
            out.write(json.dumps(rec) + "\n")
    sys.stderr.write("ida_export: %d functions (%d errors) in %.1fs -> %s\n" % (len(rvas), nerr, time.time() - t1, a.out))
    if analyse:            # keep the pristine auto-analysis for the next run: reopen it, re-force the starts
        idapro.close_database(False)
        idapro.open_database(db, run_auto_analysis=True, args="-Opdb:off")
        ida_auto.auto_wait()
        idapro.close_database(True)
    else:
        idapro.close_database(False)


if __name__ == "__main__":
    main()
