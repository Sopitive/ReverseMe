#!/usr/bin/env python3
"""
ref_ida.py -- IDA / Hex-Rays REFERENCE exporter for the decompiler benchmark.

    python3 tools/ref_ida.py --idb bins/reach_tag_test.exe.i64 --out ref.ida.jsonl \
        --rvas 0x678780,0x3D1F20 [--rva-file list.txt] [--append | --skip-existing]

Any python3 works: if `import idapro` fails, the script re-executes itself through
tools/ref_ida.sh, which finds/creates the idalib venv (~/.cache/reverseme/idavenv).

INPUT (--idb)
  * an .i64/.idb       -> a COPY is opened (never the original).
  * an .exe/.dll       -> if <exe>.i64 (or <stem>.i64) sits next to it, a copy of
                          that is opened; otherwise idalib auto-analyses the exe
                          into a cached database (slow once, reused after).
  Copies live in $REVERSEME_CACHE/idb/<key>/ (default ~/.cache/reverseme/idb),
  key = sha16 of the exe when known.  A copy is refreshed when the source
  database's size/mtime changes.  Copies are made with cp --reflink=auto, so on
  btrfs they are instant and free.  The database is closed WITHOUT saving, so a
  copy stays pristine across runs.  A lock file serialises concurrent runs
  (one idalib process per database at a time).

OUTPUT: one JSON object per function, appended as soon as it is produced:
  tool, tool_version, rva (function START rva), req_rva (only if the requested
  rva was not a function start), va, name, size (sum of all chunks), proto,
  ret_type, nparams, params[{name,type}], pseudocode, callees (direct call /
  tail-jmp targets read from the INSTRUCTIONS, rva ints), import_calls (IAT slot
  rvas called through `call [imp]`), call_sites[{site_rva,target_rva,nargs}]
  (from the ctree; target null when indirect; intrinsics carry "helper": name;
  partial-register cast macros like LODWORD()/__ROL4__ are NOT listed), strings (string literals
  referenced in the ctree), constants (sorted unique integer cot_num values that
  are not addresses inside the image), fconstants (float literals), names
  ({global/function identifier: rva}), ctrl {if,while,do,for,switch,goto,
  return,break,continue}, nlvars, error (null or the failure text).

  --skip-existing  (implies --append) skips rvas already present (as rva or
                   req_rva) in --out.  Without --append/--skip-existing, --out is
                   truncated.

QUIRKS (reach_tag_test.exe.i64)
  * almost every function is sub_XXXXXXXXX (VA-based); a few are named
    (imports, CRT, user renames).  Data globals are qword_/dword_/unk_/off_/a<str>.
  * Hex-Rays sometimes calls a function with fewer args than its own prototype
    (it uses the callee's guessed type), so call_sites.nargs != callee nparams.
"""
import argparse
import fcntl
import hashlib
import json
import os
import re
import subprocess
import sys
import time


# Hex-Rays prints partial-register casts as helper "calls"; they are not call sites
CAST_MACRO = re.compile(r"^(S?(LO|HI)(BYTE|WORD|DWORD)|S?BYTE[0-9]+|S?WORD[0-9]+|S?DWORD[0-9]+|"
                        r"__PAIR(16|32|64|128)__|__SPAIR(16|32|64|128)__|COERCE_[A-Z0-9_]+|"
                        r"_mm_cvtsi128_si32|_mm_cvtsi32_si128|__ROL[1248]__|__ROR[1248]__|"
                        r"__CFADD__|__CFSHL__|__CFSHR__|__OFADD__|__OFSUB__|__SETP__|__CFRCL__|"
                        r"__CFRCR__|__OFSUB__|__MKCSHL__|__MKCSHR__)$")


def sha16(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for blk in iter(lambda: f.read(1 << 20), b""):
            h.update(blk)
    return h.hexdigest()[:16]


def cache_root():
    return os.environ.get("REVERSEME_CACHE") or os.path.expanduser("~/.cache/reverseme")


def parse_rvas(args):
    out = []
    toks = []
    if args.rvas:
        toks += args.rvas.replace(",", " ").split()
    if args.rva_file:
        with open(args.rva_file) as f:
            for line in f:
                line = line.split("#", 1)[0].strip()
                if line:
                    toks += line.replace(",", " ").split()
    for t in toks:
        out.append(int(t, 0) if t.lower().startswith("0x") else int(t, 16))
    seen = set()
    res = []
    for r in out:
        if r not in seen:
            seen.add(r)
            res.append(r)
    return res


def refresh_copy(src, dst):
    """Copy src -> dst if dst missing or src changed since the last copy."""
    stamp = dst + ".src"
    st = os.stat(src)
    sig = "%s %d %d" % (os.path.abspath(src), st.st_size, int(st.st_mtime))
    if os.path.exists(dst):
        try:
            if open(stamp).read().strip() == sig:
                return
        except OSError:
            pass
    tmp = dst + ".tmp"
    subprocess.check_call(["cp", "--reflink=auto", src, tmp])
    os.replace(tmp, dst)
    with open(stamp, "w") as f:
        f.write(sig + "\n")


def resolve_db(path):
    """Return (db_path_to_open, needs_analysis, cache_dir)."""
    path = os.path.abspath(path)
    low = path.lower()
    if low.endswith(".i64") or low.endswith(".idb"):
        exe = path[:-4]
        key = sha16(exe) if os.path.isfile(exe) else hashlib.sha256(path.encode()).hexdigest()[:16]
        d = os.path.join(cache_root(), "idb", key)
        os.makedirs(d, exist_ok=True)
        dst = os.path.join(d, os.path.basename(path))
        refresh_copy(path, dst)
        return dst, False, d
    # executable input
    key = sha16(path)
    d = os.path.join(cache_root(), "idb", key)
    os.makedirs(d, exist_ok=True)
    for cand in (path + ".i64", os.path.splitext(path)[0] + ".i64"):
        if os.path.isfile(cand):
            dst = os.path.join(d, os.path.basename(path) + ".i64")
            refresh_copy(cand, dst)
            return dst, False, d
    exe_copy = os.path.join(d, os.path.basename(path))
    if not os.path.exists(exe_copy):
        subprocess.check_call(["cp", "--reflink=auto", path, exe_copy])
    db = exe_copy + ".i64"
    if os.path.exists(db):
        return db, False, d
    return exe_copy, True, d


def existing_rvas(out):
    have = set()
    if not os.path.exists(out):
        return have
    with open(out) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except ValueError:
                continue
            for k in ("rva", "req_rva"):
                if isinstance(o.get(k), int):
                    have.add(o[k])
    return have


# --------------------------------------------------------------------------
def export(args, rvas):
    import idapro  # noqa: F401  (must be imported before ida_* modules)
    db, analyse, cdir = resolve_db(args.idb)

    lockf = open(os.path.join(cdir, ".lock"), "w")
    fcntl.flock(lockf, fcntl.LOCK_EX)

    t0 = time.time()
    rc = idapro.open_database(db, run_auto_analysis=analyse)
    if rc != 0:
        sys.exit("ref_ida: open_database(%s) failed rc=%s" % (db, rc))
    import ida_auto
    import ida_bytes
    import ida_funcs
    import ida_hexrays
    import ida_idp
    import ida_lines
    import ida_nalt
    import ida_name
    import ida_segment
    import ida_typeinf
    import ida_ua
    import ida_xref
    import idaapi
    import idautils

    if analyse:
        ida_auto.auto_wait()
    if not ida_hexrays.init_hexrays_plugin():
        sys.exit("ref_ida: Hex-Rays unavailable")
    sys.stderr.write("ref_ida: opened %s in %.1fs\n" % (db, time.time() - t0))

    base = ida_nalt.get_imagebase()
    ver = "IDA %s / Hex-Rays %s" % (idaapi.get_kernel_version(), ida_hexrays.get_hexrays_version())
    lo = ida_segment.get_first_seg().start_ea
    hi = ida_segment.get_last_seg().end_ea

    def is_addr(v):
        return lo <= v < hi

    def rva_of(ea):
        return ea - base

    def strlit(ea):
        flags = ida_bytes.get_flags(ea)
        if not ida_bytes.is_strlit(flags):
            return None
        st = ida_nalt.get_str_type(ea)
        if st is None or st == idaapi.BADADDR:
            st = ida_nalt.STRTYPE_C
        b = ida_bytes.get_strlit_contents(ea, -1, st)
        if b is None:
            return None
        width = st & 3  # STRWIDTH_1B/2B/4B
        enc = {0: "utf-8", 1: "utf-16-le", 2: "utf-32-le"}.get(width, "utf-8")
        try:
            return b.decode(enc, "replace")
        except Exception:
            return b.decode("latin-1")

    def chunks(f):
        out = []
        it = ida_funcs.func_tail_iterator_t(f)
        ok = it.main()
        while ok:
            c = it.chunk()
            out.append((c.start_ea, c.end_ea))
            ok = it.next()
        return out

    def insn_callees(f):
        callees, imports = [], []
        ranges = chunks(f)

        def inside(ea):
            return any(a <= ea < b for a, b in ranges)

        for a, b in ranges:
            ea = a
            while ea < b:
                insn = ida_ua.insn_t()
                n = ida_ua.decode_insn(insn, ea)
                if n <= 0:
                    ea = ida_bytes.next_head(ea, b)
                    if ea == idaapi.BADADDR:
                        break
                    continue
                is_call = ida_idp.is_call_insn(insn)
                for x in idautils.XrefsFrom(ea, ida_xref.XREF_FAR):
                    if x.iscode:
                        if x.type in (ida_xref.fl_CN, ida_xref.fl_CF):
                            callees.append(rva_of(x.to))
                        elif x.type in (ida_xref.fl_JN, ida_xref.fl_JF) and not inside(x.to):
                            g = ida_funcs.get_func(x.to)
                            if g is not None and g.start_ea == x.to:
                                callees.append(rva_of(x.to))  # tail jump
                    elif is_call or insn.itype == idaapi.NN_jmpni:
                        seg = ida_segment.getseg(x.to)
                        if (seg is not None and seg.type == ida_segment.SEG_XTRN) or \
                                ida_name.get_name(x.to).startswith("__imp_"):
                            imports.append(rva_of(x.to))
                ea += n
        return sorted(set(callees)), sorted(set(imports))

    class V(ida_hexrays.ctree_visitor_t):
        def __init__(self):
            super().__init__(ida_hexrays.CV_FAST)
            self.calls = []
            self.strings = []
            self.consts = set()
            self.fconsts = set()
            self.names = {}
            self.ctrl = dict.fromkeys(
                ("if", "while", "do", "for", "switch", "goto", "return", "break", "continue"), 0)

        def visit_insn(self, i):
            m = {ida_hexrays.cit_if: "if", ida_hexrays.cit_while: "while", ida_hexrays.cit_do: "do",
                 ida_hexrays.cit_for: "for", ida_hexrays.cit_switch: "switch",
                 ida_hexrays.cit_goto: "goto", ida_hexrays.cit_return: "return",
                 ida_hexrays.cit_break: "break", ida_hexrays.cit_continue: "continue"}
            k = m.get(i.op)
            if k:
                self.ctrl[k] += 1
            return 0

        def visit_expr(self, e):
            op = e.op
            if op == ida_hexrays.cot_call:
                x = e.x
                while x.op == ida_hexrays.cot_cast:
                    x = x.x
                tgt = None
                helper = None
                if x.op == ida_hexrays.cot_helper:
                    helper = x.helper
                    if CAST_MACRO.match(helper):
                        return 0  # LODWORD(x) etc. are casts printed as calls, not calls
                if x.op == ida_hexrays.cot_obj:
                    g = ida_funcs.get_func(x.obj_ea)
                    if g is not None and g.start_ea == x.obj_ea:
                        tgt = rva_of(x.obj_ea)
                site = rva_of(e.ea) if e.ea != idaapi.BADADDR else None
                cs = {"site_rva": site, "target_rva": tgt, "nargs": len(e.a)}
                if helper is not None:
                    cs["helper"] = helper  # compiler intrinsic (__readgsqword, _mm_*, memset...)
                self.calls.append(cs)
            elif op == ida_hexrays.cot_obj:
                ea = e.obj_ea
                nm = ida_name.get_name(ea)
                if nm:
                    self.names[nm] = rva_of(ea)
                s = strlit(ea)
                if s is not None:
                    self.strings.append(s)
            elif op == ida_hexrays.cot_str:
                self.strings.append(e.string)
            elif op == ida_hexrays.cot_num:
                v = e.numval()
                t = e.type
                sz = t.get_size() if t is not None else 8
                if t is not None and t.is_signed() and sz in (1, 2, 4, 8):
                    bits = sz * 8
                    v &= (1 << bits) - 1
                    if v >> (bits - 1):
                        v -= 1 << bits
                if not (v >= 0 and is_addr(v)):
                    self.consts.add(v)
            elif op == ida_hexrays.cot_fnum:
                try:
                    self.fconsts.add(float(e.fpc.fnum._print()))
                except Exception:
                    pass
            return 0

    def tstr(t):
        return t.dstr() if t is not None else ""

    def one(req):
        ea = base + req
        f = ida_funcs.get_func(ea)
        if f is None:
            if ida_funcs.add_func(ea):
                f = ida_funcs.get_func(ea)
        rec = {"tool": "ida", "tool_version": ver, "rva": req, "va": ea, "name": ida_name.get_name(ea),
               "size": 0, "proto": "", "ret_type": "", "nparams": 0, "params": [], "pseudocode": "",
               "callees": [], "import_calls": [], "call_sites": [], "strings": [], "constants": [],
               "fconstants": [], "names": {}, "ctrl": {}, "nlvars": 0, "error": None}
        if f is None:
            rec["error"] = "no function at rva"
            return rec
        start = f.start_ea
        if start != ea:
            rec["req_rva"] = req
            rec["rva"] = rva_of(start)
            rec["va"] = start
            rec["name"] = ida_name.get_name(start)
        rec["size"] = sum(b - a for a, b in chunks(f))
        rec["callees"], rec["import_calls"] = insn_callees(f)
        try:
            cf = ida_hexrays.decompile(start, None, ida_hexrays.DECOMP_NO_WAIT)
        except ida_hexrays.DecompilationFailure as ex:
            rec["error"] = "decompile failed: %s" % ex
            return rec
        except Exception as ex:  # noqa: BLE001
            rec["error"] = "decompile exception: %r" % ex
            return rec
        if cf is None:
            rec["error"] = "decompile returned None"
            return rec
        rec["proto"] = ida_lines.tag_remove(cf.print_dcl())
        ft = ida_typeinf.func_type_data_t()
        if cf.type.get_func_details(ft):
            rec["ret_type"] = tstr(ft.rettype)
        lv = cf.get_lvars()
        params = []
        for i, idx in enumerate(cf.argidx):
            v = lv[idx]
            params.append({"name": v.name, "type": tstr(v.type())})
        rec["params"] = params
        rec["nparams"] = len(params)
        rec["nlvars"] = len(lv)
        rec["pseudocode"] = "\n".join(ida_lines.tag_remove(sl.line) for sl in cf.get_pseudocode())
        vis = V()
        vis.apply_to(cf.body, None)
        rec["call_sites"] = vis.calls
        seen, strs = set(), []
        for s in vis.strings:
            if s not in seen:
                seen.add(s)
                strs.append(s)
        rec["strings"] = strs
        rec["constants"] = sorted(vis.consts)
        rec["fconstants"] = sorted(vis.fconsts)
        rec["names"] = vis.names
        rec["ctrl"] = vis.ctrl
        return rec

    mode = "a" if (args.append or args.skip_existing) else "w"
    n = fails = 0
    t1 = time.time()
    with open(args.out, mode) as out:
        for r in rvas:
            try:
                rec = one(r)
            except Exception as ex:  # noqa: BLE001 -- never lose the line
                rec = {"tool": "ida", "tool_version": ver, "rva": r, "va": base + r, "name": "",
                       "error": "exporter exception: %r" % ex}
            if rec.get("error"):
                fails += 1
            fcntl.flock(out, fcntl.LOCK_EX)
            out.write(json.dumps(rec, ensure_ascii=False) + "\n")
            out.flush()
            fcntl.flock(out, fcntl.LOCK_UN)
            n += 1
            if args.verbose:
                sys.stderr.write("  %#x %s %s\n" % (r, rec.get("name"), rec.get("error") or ""))
    dt = time.time() - t1
    sys.stderr.write("ref_ida: %d functions (%d errors) in %.2fs (%.1f fn/s) -> %s\n"
                     % (n, fails, dt, n / dt if dt > 0 else 0, args.out))
    idapro.close_database(analyse)  # save only a freshly analysed database
    fcntl.flock(lockf, fcntl.LOCK_UN)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--idb", required=True, help=".i64/.idb or the executable")
    ap.add_argument("--out", required=True)
    ap.add_argument("--rvas", help="comma/space separated rvas (hex)")
    ap.add_argument("--rva-file", help="file with one rva per line, '#' comments")
    ap.add_argument("--append", action="store_true")
    ap.add_argument("--skip-existing", action="store_true")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()
    if not os.path.isfile(args.idb):
        ap.error("--idb %s: no such file" % args.idb)
    rvas = parse_rvas(args)
    if not rvas:
        ap.error("no rvas given (--rvas/--rva-file)")
    if args.skip_existing:
        have = existing_rvas(args.out)
        rvas = [r for r in rvas if r not in have]
        if not rvas:
            sys.stderr.write("ref_ida: all requested rvas already in %s\n" % args.out)
            return
    d = os.path.dirname(os.path.abspath(args.out))
    os.makedirs(d, exist_ok=True)
    try:
        import idapro  # noqa: F401
    except ImportError:
        # plain `python3 tools/ref_ida.py ...` (how the C++ compare verb calls us): re-run
        # under the idalib venv via the wrapper, which creates the venv on first use
        if os.environ.get("REF_IDA_REEXEC"):
            sys.exit("ref_ida: cannot import idapro even under the venv")
        os.environ["REF_IDA_REEXEC"] = "1"
        sh = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ref_ida.sh")
        os.execvp("bash", ["bash", sh] + sys.argv[1:])
    export(args, rvas)


if __name__ == "__main__":
    main()
