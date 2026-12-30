#!/usr/bin/env python3
"""
select_corpus.py -- regenerate tools/corpus/<binary>.txt from an IDA database.

    ~/.cache/reverseme/idavenv/bin/python tools/corpus/select_corpus.py \
        --idb bins/reach_tag_test.exe.i64 --out tools/corpus/reach_tag_test.txt [--seed 1624]

Opens a COPY of the database (same cache as tools/ref_ida.py).  Deterministic for
a given database + seed.  See tools/corpus/README.
"""
import argparse
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import ref_ida  # noqa: E402  (resolve_db / copy logic)

BUCKETS = [  # (label, lo, hi, count)
    ("size<64", 0, 64, 30),
    ("size64-256", 64, 256, 75),
    ("size256-1K", 256, 1024, 90),
    ("size1K-4K", 1024, 4096, 75),
    ("size4K+", 4096, 1 << 30, 30),
]
HARD_PER_CAT = 4
MUST = [(0x678780, "tail_call must (object_create, ends in jmp)"),
        (0x3D1F20, "large_stack must (0x28C8 frame, format strings, indirect call)")]

FP_MN = {"addss", "subss", "mulss", "divss", "sqrtss", "addps", "mulps", "subps", "divps",
         "addsd", "mulsd", "subsd", "divsd", "sqrtsd", "minss", "maxss", "cvtsi2ss", "cvttss2si",
         "comiss", "ucomiss", "shufps", "dpps", "rsqrtss", "rcpss", "andps", "xorps",
         "vaddss", "vmulss", "vsubss", "vdivss", "vfmadd231ss", "vfmadd213ss"}
BIT_MN = {"shl", "shr", "sar", "rol", "ror", "bt", "bts", "btr", "btc", "bsf", "bsr", "and",
          "or", "xor", "not", "lzcnt", "tzcnt", "popcnt", "shld", "shrd", "andn"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--idb", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--seed", type=int, default=1624)
    ap.add_argument("--scan", type=int, default=12000, help="functions feature-scanned for hard cases")
    a = ap.parse_args()

    import idapro
    db, analyse, _ = ref_ida.resolve_db(a.idb)
    idapro.open_database(db, run_auto_analysis=analyse)
    import ida_bytes, ida_frame, ida_funcs, ida_hexrays, ida_nalt, ida_name, ida_ua, idaapi, idautils
    import ida_xref, ida_segment
    try:
        import ida_tryblks
    except ImportError:
        ida_tryblks = None
    ida_hexrays.init_hexrays_plugin()
    base = ida_nalt.get_imagebase()

    funcs = []
    for ea in idautils.Functions():
        f = ida_funcs.get_func(ea)
        if f.flags & (ida_funcs.FUNC_THUNK | ida_funcs.FUNC_LIB):
            continue
        nm = ida_name.get_name(ea)
        if nm.startswith(("j_", "__imp_", "_guard", "__security", "_CxxThrow")):
            continue
        size = f.end_ea - f.start_ea
        if size <= 5:
            continue
        funcs.append((ea, size, f))
    sys.stderr.write("eligible functions: %d\n" % len(funcs))

    def decompiles(ea):
        try:
            return ida_hexrays.decompile(ea) is not None
        except Exception:
            return False

    rng = random.Random(a.seed)
    chosen = {}  # ea -> category
    for label, lo, hi, cnt in BUCKETS:
        pool = sorted(ea for ea, sz, _ in funcs if lo <= sz < hi)
        rng.shuffle(pool)
        got = 0
        for ea in pool:
            if got >= cnt:
                break
            if ea in chosen or not decompiles(ea):
                continue
            chosen[ea] = label
            got += 1
        sys.stderr.write("%s: %d/%d (pool %d)\n" % (label, got, cnt, len(pool)))

    # ---- hard cases: feature-scan a seeded subset of mid-size functions
    cand = sorted(ea for ea, sz, _ in funcs if 48 <= sz < 16384)
    rng2 = random.Random(a.seed + 1)
    rng2.shuffle(cand)
    cand = cand[:a.scan]
    feats = {}
    for ea in cand:
        f = ida_funcs.get_func(ea)
        n = fp = bit = icall = memdisp = sw = 0
        disps = set()
        strs = 0
        fmt = 0
        last = None
        for h in idautils.Heads(f.start_ea, f.end_ea):
            insn = ida_ua.insn_t()
            if ida_ua.decode_insn(insn, h) <= 0:
                continue
            n += 1
            mn = insn.get_canon_mnem()
            last = (h, insn.itype, mn)
            if mn in FP_MN:
                fp += 1
            if mn in BIT_MN:
                bit += 1
            if mn == "call" and insn.Op1.type in (idaapi.o_phrase, idaapi.o_displ, idaapi.o_reg):
                icall += 1
            if idaapi.get_switch_info(h) is not None:
                sw += 1
            for op in insn.ops:
                if op.type == idaapi.o_void:
                    break
                if op.type == idaapi.o_displ and op.reg not in (4, 5):  # not rsp/rbp
                    disps.add((op.reg, op.addr))
            for x in idautils.DataRefsFrom(h):
                if ida_bytes.is_strlit(ida_bytes.get_flags(x)):
                    strs += 1
                    s = ida_bytes.get_strlit_contents(x, -1, ida_nalt.STRTYPE_C) or b""
                    if b"%" in s:
                        fmt += 1
        tail = False
        if last is not None and last[2] == "jmp":
            for x in idautils.CodeRefsFrom(last[0], 0):
                g = ida_funcs.get_func(x)
                if g is not None and g.start_ea == x and x != f.start_ea:
                    tail = True
        seh = False
        if ida_tryblks is not None:
            tb = ida_tryblks.tryblks_t()
            seh = ida_tryblks.get_tryblks(tb, ida_funcs.get_func(ea)) > 0 if hasattr(ida_tryblks, "get_tryblks") else False
        frsize = f.frsize
        feats[ea] = dict(n=n, fp=fp, bit=bit, icall=icall, disps=len(disps), sw=sw, strs=strs,
                         fmt=fmt, tail=tail, seh=seh, frsize=frsize, size=f.end_ea - f.start_ea)

    def pick(cat, key, ok):
        pool = [ea for ea, ft in feats.items() if ok(ft) and ea not in chosen]
        pool.sort(key=lambda e: (-key(feats[e]), e))
        top = pool[:HARD_PER_CAT * 6]
        r = random.Random(a.seed + sum(map(ord, cat)))
        r.shuffle(top)
        got = 0
        for ea in top:
            if got >= HARD_PER_CAT:
                break
            if not decompiles(ea):
                continue
            chosen[ea] = cat
            got += 1
        sys.stderr.write("%s: %d (pool %d)\n" % (cat, got, len(pool)))

    pick("switch", lambda f: f["sw"], lambda f: f["sw"] > 0 and f["size"] < 6000)
    pick("float_sse", lambda f: f["fp"] / max(f["n"], 1), lambda f: f["fp"] >= 8)
    pick("indirect_vtable", lambda f: f["icall"], lambda f: f["icall"] >= 3 and f["size"] < 4000)
    pick("tail_call", lambda f: -f["size"], lambda f: f["tail"] and f["size"] >= 64)
    pick("large_stack", lambda f: -f["size"], lambda f: f["frsize"] > 0x1000)
    pick("struct_heavy", lambda f: f["disps"] / max(f["n"], 1), lambda f: f["disps"] >= 25 and f["size"] < 3000)
    pick("string_fmt", lambda f: f["fmt"], lambda f: f["fmt"] >= 3 and f["size"] < 4000)
    pick("bit_manip", lambda f: f["bit"] / max(f["n"], 1), lambda f: f["bit"] >= 12 and f["n"] >= 30)

    # loops: needs the ctree -- decompile seeded candidates until 4 with nested loops
    got = 0
    for ea in cand:
        if got >= HARD_PER_CAT:
            break
        if ea in chosen or not (200 <= feats[ea]["size"] < 3000):
            continue
        try:
            cf = ida_hexrays.decompile(ea)
        except Exception:
            continue

        class LV(ida_hexrays.ctree_visitor_t):
            def __init__(s):
                super().__init__(ida_hexrays.CV_PARENTS)
                s.maxd = 0
                s.kinds = set()

            def visit_insn(s, i):
                if i.op in (ida_hexrays.cit_for, ida_hexrays.cit_while, ida_hexrays.cit_do):
                    d = 1 + sum(1 for p in s.parents if p is not None and
                                p.op in (ida_hexrays.cit_for, ida_hexrays.cit_while, ida_hexrays.cit_do))
                    s.maxd = max(s.maxd, d)
                    s.kinds.add(i.op)
                return 0
        v = LV()
        v.apply_to(cf.body, None)
        if v.maxd >= 2:
            chosen[ea] = "loops_nested"
            got += 1
    sys.stderr.write("loops_nested: %d\n" % got)

    # SEH / C++ EH: functions owning try blocks; prefer real __try/__except (SEH), then C++ EH states
    seh_pool = [ea for ea in cand if feats[ea]["seh"] and 120 <= feats[ea]["size"] < 4000 and ea not in chosen]
    want = {"seh_try": 2, "seh_cxx_eh": 2}
    for ea in seh_pool:
        if not any(want.values()):
            break
        try:
            txt = str(ida_hexrays.decompile(ea))
        except Exception:
            continue
        if "__try" in txt and want["seh_try"]:
            chosen[ea] = "seh_try"
            want["seh_try"] -= 1
        elif "Hidden C++ exception states" in txt and want["seh_cxx_eh"]:
            chosen[ea] = "seh_cxx_eh"
            want["seh_cxx_eh"] -= 1
    # real SEH: walk .pdata, keep functions whose UNWIND_INFO handler is __C_specific_handler
    # (or __GSHandlerCheck_SEH); there are only a handful in reach_tag_test.exe
    handlers = set()
    for hn in ("__C_specific_handler", "__GSHandlerCheck_SEH"):
        h = ida_name.get_name_ea(idaapi.BADADDR, hn)
        if h != idaapi.BADADDR:
            handlers.add(h - base)
    seh_fns = []
    pdata = ida_segment.get_segm_by_name(".pdata")
    if pdata is not None and handlers:
        for e in range(pdata.start_ea, pdata.end_ea - 11, 12):
            beg, uw = ida_bytes.get_dword(e), ida_bytes.get_dword(e + 8)
            if not beg or not uw:
                continue
            u = base + uw
            fl = ida_bytes.get_byte(u) >> 3
            if not fl & 3:  # UNW_FLAG_EHANDLER|UNW_FLAG_UHANDLER
                continue
            cnt = ida_bytes.get_byte(u + 2)
            hrva = ida_bytes.get_dword(u + 4 + 2 * (cnt + (cnt & 1)))
            if hrva in handlers:
                f = ida_funcs.get_func(base + beg)
                if f is not None and f.start_ea not in seh_fns:
                    seh_fns.append(f.start_ea)
    seh_fns.sort()
    for ea in seh_fns:
        if not want["seh_try"]:
            break
        if ea in chosen:
            continue
        # Hex-Rays 9.3 does not render __try/__except for these (scope table is ignored), so
        # the category means "has a C_specific_handler scope table", not "__try in IDA text".
        f = ida_funcs.get_func(ea)
        if not ida_name.get_name(ea).startswith("sub_") or f.end_ea - f.start_ea < 100:
            continue  # skip CRT / trivial wrappers
        if decompiles(ea):
            chosen[ea] = "seh_try"
            want["seh_try"] -= 1
    sys.stderr.write("seh: missing %s (cxx pool %d, C_specific_handler fns %d)\n"
                     % (want, len(seh_pool), len(seh_fns)))

    for rva, why in MUST:
        chosen[base + rva] = why

    order = [b[0] for b in BUCKETS]
    with open(a.out, "w") as o:
        o.write("# ReverseMe decompiler benchmark corpus -- generated by tools/corpus/select_corpus.py\n")
        o.write("# seed=%d  database=%s  (rva  # category)\n" % (a.seed, os.path.basename(a.idb)))
        def k(item):
            ea, cat = item
            c = cat.split()[0]
            return (order.index(c) if c in order else len(order), c, ea)
        for ea, cat in sorted(chosen.items(), key=k):
            o.write("0x%X  # %s\n" % (ea - base, cat))
    sys.stderr.write("wrote %d rvas -> %s\n" % (len(chosen), a.out))
    idapro.close_database(False)


if __name__ == "__main__":
    main()
