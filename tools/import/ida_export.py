#!/usr/bin/env python3
"""ReverseMe exporter for IDA: everything in the database, as one `rm-import-v1` JSON file.

Two ways to run it (the same file):

  1. Headless, through idalib (what `reverseme import <module> --from ida <db.i64>` does):

         python ida_export.py <db.i64|db.idb> -o export.json [--only names,types,protos,locals,comments,funcs,bookmarks]

     The database is opened WITHOUT auto-analysis and closed WITHOUT saving, but idalib still
     unpacks the database next to itself: point this at a COPY (the verb copies it for you).

  2. Inside the IDA GUI (no idalib needed):  File > Script file...  and pick this file.
     It writes  <database>.rm-import.json  next to the database and prints the path. Then
         reverseme import <module> --from file <database>.rm-import.json
     Optional: set RM_IMPORT_OUT=<path> and RM_IMPORT_ONLY=names,types,... in IDA's environment,
     or edit OUT / ONLY just below.

Written against IDA 9.x (tested on 9.3 with Hex-Rays). Every Hex-Rays and bookmark call is guarded:
a missing decompiler or an older API drops that category and says so in "notes"; it never aborts.

Format: `reverseme docs import` (docs/IMPORT.md in a release).
"""
import json
import os
import re
import sys
import time

OUT = None     # GUI mode: output path (default <database>.rm-import.json)
ONLY = None    # e.g. "names,types"; None = everything

ALL_PARTS = ("names", "funcs", "protos", "locals", "types", "globals", "comments", "bookmarks", "segments")
# `--only` words (what the verb takes) -> the parts they switch on
ONLY_MAP = {
    "names": ("names",), "funcs": ("funcs", "segments"), "protos": ("funcs", "protos", "globals"),
    "locals": ("funcs", "locals"), "types": ("types",), "comments": ("comments",),
    "bookmarks": ("bookmarks",), "globals": ("globals",), "segments": ("segments",),
}

NOTES = []
T0 = time.time()


def log(msg):
    sys.stderr.write("ida_export: %s\n" % msg)
    sys.stderr.flush()


def note(msg):
    NOTES.append(msg)
    log("note: " + msg)


def hx(b):
    if not b:
        return ""
    return b.hex() if isinstance(b, (bytes, bytearray)) else str(b)


def num(v):
    """JSON-safe integer: a number when exactly representable as a double, else a hex string."""
    v = int(v)
    return v if -(1 << 53) < v < (1 << 53) else ("-0x%X" % -v if v < 0 else "0x%X" % v)


def run(want):
    import ida_bytes
    import ida_funcs
    import ida_nalt
    import ida_segment
    import ida_typeinf as T
    import idaapi
    import idautils
    import idc

    base = idaapi.get_imagebase()

    def rva(ea):
        return "0x%X" % (ea - base)

    sha = hx(ida_nalt.retrieve_input_file_sha256())
    md5 = hx(ida_nalt.retrieve_input_file_md5())
    doc = {
        "format": "rm-import-v1",
        "tool": "ida",
        "tool_version": str(idaapi.get_kernel_version()),
        "database": "",
        "module": os.path.basename(ida_nalt.get_input_file_path() or "") or "",
        "input_file": ida_nalt.get_input_file_path() or "",
        "input_sha256": sha,
        "input_md5": md5,
        "image_base": "0x%X" % base,
        "parts": sorted(want),
    }
    try:
        import ida_loader
        doc["database"] = os.path.basename(ida_loader.get_path(ida_loader.PATH_TYPE_IDB) or "")
    except Exception:
        pass

    # ---- Hex-Rays ----------------------------------------------------------
    hexrays = False
    try:
        import ida_hexrays
        hexrays = bool(ida_hexrays.init_hexrays_plugin())
    except Exception:
        ida_hexrays = None
    if not hexrays and ("locals" in want or "comments" in want):
        note("Hex-Rays is not available: pseudocode comments and user-renamed/retyped local variables are not exported")

    # ---- calling convention names -----------------------------------------
    cc_names = {}
    for n, s in (("CM_CC_CDECL", "__cdecl"), ("CM_CC_ELLIPSIS", "__cdecl"), ("CM_CC_STDCALL", "__stdcall"),
                 ("CM_CC_PASCAL", "__pascal"), ("CM_CC_FASTCALL", "__fastcall"), ("CM_CC_THISCALL", "__thiscall"),
                 ("CM_CC_SPECIAL", "__usercall"), ("CM_CC_SPECIALE", "__usercall"), ("CM_CC_SPECIALP", "__userpurge"),
                 ("CM_CC_GOLANG", "__golang"), ("CM_CC_SWIFT", "__swift")):
        if hasattr(T, n):
            cc_names.setdefault(getattr(T, n), s)
    cc_mask = getattr(T, "CM_CC_MASK", 0xF0)

    def cc_of(fti):
        try:
            cc = fti.get_cc() & cc_mask
        except Exception:
            return ""
        return cc_names.get(cc, "")

    def tstr(tif):
        try:
            return tif._print(None, T.PRTYPE_1LINE)
        except Exception:
            return str(tif)

    def type_parts(tif):
        """(c type string, dims) -- an array type is reported as element type + dimensions."""
        dims = []
        t = tif
        try:
            while t.is_array():
                ai = T.array_type_data_t()
                if not t.get_array_details(ai):
                    break
                dims.append(int(ai.nelems))
                t = ai.elem_type
        except Exception:
            pass
        return tstr(t), dims

    # ---- names -------------------------------------------------------------
    names = []
    funcs_by_start = {}
    if "names" in want or "funcs" in want:
        for ea, name in idautils.Names():
            flags = ida_bytes.get_flags(ea)
            if not name or not ida_bytes.has_name(flags):    # dummy (sub_/loc_/unk_...)
                continue
            f = ida_funcs.get_func(ea)
            is_fn = f is not None and f.start_ea == ea
            kind = "function" if is_fn else ("data" if ida_bytes.is_data(flags) else "label")
            rec = {"rva": rva(ea), "name": name, "kind": kind, "user": bool(ida_bytes.has_user_name(flags))}
            if is_fn and (f.flags & ida_funcs.FUNC_LIB):
                rec["library"] = True
            if ida_name_is_public(ea):
                rec["public"] = True
            names.append(rec)
        log("%d name(s)" % len(names))
    if "names" in want:
        doc["names"] = names

    # ---- functions (+ prototypes, locals) ----------------------------------
    funcs = []
    refs = set()
    if "funcs" in want:
        user_named = {n["rva"] for n in names if n["user"]}
        nlocals = 0
        frame_ok = hasattr(__import__("ida_frame"), "get_frame")
        for fea in idautils.Functions():
            f = ida_funcs.get_func(fea)
            if f is None:
                continue
            nm = idc.get_name(fea, 0)
            rec = {"start": rva(fea), "end": rva(f.end_ea)}
            if ida_bytes.has_name(ida_bytes.get_flags(fea)):
                rec["name"] = nm
                rec["user_name"] = rva(fea) in user_named
            if f.flags & ida_funcs.FUNC_LIB:
                rec["library"] = True
            if f.flags & ida_funcs.FUNC_THUNK:
                rec["thunk"] = True
            if f.flags & ida_funcs.FUNC_NORET:
                rec["noreturn"] = True
            if "protos" in want:
                tif = T.tinfo_t()
                if ida_nalt.get_tinfo(tif, fea) and tif.is_func():
                    rec["user_proto"] = bool(ida_nalt_is_userti(fea))
                    fti = T.func_type_data_t()
                    if tif.get_func_details(fti):
                        rec["prototype"] = tstr(tif)
                        cc = cc_of(fti)
                        if cc:
                            rec["cc"] = cc
                        rt, _ = type_parts(fti.rettype)
                        rec["ret"] = rt
                        refs.update(idents(rt))
                        ps = []
                        for i in range(fti.size()):
                            a = fti[i]
                            pt, pd = type_parts(a.type)
                            refs.update(idents(pt))
                            p = {"name": a.name or "", "type": pt + "".join("[%d]" % d for d in pd)}
                            try:
                                if not fti.is_user_cc() and False:
                                    pass
                                loc = a.argloc
                                if loc.is_reg1():
                                    p["location"] = {"kind": "reg", "reg": ida_reg_name(loc.reg1())}
                                elif loc.is_stkoff():
                                    p["location"] = {"kind": "stack", "offset": int(loc.stkoff())}
                            except Exception:
                                pass
                            ps.append(p)
                        rec["params"] = ps
                        try:
                            if fti.is_vararg_cc():
                                rec["variadic"] = True
                            if fti.is_noret():
                                rec["noreturn"] = True
                            if fti.is_user_cc():
                                rec["usercall"] = True
                        except Exception:
                            pass
                    else:
                        rec["prototype"] = tstr(tif)
            if "locals" in want:
                lv = []
                if hexrays:
                    try:
                        li = ida_hexrays.lvar_uservec_t()
                        if ida_hexrays.restore_user_lvar_settings(li, fea):
                            for v in li.lvvec:
                                loc = v.ll.location
                                e = {"name": v.name or "", "type": tstr(v.type) if v.type and not v.type.empty() else ""}
                                if loc.is_stkoff():
                                    e["location"] = {"kind": "stack", "offset": int(loc.stkoff())}
                                elif loc.is_reg1():
                                    e["location"] = {"kind": "reg", "reg": ida_reg_name(loc.reg1())}
                                else:
                                    e["location"] = {"kind": "other"}
                                if v.ll.defea != idaapi.BADADDR:
                                    e["def_rva"] = rva(v.ll.defea)
                                if v.cmt:
                                    e["comment"] = v.cmt
                                e["source"] = "hexrays-user"
                                lv.append(e)
                    except Exception as ex:
                        note("lvar settings of %s: %s" % (rva(fea), ex))
                if lv:
                    rec["locals"] = lv
                    nlocals += len(lv)
                fr = frame_notes(f, ida_funcs, T)
                if fr:
                    rec["frame"] = fr
            funcs.append(rec)
        log("%d function(s), %d user local(s)" % (len(funcs), nlocals))
        doc["functions"] = funcs

    # ---- one pass over the heads: comments + typed globals --------------------
    comments = []
    globals_ = []
    if "comments" in want or "globals" in want:
        import ida_lines
        want_c = "comments" in want
        for ea in idautils.Heads():
            if want_c:
                c = ida_bytes.get_cmt(ea, False)
                if c:
                    comments.append({"rva": rva(ea), "text": c, "kind": "regular"})
                c = ida_bytes.get_cmt(ea, True)
                if c:
                    comments.append({"rva": rva(ea), "text": c, "kind": "repeatable"})
                if has_extra(ida_bytes, ea):
                    c = extra(ida_lines, ea, ida_lines.E_PREV)
                    if c:
                        comments.append({"rva": rva(ea), "text": c, "kind": "anterior"})
                if has_extra(ida_bytes, ea):
                    c = extra(ida_lines, ea, ida_lines.E_NEXT)
                    if c:
                        comments.append({"rva": rva(ea), "text": c, "kind": "posterior"})
            if "globals" in want:
                flags = ida_bytes.get_flags(ea)
                if ida_bytes.is_data(flags) and ida_nalt_is_userti(ea):
                    tif = T.tinfo_t()
                    if ida_nalt.get_tinfo(tif, ea):
                        ts, dims = type_parts(tif)
                        refs.update(idents(ts))
                        g = {"rva": rva(ea), "type": ts, "size": int(ida_bytes.get_item_size(ea))}
                        if dims:
                            g["dims"] = dims
                        nm = idc.get_name(ea, 0) if ida_bytes.has_name(flags) else ""
                        if nm:
                            g["name"] = nm
                        globals_.append(g)
        if want_c:
            for fea in idautils.Functions():
                f = ida_funcs.get_func(fea)
                c = ida_funcs.get_func_cmt(f, False)
                if c:
                    comments.append({"rva": rva(fea), "text": c, "kind": "function"})
                c = ida_funcs.get_func_cmt(f, True)
                if c:
                    comments.append({"rva": rva(fea), "text": c, "kind": "function-repeatable"})
            if hexrays:
                n = 0
                for fea in idautils.Functions():
                    try:
                        cm = ida_hexrays.restore_user_cmts(fea)
                    except Exception:
                        cm = None
                    if not cm or cm.size() == 0:
                        continue
                    it = ida_hexrays.user_cmts_begin(cm)
                    end = ida_hexrays.user_cmts_end(cm)
                    while it != end:
                        loc = ida_hexrays.user_cmts_first(it)
                        txt = ida_hexrays.user_cmts_second(it)
                        comments.append({"rva": rva(loc.ea), "text": str(txt), "kind": "pseudocode-anchor",
                                         "function": rva(fea), "itp": int(loc.itp)})
                        n += 1
                        it = ida_hexrays.user_cmts_next(it)
                log("%d pseudocode comment(s)" % n)
            doc["comments"] = comments
        if "globals" in want:
            doc["globals"] = globals_
        log("%d comment(s), %d typed global(s)" % (len(comments), len(globals_)))

    # ---- types (after everything that mentions them, so type-library types they use come along) ------
    if "types" in want:
        doc["types"] = export_types(T, type_parts, tstr, note, refs)
        log("%d struct(s), %d typedef(s), %d enum(s)" % (len(doc["types"]["structs"]), len(doc["types"]["typedefs"]), len(doc["types"]["enums"])))

    # ---- bookmarks -----------------------------------------------------------
    if "bookmarks" in want:
        doc["bookmarks"] = export_bookmarks(rva, note)
        log("%d bookmark(s)" % len(doc["bookmarks"]))

    # ---- segments ------------------------------------------------------------
    if "segments" in want:
        segs = []
        for i in range(ida_segment.get_segm_qty()):
            s = ida_segment.getnseg(i)
            segs.append({"name": ida_segment.get_segm_name(s), "start": rva(s.start_ea), "end": rva(s.end_ea),
                         "class": ida_segment.get_segm_class(s) or "",
                         "perm": "%s%s%s" % ("r" if s.perm & 4 else "-", "w" if s.perm & 2 else "-", "x" if s.perm & 1 else "-")})
        doc["segments"] = segs

    doc["notes"] = NOTES
    doc["export_seconds"] = round(time.time() - T0, 1)
    return doc


def ida_name_is_public(ea):
    try:
        import ida_name
        return bool(ida_name.is_public_name(ea))
    except Exception:
        return False


def ida_nalt_is_userti(ea):
    import ida_nalt
    try:
        return bool(ida_nalt.is_userti(ea))
    except Exception:
        try:
            return bool(ida_nalt.get_aflags(ea) & ida_nalt.AFL_USERTI)
        except Exception:
            return True


def ida_reg_name(r):
    try:
        import ida_idp
        return ida_idp.get_reg_name(r, 8)
    except Exception:
        return "r%d" % r


def has_extra(ida_bytes, ea):
    try:
        return bool(ida_bytes.has_extra_cmts(ida_bytes.get_flags(ea)))
    except Exception:
        return True


def extra(ida_lines, ea, which):
    out = []
    i = 0
    while True:
        s = ida_lines.get_extra_cmt(ea, which + i)
        if s is None:
            break
        out.append(ida_lines.tag_remove(s) if hasattr(ida_lines, "tag_remove") else s)
        i += 1
        if i > 5000:
            break
    return "\n".join(out)


def frame_notes(f, ida_funcs, T):
    """Stack-frame members the user named (IDA's own var_XX / arg_XX / ' r' / ' s' are skipped)."""
    try:
        import ida_frame
        tif = T.tinfo_t()
        if not ida_frame.get_func_frame(tif, f):
            return None
        u = T.udt_type_data_t()
        if not tif.get_udt_details(u):
            return None
        out = []
        for m in u:
            if not m.name or m.name in (" r", " s", "__return_address", "__saved_registers"):
                continue
            if ida_frame.is_dummy_member_name(m.name) or ida_frame.is_anonymous_member_name(m.name):
                continue
            e = {"name": m.name, "type": tstr_safe(m.type), "frame_offset": int(m.offset // 8), "size": int(m.size // 8)}
            try:
                e["offset"] = int(ida_frame.soff_to_fpoff(f, m.offset // 8))
            except Exception:
                pass
            if m.cmt:
                e["comment"] = m.cmt
            out.append(e)
        return out or None
    except Exception:
        return None


def tstr_safe(t):
    try:
        import ida_typeinf as T
        return t._print(None, T.PRTYPE_1LINE)
    except Exception:
        return str(t)


_C_WORDS = set("""const volatile struct union enum class unsigned signed char short int long float double void bool
__int8 __int16 __int32 __int64 __int128 _BYTE _WORD _DWORD _QWORD _OWORD _UNKNOWN __cdecl __stdcall __fastcall __thiscall
__usercall __userpurge __hidden __ptr32 __ptr64 __unaligned __noreturn __shifted __struct_ptr __return_ptr wchar_t size_t
_BOOL1 _BOOL2 _BOOL4 _BOOL8 _TBYTE""".split())
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_:$]*")


def idents(s):
    return {w for w in _IDENT.findall(s or "") if w not in _C_WORDS}


def describe(T, t, name, type_parts, tstr, note, buckets, refs):
    """One named type -> a record in buckets (structs / typedefs / enums / funcptrs / forward)."""
    if t.is_struct() or t.is_union():
        u = T.udt_type_data_t()
        if not t.get_udt_details(u):
            return
        rec = {"name": name, "union": bool(t.is_union()), "size": num(t.get_size()), "members": []}
        try:
            if u.pack:
                rec["pack"] = int(u.pack)
        except Exception:
            pass
        for m in u:
            if m.is_gap() if hasattr(m, "is_gap") else False:
                continue
            ts, dims = type_parts(m.type)
            refs.update(idents(ts))
            me = {"name": m.name or "", "offset": num(m.offset // 8), "size": num(m.size // 8) if not m.is_bitfield() else num(m.type.get_size()),
                  "type": ts}
            if dims:
                me["dims"] = dims
                me["size"] = num(m.size // 8)
            if m.is_bitfield():
                me["bitfield"] = {"bit_offset": int(m.offset % 8), "bit_size": int(m.size)}
            if hasattr(m, "is_baseclass") and m.is_baseclass():
                me["baseclass"] = True
            if m.cmt:
                me["comment"] = m.cmt
            rec["members"].append(me)
        try:
            c = t.get_type_cmt()
            if c:
                rec["comment"] = c if isinstance(c, str) else c[0]
        except Exception:
            pass
        buckets["structs"].append(rec)
    elif t.is_enum():
        e = T.enum_type_data_t()
        if not t.get_enum_details(e):
            return
        buckets["enums"].append({"name": name, "width": num(t.get_size()), "bitfield": bool(e.is_bf()) if hasattr(e, "is_bf") else False,
                                 "members": [{"name": m.name, "value": num(m.value)} for m in e]})
    elif t.is_typedef():
        ts = T.print_tinfo("", 0, 0, T.PRTYPE_DEF | T.PRTYPE_1LINE, t, "", "") or ""
        refs.update(idents(ts))
        rec = {"name": name, "type": ts, "size": num(t.get_size())}
        if "(" in ts:
            rec["funcptr"] = True
        buckets["typedefs"].append(rec)
    elif t.is_func():
        fti = T.func_type_data_t()
        if t.get_func_details(fti):
            buckets["funcptrs"].append({"name": name, "type": tstr(t)})
    else:
        sz = t.get_size()
        buckets["forward"].append({"name": name, "size": num(sz) if sz != 0xFFFFFFFFFFFFFFFF else 0, "forward": True})


def export_types(T, type_parts, tstr, note, refs):
    """Every local type, then every type name the prototypes / members mention that only a type
    library (not the local types) defines -- the importer needs their definitions to map them."""
    til = T.get_idati()
    try:
        limit = T.get_ordinal_limit(til)
    except Exception:
        limit = T.get_ordinal_qty(til) + 1
    buckets = {"structs": [], "typedefs": [], "enums": [], "funcptrs": [], "forward": []}
    known = set()
    for o in range(1, limit):
        t = T.tinfo_t()
        if not t.get_numbered_type(til, o):
            continue
        name = t.get_type_name() or ""
        if not name:
            continue
        known.add(name)
        try:
            describe(T, t, name, type_parts, tstr, note, buckets, refs)
        except Exception as ex:
            note("type %s: %s" % (name, ex))
    pulled = 0
    todo = sorted(refs - known)
    tried = set(known)
    while todo:
        name = todo.pop()
        if name in tried:
            continue
        tried.add(name)
        t = T.tinfo_t()
        try:
            if not t.get_named_type(til, name):
                continue
        except Exception:
            continue
        before = len(refs)
        try:
            describe(T, t, name, type_parts, tstr, note, buckets, refs)
            pulled += 1
        except Exception as ex:
            note("type %s: %s" % (name, ex))
        todo.extend(sorted(refs - tried))
    if pulled:
        log("%d type(s) pulled from type libraries because prototypes or members use them" % pulled)
    return buckets


def export_bookmarks(rva, note):
    out = []
    try:
        import ida_idaapi
        import ida_kernwin
        import ida_moves
        try:                                     # IDA GUI: the official per-widget iteration
            w = ida_kernwin.find_widget("IDA View-A")
            if w:
                for loc, desc in ida_moves.bookmarks_t(w):
                    ea = loc.place().toea()
                    if desc is not None and ea != ida_idaapi.BADADDR:
                        out.append({"rva": rva(ea), "description": desc, "slot": len(out)})
                return out
        except Exception:
            out = []
        cid = ida_kernwin.get_place_class_id("idaplace_t")
        p = ida_kernwin.get_place_class_template(cid)
        e = ida_moves.lochist_entry_t()
        e.set_place(p)
        n = ida_moves.bookmarks_t.size(e, None)
        for i in range(n):
            loc = ida_moves.lochist_entry_t()
            loc.set_place(p)
            r = ida_moves.bookmarks_t.get(loc, i, None)
            desc = r[0] if isinstance(r, tuple) else r
            if desc is None:                     # an empty slot
                continue
            pl = loc.place()
            ea = None
            if pl is not None:
                try:
                    ea = pl.toea()
                except Exception:
                    ea = ida_kernwin.place_t_as_idaplace_t(pl).ea
            if ea is None or ea == ida_idaapi.BADADDR:
                continue
            out.append({"rva": rva(ea), "description": desc or "", "slot": i})
    except Exception as ex:
        note("bookmarks not exported: %s" % ex)
    return out


def parse_only(s):
    want = set()
    if not s:
        return set(ALL_PARTS)
    for w in s.replace(" ", "").split(","):
        if not w:
            continue
        if w not in ONLY_MAP:
            raise SystemExit("ida_export: unknown --only word '%s' (names,types,protos,locals,comments,funcs,bookmarks,globals,segments)" % w)
        want.update(ONLY_MAP[w])
    return want


def write(doc, out):
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=None, separators=(",", ":"), ensure_ascii=False)
        fh.write("\n")


def main():
    argv = sys.argv[1:]
    dbpath = None
    out = OUT or os.environ.get("RM_IMPORT_OUT")
    only = ONLY or os.environ.get("RM_IMPORT_ONLY")
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("-o", "--out") and i + 1 < len(argv):
            out = argv[i + 1]
            i += 2
        elif a == "--only" and i + 1 < len(argv):
            only = argv[i + 1]
            i += 2
        elif a.lower().endswith((".i64", ".idb", ".exe", ".dll")) or os.path.isfile(a):
            dbpath = a
            i += 1
        else:
            i += 1
    want = parse_only(only)
    opened = False
    if dbpath and "idapro" not in sys.modules:
        if os.environ.get("REVERSEME_IDADIR") and not os.environ.get("IDADIR"):
            os.environ["IDADIR"] = os.environ["REVERSEME_IDADIR"]
        import idapro  # must come before any ida_* module
        is_db = dbpath.lower().endswith((".i64", ".idb"))
        rc = idapro.open_database(dbpath, run_auto_analysis=not is_db)
        if rc != 0:
            log("open_database(%r) failed: %r" % (dbpath, rc))
            return 2
        opened = True
    try:
        doc = run(want)
        if not out:
            import ida_loader
            idb = ida_loader.get_path(ida_loader.PATH_TYPE_IDB) or (dbpath or "database")
            out = idb + ".rm-import.json"
        write(doc, out)
        log("wrote %s  (%d name(s), %d function(s), %d struct(s), %d enum(s), %d comment(s), %d bookmark(s))" % (
            out, len(doc.get("names", [])), len(doc.get("functions", [])), len(doc.get("types", {}).get("structs", [])),
            len(doc.get("types", {}).get("enums", [])), len(doc.get("comments", [])), len(doc.get("bookmarks", []))))
        return 0
    finally:
        if opened:
            import idapro
            idapro.close_database(save=False)


if __name__ == "__main__":
    rc = main()
    if "idapro" in sys.modules or len(sys.argv) > 1:
        sys.exit(rc)
