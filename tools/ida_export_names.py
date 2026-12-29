#!/usr/bin/env python3
"""Dump the non-auto names of an IDA database to JSON, for `reverseme names <mod> import --from ida`.

    python ida_export_names.py <db.i64|db.idb|binary> -o names.json

Runs headless through idalib (IDA 9.x `idapro` package). The database is opened
WITHOUT auto-analysis and closed WITHOUT saving -- but idalib still unpacks the
database next to itself, so ALWAYS point this at a COPY (the `names import` verb
copies the database to a temp dir for you; pass --no-copy there to opt out).

Output (one document):
  {"tool":"ida", "ida_version":..., "database":..., "image_base":"0x140000000",
   "input_sha256":"<hex|''>", "input_md5":"<hex|''>",
   "names":[{"va":"0x140678780","name":"object_create","kind":"func|data|label",
             "user":true, "comment":"...", "prototype":"..."}]}
`user` = IDA flags it as a user-given name (vs. FLIRT/PDB/loader names).
Dummy names (sub_, loc_, unk_, dword_ ...) are never emitted.
"""
import argparse
import json
import os
import sys


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("db", help=".i64/.idb (or a binary, which IDA will analyse first -- slow)")
    ap.add_argument("-o", "--out", default="-", help="output JSON path (default stdout)")
    ap.add_argument("--no-comments", action="store_true", help="skip function comments/prototypes")
    a = ap.parse_args()

    if os.environ.get("REVERSEME_IDADIR") and not os.environ.get("IDADIR"):
        os.environ["IDADIR"] = os.environ["REVERSEME_IDADIR"]
    import idapro  # noqa: E402  (must be imported before any ida_* module)

    is_db = a.db.lower().endswith((".i64", ".idb"))
    rc = idapro.open_database(a.db, run_auto_analysis=not is_db)
    if rc != 0:
        print("ida_export_names: open_database(%r) failed: %r" % (a.db, rc), file=sys.stderr)
        return 2
    try:
        import ida_bytes
        import ida_funcs
        import ida_kernwin  # noqa: F401
        import ida_nalt
        import ida_name
        import idaapi
        import idautils
        import idc

        base = idaapi.get_imagebase()

        def hx(b):
            if not b:
                return ""
            return b.hex() if isinstance(b, (bytes, bytearray)) else str(b)

        sha = hx(ida_nalt.retrieve_input_file_sha256())
        md5 = hx(ida_nalt.retrieve_input_file_md5())

        out = []
        seen = set()
        for ea, name in idautils.Names():
            if ea in seen or not name:
                continue
            flags = ida_bytes.get_flags(ea)
            if not ida_bytes.has_name(flags):        # dummy (sub_/loc_/unk_...)
                continue
            seen.add(ea)
            f = ida_funcs.get_func(ea)
            is_fn = f is not None and f.start_ea == ea
            rec = {
                "va": "0x%X" % ea,
                "name": name,
                "kind": "func" if is_fn else ("data" if ida_bytes.is_data(flags) else "label"),
                "user": bool(ida_bytes.has_user_name(flags)),
            }
            if is_fn and not a.no_comments:
                cmt = ida_funcs.get_func_cmt(f, False) or ida_funcs.get_func_cmt(f, True) or ""
                if cmt:
                    rec["comment"] = cmt
                tif = idaapi.tinfo_t()
                if ida_nalt.get_tinfo(tif, ea):           # only an explicitly set type
                    proto = idc.get_type(ea) or ""
                    if proto:
                        rec["prototype"] = proto
            out.append(rec)

        doc = {
            "tool": "ida",
            "ida_version": idaapi.get_kernel_version(),
            "database": os.path.abspath(a.db),
            "input_file": ida_nalt.get_input_file_path() or "",
            "image_base": "0x%X" % base,
            "input_sha256": sha,
            "input_md5": md5,
            "names": out,
        }
        text = json.dumps(doc, indent=0)
        if a.out == "-":
            sys.stdout.write(text + "\n")
        else:
            with open(a.out, "w", encoding="utf-8") as fh:
                fh.write(text + "\n")
        print("ida_export_names: %d name(s) from %s (base 0x%X, sha256 %s)"
              % (len(out), a.db, base, sha[:16] or "?"), file=sys.stderr)
        return 0
    finally:
        idapro.close_database(save=False)


if __name__ == "__main__":
    sys.exit(main())
