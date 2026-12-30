#!/usr/bin/env python3
"""Build a SMALL IDA database with the things `reverseme import` carries over, through idalib.

    python make_ida_fixture.py <pe-file> <out-dir>          -> <out-dir>/<pe-name>.i64

Opens a COPY of the PE (auto-analysis), then creates: user structs (with an array, a nested struct, a
union and bitfields), an enum, a function-pointer typedef, a user prototype on two functions, a typed
global, a renamed + retyped Hex-Rays local variable, regular / repeatable / function / anterior /
pseudocode comments and a bookmark. Saves the database. The generator is committed; the database is not.
"""
import os
import shutil
import sys

if os.environ.get("REVERSEME_IDADIR") and not os.environ.get("IDADIR"):
    os.environ["IDADIR"] = os.environ["REVERSEME_IDADIR"]
import idapro  # noqa: E402

DECLS = r"""
typedef unsigned int rm_u32;
typedef int (__cdecl *rm_callback_t)(void *ctx, int code);
enum rm_mode { RM_MODE_OFF = 0, RM_MODE_ON = 1, RM_MODE_AUTO = 0x10 };
struct rm_vec2 { float x; float y; };
struct rm_widget {
    int id;
    struct rm_vec2 pos;
    char name[16];
    unsigned int flag_a : 3;
    unsigned int flag_b : 5;
    rm_callback_t on_event;
    struct rm_widget *next;
    rm_u32 count;
};
union rm_value { int i; float f; unsigned char bytes[4]; };
"""


def main():
    pe, outdir = sys.argv[1], sys.argv[2]
    os.makedirs(outdir, exist_ok=True)
    work = os.path.join(outdir, os.path.basename(pe))
    if os.path.exists(work + ".i64"):
        sys.exit("make_ida_fixture: %s.i64 exists; use a fresh output directory" % work)
    shutil.copyfile(pe, work)
    rc = idapro.open_database(work, run_auto_analysis=True)
    assert rc == 0, rc
    import ida_auto
    import ida_bytes
    import ida_funcs
    import ida_hexrays
    import ida_lines
    import ida_moves
    import ida_kernwin
    import ida_typeinf as T
    import idaapi
    import idautils
    import idc

    ida_auto.auto_wait()
    n = idc.parse_decls(DECLS, 0)
    print("parse_decls errors:", n)
    funcs = [f for f in idautils.Functions() if 0x20 <= ida_funcs.get_func(f).size() <= 0x200]
    assert len(funcs) >= 4, len(funcs)
    f1, f2, f3, f4 = funcs[:4]
    base = idaapi.get_imagebase()
    idc.set_name(f1, "rm_widget_update", idc.SN_NOWARN)
    idc.SetType(f1, "int __fastcall rm_widget_update(struct rm_widget *w, rm_u32 flags, const char *label);")
    idc.set_name(f2, "rm_widget_find", idc.SN_NOWARN)
    idc.SetType(f2, "struct rm_widget *__fastcall rm_widget_find(struct rm_widget *head, int id);")
    idc.set_name(f3, "rm_plain_helper", idc.SN_NOWARN)
    idc.set_name(f4, "", idc.SN_NOWARN)         # back to IDA's dummy name: the round-trip test names it from our side
    # typed global in the first data segment
    import ida_segment
    for i in range(ida_segment.get_segm_qty()):
        s = ida_segment.getnseg(i)
        if s.perm & 2 and not s.perm & 1:       # writable, not executable
            g = s.start_ea + 0x40
            ida_bytes.del_items(g, 0, 0x40)
            idc.set_name(g, "g_rm_widget", idc.SN_NOWARN)
            idc.SetType(g, "struct rm_widget")
            break
    # comments of every kind
    idc.set_cmt(f1 + 4, "regular comment at f1+4", 0)
    idc.set_cmt(f1 + 4, "repeatable comment at f1+4", 1)
    idc.set_func_cmt(f1, "function comment on rm_widget_update", 0)
    ida_lines.add_extra_cmt(f2, True, "anterior comment line 1")
    ida_lines.add_extra_cmt(f2, True, "anterior comment line 2")
    ida_lines.add_extra_cmt(f2, False, "posterior comment line")
    idc.set_func_cmt(f2, "repeatable function comment on rm_widget_find", 1)
    # Hex-Rays: rename + retype a local, add a pseudocode comment
    if ida_hexrays.init_hexrays_plugin():
        cf = ida_hexrays.decompile(f1)
        if cf:
            lv = [v for v in cf.get_lvars() if not v.is_arg_var and v.name]
            if lv:
                ida_hexrays.rename_lvar(f1, lv[0].name, "my_local_counter")
            tl = ida_hexrays.treeloc_t()
            tl.ea = f1 + 4
            tl.itp = ida_hexrays.ITP_SEMI
            cf.set_user_cmt(tl, "pseudocode comment at f1+4")
            cf.save_user_cmts()
    # a bookmark
    tmpl = ida_kernwin.get_place_class_template(ida_kernwin.get_place_class_id("idaplace_t"))
    p = tmpl.makeplace(None, f3, 0)
    e = ida_moves.lochist_entry_t()
    e.set_place(p)
    r = ida_moves.bookmarks_t.mark(e, 0, "fixture bookmark", "bookmark on rm_plain_helper", None)
    print("bookmark mark ->", r)
    e2 = ida_moves.lochist_entry_t()            # a second one, leaving empty slots between
    e2.set_place(tmpl.makeplace(None, f1 + 4, 0))
    print("bookmark mark ->", ida_moves.bookmarks_t.mark(e2, 5, "second bookmark", "bookmark in slot 5", None))
    print("fixture: rm_widget_update=0x%X rm_widget_find=0x%X rm_plain_helper=0x%X base=0x%X rm_unnamed=0x%X" % (f1 - base, f2 - base, f3 - base, base, f4 - base))
    idapro.close_database(save=True)
    print("saved", work + ".i64")


if __name__ == "__main__":
    main()
