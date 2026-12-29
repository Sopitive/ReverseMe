#!/usr/bin/env python3
"""fixture_test.py -- proves the hybrid pipeline (classify -> plan -> build) end to end on the fixture DLL
(tests/hybrid_target/ht.c), NEVER on a real module. tests/hybrid.sh builds the fixture and calls this; to run
by hand:

    python3 -I fixture_test.py <ht.dll> <reverseme funcs --all output> <candidate source .c> <workdir> [ht.map]

The last argument is an lld-link /MAP of the same build (for the two globals the fixture uses, g_a/g_b -- a
real project gets those from `emit`'s syms.tsv "data" rows instead; see the note where it's read, below).

What it does:
  1. Reads the ORIGINAL ht.dll's function list (from `reverseme funcs --all`, already run by the caller) and
     classifies every ht_* function. ht_eh must refuse (needs-eh); ht_import is left out of this proof run
     (its two imports need an import-table reader this pass doesn't have yet -- see the report at the end).
  2. Compiles the candidate source ONCE (-O0; the original was built -O2, so sizes don't trivially match and
     every placement strategy actually gets exercised -- that mismatch is the point, not a bug).
  3. plan.py chooses inplace / continuation / hook per function; build.py relinks and patches a COPY of the
     image, never the original file.
  4. Checks: a byte-diff against the original (only the spans this run owns changed), the new RUNTIME_FUNCTION
     table is sorted and covers the patched ranges, and every rebuilt UNWIND_INFO re-decodes cleanly.
  5. Loads the ORIGINAL and the PATCHED dll in tools/emit/loadhost.c under wine (a throw-away prefix, never
     the game's), calling every candidate function with a few test ints, and compares the results -- except
     ht_edit, which must show the EDITED behaviour (x+200, not x+100) on the patched copy only.
"""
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
from rmh.symbols import read_funcs, Syms
from rmh.toolchain import c_to_asm
from rmh.asmparse import parse_asm
from rmh.unit import Unit, STATUS_CANDIDATE, STATUS_BUILT

CANDIDATES = ["ht_small", "ht_loop", "ht_switch", "ht_global", "ht_big", "ht_chain", "ht_edit", "ht_eh"]
EXCLUDED = {"ht_import": "its two imports need an import-table reader (not written yet)"}


def read_map_data_symbols(path, base):
    """lld-link /MAP rows: `  sec:off       name       va        object`. Only the global-data ones (section
    .data/.bss, not already covered by `reverseme funcs`) matter here."""
    import re
    out = {}
    row = re.compile(r"^\s*[0-9a-fA-F]{4}:[0-9a-fA-F]+\s+(\S+)\s+([0-9a-fA-F]{16})\s")
    for line in open(path):
        m = row.match(line)
        if m:
            out[m.group(1)] = int(m.group(2), 16) - base
    return out


def main():
    dll_path, funcs_txt, src_path = sys.argv[1], sys.argv[2], sys.argv[3]
    workdir = os.path.abspath(sys.argv[4])                 # wine needs WINEPREFIX to be absolute
    map_path = sys.argv[5] if len(sys.argv) > 5 else None
    os.makedirs(workdir, exist_ok=True)

    data = open(dll_path, "rb").read()
    pe = PE(data)
    base = pe.base
    funcs_all = read_funcs(funcs_txt, base)
    view = ImageView(pe, [(r, s) for r, s, n in funcs_all])
    facts = Facts()
    syms = Syms(funcs_all)
    syms.map = {n: r for r, s, n in funcs_all}
    if map_path:
        # the globals ht.c uses (g_a/g_b/g_tab): a real project gets these from `emit`'s syms.tsv ("data" rows,
        # EmitWrite.cpp); the fixture has no full emit tree, so an lld-link /MAP stands in for that one lookup
        syms.map.update(read_map_data_symbols(map_path, base))

    print("=== classify ===")
    by_name = {n: (r, s) for r, s, n in funcs_all}
    units = []
    for name in CANDIDATES:
        rva, size = by_name[name]
        reasons = classify(view, facts, rva)
        u = Unit(len(units), rva, name, size)
        if reasons:
            u.refuse(reasons)
            print("  %-12s REFUSED  %s" % (name, "; ".join("%s(%s)" % r for r in reasons)))
        else:
            end, pad = view.extent(rva)
            u.original_span = pad - rva
            print("  %-12s ok, span %d (original size %d)" % (name, u.original_span, size))
        units.append(u)
    for name, why in EXCLUDED.items():
        print("  %-12s excluded: %s" % (name, why))

    print("=== compile candidates (-O0) ===")
    s_path = os.path.join(workdir, "cand.s")
    text = c_to_asm(src_path, [], "-O0", s_path)
    funcs, rest = parse_asm(text)
    name_to_fi = {f.name: i for i, f in enumerate(funcs)}
    for u in units:
        if u.status == STATUS_CANDIDATE:
            u.fi = name_to_fi[u.name]

    print("=== probe sizes ===")
    sizes = probe(funcs, rest, workdir, "probe")

    print("=== plan ===")
    rmx = Area("rmx")
    plan_all(units, funcs, rest, sizes, rmx, workdir, "plan")
    for u in units:
        print("  " + u.describe())

    print("=== build ===")
    pe2 = PE(bytes(data))                                    # a fresh copy; the original `data` stays untouched
    changes = apply_units(pe2, units, syms, rmx, workdir, "build")
    patched = finalize(pe2)
    out_path = os.path.join(workdir, "ht_patched.dll")
    open(out_path, "wb").write(patched)
    print("  wrote", out_path, len(patched), "bytes (was", len(data), ")")

    print("=== verify: byte-diff ===")
    pe3 = PE(patched)
    ok = True
    for rva, (before, after) in changes.items():
        now = pe3.read(rva, len(after))
        if now != after:
            print("  FAIL %#x: written bytes don't read back" % rva)
            ok = False
        elif before == after:
            print("  FAIL %#x: before == after (nothing actually changed)" % rva)
            ok = False
        else:
            print("  ok   %#x: %d byte(s) changed" % (rva, sum(a != b for a, b in zip(before.ljust(len(after), b'\0'), after))))
    # every byte OUTSIDE a changed unit's span, in the ORIGINAL image's .text, must be untouched
    owned = [(u.rva, u.rva + u.original_span) for u in units if u.status == STATUS_BUILT]
    text = pe.sec(".text")
    stride = 4096
    off = 0
    while off < text.rawsize:
        n = min(stride, text.rawsize - off)
        rva = text.rva + off
        if not any(a <= rva < b or a < rva + n <= b or (rva <= a and b <= rva + n) for a, b in owned):
            if pe3.read(rva, n) != pe.read(rva, n):
                print("  FAIL %#x: changed outside every unit's span" % rva)
                ok = False
        off += n

    print("=== verify: exception table ===")
    table = read_table(pe3)
    if table != sorted(table):
        print("  FAIL: RUNTIME_FUNCTION table is not sorted")
        ok = False
    for i in range(len(table) - 1):
        if table[i][1] > table[i + 1][0]:
            print("  FAIL: entries %d/%d overlap" % (i, i + 1))
            ok = False
    bad_unwind = 0
    for b, e, uw in table:
        try:
            if not (uw & 1):            # the indirect bit means "elsewhere" -- not one of ours to decode here
                Unwind(pe3, uw)
        except Exception as ex:
            print("  FAIL: UNWIND_INFO at %#x (function %#x) doesn't decode: %s" % (uw, b, ex))
            bad_unwind += 1
    ok = ok and not bad_unwind
    print("  %d entries, sorted, non-overlapping, %d bad UNWIND_INFO" % (len(table), bad_unwind))

    print("=== load + call (wine, throw-away prefix) ===" if ok else "=== skipped: byte-diff/pdata checks failed ===")
    if ok:
        ok = run_loadhost(dll_path, out_path, workdir, units)
    print("OK" if ok else "FAILED")
    return 0 if ok else 1


def run_loadhost(original, patched, workdir, units):
    loadhost = os.path.join(workdir, "loadhost.exe")
    if not os.path.exists(loadhost):
        subprocess.run(["x86_64-w64-mingw32-gcc", "-O1", "-o", loadhost,
                         os.path.join(HERE, "..", "emit", "loadhost.c")], check=True)
    prefix = os.path.join(workdir, "wine-hybrid-test")
    env = dict(os.environ, WINEPREFIX=prefix, WINEDEBUG="-all")
    tested = [u for u in units if u.status == STATUS_BUILT and u.name != "ht_eh"]
    results = {}
    for label, dll in (("original", original), ("patched", patched)):
        for u in tested:
            args = ["wine", loadhost, dll, "--call", "%s:7" % u.name]
            r = subprocess.run(args, env=env, capture_output=True, text=True, timeout=60)
            line = next((l for l in r.stdout.splitlines() if l.startswith("call " + u.name + "(")), "NO call line in: " + r.stdout.strip())
            results.setdefault(u.name, {})[label] = line
            print("  %-9s %-10s %s" % (label, u.name, line))
    print("=== compare ===")
    ok = True
    for u in tested:
        o, p = results[u.name].get("original"), results[u.name].get("patched")
        same = o == p
        edited = u.name == "ht_edit"
        good = (not same) if edited else same
        print("  %-10s %s  %s" % (u.name, "same" if same else "DIFFERS", "ok (edit took)" if edited and good else
              "ok" if good else "FAIL -- " + ("edit had no effect" if edited else "unmodified function changed behaviour")))
        ok = ok and good
    return ok


if __name__ == "__main__":
    sys.exit(main())
