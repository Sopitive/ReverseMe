#!/usr/bin/env python3
"""ubtrap.py <rebuilt.dll> [<emit-dir>] -- traps clang planted where it proved the C undefined.

clang ends a path it can prove undefined with `int3` (MSVC target): a loop that reads past the end of an object, a
null dereference on every path, a shift by >= the width. The rebuilt DLL then breaks into the debugger exactly there
(sub_18024F7C0: a table of four dwords emitted as the 2-byte literal "0"; the loop's second iteration was UB, so after
its first call clang put `int3`, and MCC died loading a map). The machine shape is `call f` then `int3`, where `f`
returns. A call to a function that really never returns (abort, ExitProcess, _CxxThrowException, a dc `__noreturn`)
is followed by int3 too, and is fine.

Needs `<dll>.map` (emit's Makefile links with /lldmap). Exit status = number of suspicious sites (capped at 255). Ranges the map gives obj/bytes.o (original machine code) are skipped.
"""
import bisect, os, re, subprocess, sys

NORETURN = {"abort", "exit", "_exit", "quick_exit", "ExitProcess", "ExitThread", "TerminateProcess", "FatalExit",
            "RaiseFailFastException", "_CxxThrowException", "__std_terminate", "terminate", "_invalid_parameter_noinfo_noreturn",
            "__report_gsfailure", "__report_rangecheckfailure", "__fastfail", "longjmp", "_longjmp", "RtlUnwind", "RtlUnwindEx",
            "__chkstk_fail", "_purecall", "__scrt_fastfail", "FreeLibraryAndExitThread", "_Xlength_error", "_Xout_of_range",
            "_Xbad_alloc", "_Xbad_function_call", "_Xinvalid_argument", "_Xoverflow_error", "_Xruntime_error", "_Throw_bad_array_new_length"}


def symbols(mapf):
    syms = []
    for l in open(mapf, errors="replace"):
        p = l.split()
        if len(p) == 4 and re.fullmatch(r"[0-9a-f]{8}", p[0]) and not p[3].startswith(("obj/", ".", "<")):
            syms.append((int(p[0], 16), p[3]))
    syms.sort()
    return syms


def main():
    if len(sys.argv) < 2:
        print(__doc__); return 2
    dll = sys.argv[1]
    emit = sys.argv[2] if len(sys.argv) > 2 else None
    mapf = dll + ".map"
    if not os.path.exists(mapf):
        print(f"{mapf}: no linker map (rebuild with emit's Makefile, which links with /lldmap)"); return 2
    syms = symbols(mapf)
    keys = [s[0] for s in syms]
    # original machine code (bytes.S) has no clang traps: its jump tables and data decode as anything (sub_1807E62A0's
    # table read as `call 0x14cb1d057; int3` once the function became bytes)
    orig = []
    for l in open(mapf, errors="replace"):
        p = l.split()
        if len(p) >= 4 and re.fullmatch(r"[0-9a-f]{8}", p[0]) and re.fullmatch(r"obj/(?:.*/)?bytes\.o:\(\.text.*\)", p[3]):
            orig.append((int(p[0], 16), int(p[0], 16) + int(p[1], 16)))
    noret = set(NORETURN)
    if emit and os.path.exists(os.path.join(emit, "externs.h")):
        for l in open(os.path.join(emit, "externs.h"), errors="replace"):
            if "__noreturn" in l or "_Noreturn" in l:
                m = re.search(r"\b([A-Za-z_]\w*)\s*\(", l.split("__noreturn")[-1])
                if m: noret.add(m.group(1))
    base = 0x180000000
    out = subprocess.run(["llvm-objdump", "-d", "--no-show-raw-insn", "--section=.text", dll], capture_output=True, text=True).stdout
    ins = re.compile(r"^\s*([0-9a-f]+):\s+(\S+)\s*(.*)$")
    prev = None
    hits = {}
    for line in out.splitlines():
        m = ins.match(line)
        if not m: continue
        va, op, rest = int(m.group(1), 16), m.group(2), m.group(3)
        if op == "int3" and prev and prev[1] == "callq" and not any(a <= va - 0x180000000 < b for a, b in orig):
            tgt = re.search(r"<([^>+]+)", prev[2])
            name = tgt.group(1) if tgt else prev[2]
            if name.startswith("__imp_"): name = name[6:]
            tv = re.match(r"0x([0-9a-f]+)", prev[2])
            if tv:   # lld names by the nearest symbol: resolve the exact callee from the map
                t = int(tv.group(1), 16) - base
                i = bisect.bisect_right(keys, t) - 1
                if i >= 0 and syms[i][0] == t: name = syms[i][1]
            base_name = re.sub(r"_18[0-9A-F]{7}$", "", name)   # `abort_18078A000` (an import thunk) is abort
            if name not in noret and base_name not in noret:
                r = va - base
                i = bisect.bisect_right(keys, r) - 1
                where = f"{syms[i][1]}+0x{r - syms[i][0]:X}" if i >= 0 else hex(r)
                hits.setdefault(name, []).append(where)
        prev = (va, op, rest)
    n = sum(len(v) for v in hits.values())
    print(f"{dll}: {n} call -> int3 site(s) after a callee that returns (clang proved the path undefined)")
    for name, ws in sorted(hits.items(), key=lambda kv: -len(kv[1]))[:40]:
        print(f"  {len(ws):4d}  after {name}: {', '.join(ws[:4])}{' ...' if len(ws) > 4 else ''}")
    return min(n, 255)


if __name__ == "__main__":
    sys.exit(main())
