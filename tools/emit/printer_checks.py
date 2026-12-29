"""Compile-and-inspect checks for dc's C printer (the semantic gate interprets IR, not the text).

    python3 -I tools/emit/printer_checks.py <emit dir> [corpus] [--clang clang] [--keep dir]

<emit dir> is a tree after `decompile-all` + `emit --compile` (per-function units and the
precompiled externs.h in .build/). Each corpus line is `0xRVA check[,check...]  # why`; the
function's unit is compiled with clang -O2 for x86_64-pc-windows-msvc and its object inspected:

  noinit        no -Wuninitialized / -Wsometimes-uninitialized warning in the unit
  sar / shr     the object has that shift, `shr:0x3f` with that count (the stock code's signedness
                survived the C types)
  unaligned     no aligned 16-byte move through a non-frame pointer (movaps/movdqa/movapd): the stock
                code used movups there (a folded operand the stock code also folds is aligned)
  alloca        a run-time sized stack allocation (`sub rsp, reg` or a __chkstk call)
  noref:NAME    the object does not reference NAME (a call to the CFG dispatch stub must go through
                the function pointer in rax, not to the stub)
  src:TEXT      the unit's C text contains TEXT (`src:_QWORD~v6[18];`: a frame region declared as an array of its element;
                `~` stands for a space in src: and nosrc: texts)
  has:MNEMONIC  the object has that instruction (`has:idiv`: a signed division stayed signed)
  nosrc:TEXT    the unit's C text does not contain TEXT (`nosrc:__umulh(0x`: a 32-bit multiply-high by a constant is
                printed as `(unsigned)(((unsigned __int64)a * b) >> 32)`, never as the 64-bit __umulh, which is 0 there)
  tail          the object tail-jumps (a jmp carrying a relocation), as the stock code does
  nogoto        the C text has no `goto` (structuring: a shared tail copied or a loop exit turned into break)
  nowhile1      the C text has no `while ( 1 )` (the loop test became a real condition / do-while)
  dowhile       the C text has a `do { } while ( cond );` loop
  switch        the C text has a `switch`

Exit status 1 when any check fails. Default corpus: tools/corpus/haloreach_printer.txt.
"""
import os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
FLAGS = ["-target", "x86_64-pc-windows-msvc", "-fms-extensions", "-std=gnu17", "-flax-vector-conversions=all",
         "-fno-builtin", "-fwrapv", "-fno-strict-aliasing", "-fno-delete-null-pointer-checks", "-ferror-limit=0", "-fno-color-diagnostics", "-O2", "-msse4.2", "-mpopcnt", "-Wno-everything",
         "-Wuninitialized", "-Wsometimes-uninitialized"]
ALIGNED_MOVE = re.compile(r"\b(v?movaps|v?movapd|v?movdqa)\b.*xmmword ptr \[(?!rsp|rbp)")


def compile_unit(clang, bd, rva, keep):
    unit = os.path.join(bd, "fn", "%08X.c" % rva)
    obj = os.path.join(keep, "%08X.o" % rva)
    p = subprocess.run([clang, "-c"] + FLAGS + ["-include-pch", os.path.join(keep, "externs.pch"), unit, "-o", obj],
                       capture_output=True, text=True)
    if p.returncode != 0:
        return None, p.stderr, ""
    dis = subprocess.run(["llvm-objdump", "-d", "-r", "--no-show-raw-insn", "-M", "intel", obj],
                         capture_output=True, text=True).stdout
    return obj, p.stderr, dis


def check(name, warn, dis, text=""):
    insns = [" ".join(l.split(":", 1)[1].split()) for l in dis.splitlines() if re.match(r"^\s+[0-9a-f]+:", l)]
    if name == "noinit":
        w = [l for l in warn.splitlines() if "uninitialized" in l and "warning" in l]
        return not w, (w[0] if w else "")
    if name.split(":")[0] in ("sar", "shr"):   # sar / shr:0x3f (with that shift count)
        op, _, cnt = name.partition(":")
        hit = [i for i in insns if i.startswith(op + " ") and (not cnt or i.endswith(", " + cnt))]
        return bool(hit), "no %s in the rebuilt code" % name if not hit else hit[0]
    if name == "unaligned":
        bad = [i for i in insns if ALIGNED_MOVE.search(i)]
        return not bad, bad[0] if bad else ""
    if name == "alloca":
        hit = [i for i in insns if re.match(r"sub\s+rsp, r\w+$", i) or "chkstk" in i]
        return bool(hit), "" if hit else "no dynamic stack allocation"
    if name == "tail":   # the stock code tail-jumps: the rebuilt function must too (a jmp carrying a relocation)
        lines = dis.splitlines()
        ok = any(re.search(r"\bjmp\b", a) and "REL32" in b for a, b in zip(lines, lines[1:]))
        return ok, "" if ok else "no tail jump (a call and a ret instead)"
    if name.startswith("src:"):
        t = name.split(":", 1)[1].replace("~", " ")
        return t in text, "" if t in text else "the unit lacks " + t
    if name.startswith("has:"):
        m = name.split(":", 1)[1]
        hit = [i for i in insns if i.split(" ")[0] == m]
        return bool(hit), "" if hit else "no %s in the rebuilt code" % m
    if name.startswith("nosrc:"):
        t = name.split(":", 1)[1].replace("~", " ")
        return t not in text, "the unit contains " + t if t in text else ""
    if name == "nogoto":
        return not re.search(r"\bgoto\b", text), "goto in the C text" if re.search(r"\bgoto\b", text) else ""
    if name == "nowhile1":
        return "while ( 1 )" not in text, "while ( 1 ) in the C text" if "while ( 1 )" in text else ""
    if name == "dowhile":
        hit = re.search(r"^\s*\}\s*\n?\s*while \( .* \);\s*$", text, re.M)
        return bool(hit), "" if hit else "no do-while in the C text"
    if name == "switch":
        return "switch (" in text, "" if "switch (" in text else "no switch in the C text"
    if name.startswith("noref:"):
        sym = name.split(":", 1)[1]
        return sym not in dis, "references " + sym if sym in dis else ""
    return False, "unknown check " + name


def main():
    args = [a for a in sys.argv[1:]]
    clang = args[args.index("--clang") + 1] if "--clang" in args else "clang"
    keep = args[args.index("--keep") + 1] if "--keep" in args else None
    pos = [a for i, a in enumerate(args) if not a.startswith("--") and (i == 0 or args[i - 1] not in ("--clang", "--keep"))]
    emit = pos[0]
    corpus = pos[1] if len(pos) > 1 else os.path.join(HERE, "..", "corpus", "haloreach_printer.txt")
    bd = os.path.join(emit, ".build")
    keep = keep or os.path.join(bd, "printer_checks")
    os.makedirs(keep, exist_ok=True)
    # externs.h precompiled with these flags (emit's own PCH is built for -fsyntax-only at -O0)
    subprocess.run([clang, "-x", "c-header"] + FLAGS + [os.path.join(emit, "externs.h"), "-o", os.path.join(keep, "externs.pch")], check=True)
    fails = total = 0
    for line in open(corpus):
        line = line.split("#", 1)
        why = line[1].strip() if len(line) > 1 else ""
        f = line[0].split()
        if not f:
            continue
        rva = int(f[0], 16)
        obj, warn, dis = compile_unit(clang, bd, rva, keep)
        for name in f[1].split(","):
            total += 1
            ok, detail = (False, "does not compile: " + warn.strip().splitlines()[0][:120]) if obj is None else check(name, warn, dis, open(os.path.join(bd, "fn", "%08X.c" % rva)).read())
            if not ok:
                fails += 1
            print("%-5s 0x%-8X %-28s %s" % ("ok" if ok else "FAIL", rva, name, (detail or why)[:140]))
    print("printer checks: %d/%d ok" % (total - fails, total))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
