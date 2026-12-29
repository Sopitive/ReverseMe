"""Uninitialised-read worklist over an emitted tree (docs/EMIT.md, "Uninit worklist").

    python3 -I tools/emit/uninit_worklist.py <emit dir> [--jobs N] [--out worklist.tsv] [--clang clang]

Runs clang -Wuninitialized -Wsometimes-uninitialized on every per-function unit that
`emit --compile` left in <dir>/.build/fn (each against the precompiled externs.h), and
prints the gate number: functions that read a variable no path sets. Each warning is
classified by how the C reads the variable (call argument k, return value, call target,
operand ...) and, when dc printed one, by the `[dc] uninit:` declaration note naming the
machine location (REVERSEME_DC_UNINIT_NOTES=1 at decompile time). The TSV has one row per
(function, variable): rva, variable, warning kind, use bucket, dc note, source line.
"""
import argparse, collections, concurrent.futures as cf, glob, os, re, subprocess, sys

# the target flags must match emit's (its precompiled externs.h is built with them)
FLAGS = ["-fsyntax-only", "-target", "x86_64-pc-windows-msvc", "-msse4.2", "-mpopcnt", "-fms-extensions", "-std=gnu17",
         "-flax-vector-conversions=all", "-fno-builtin", "-ferror-limit=0", "-fno-caret-diagnostics",
         "-fno-color-diagnostics", "-Wno-everything", "-Wuninitialized", "-Wsometimes-uninitialized"]

WARN = re.compile(r"^(?:.*/)?([0-9A-F]{8})\.c:(\d+):(\d+): warning: variable '(\w+)' is (uninitialized when used here|"
                  r"used uninitialized whenever .*?|uninitialized when captured.*?) \[-W([\w-]+)\]")


def run(clang, pch, path):
    p = subprocess.run([clang] + FLAGS + ["-include-pch", pch, path], capture_output=True, text=True)
    return path, p.stderr


def bucket(line, col, var):
    """How the C text reads `var` at line[col-1:]."""
    s = line.strip()
    pre = line[:col - 1]
    # call target: `((T (*)(...))v3)(...)` or `v3(` / `(*(...)(v3 + k))(...)`
    if re.search(r"\(\s*\*?\s*\(?[^()]*\(\s*\*+\s*\)\s*\([^()]*\)\)\s*$", pre) or line[col - 1:].startswith(var + "("):
        return "call-target"
    depth, k, i = 0, 0, len(pre) - 1
    while i >= 0:
        c = pre[i]
        if c in ")]":
            depth += 1
        elif c in "([":
            if depth == 0:
                m = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*$", pre[:i])
                if c == "(" and m and m.group(1) not in ("if", "while", "switch", "return", "sizeof"):
                    name = m.group(1)
                    if name.startswith("_mm_") or name.startswith("__") or name.isupper() or name.startswith("COERCE"):
                        return "intrinsic-operand"
                    return "call-arg%d" % (k + 1)
                if c == "(" and pre[:i].rstrip().endswith(")"):
                    return "call-arg%d" % (k + 1)   # indirect call through a cast
                if c == "[":
                    return "index"
                depth = 0
                k = 0
                i -= 1
                continue
            depth -= 1
        elif c == "," and depth == 0:
            k += 1
        i -= 1
    if s.startswith("return"):
        return "return"
    if re.match(r"\s*%s\s*[-+*/|&^]?=" % var, line[col - 1:]) or re.search(r"[-+*/|&^]=\s*$", pre):
        return "compound-assign"
    if re.search(r"\b(if|while)\s*\(", pre):
        return "condition"
    return "operand"


def cause(note):
    """Root-cause bucket of one `[dc] uninit:` note (docs/DECOMPILER.md, "Fixed: rebuild blockers")."""
    if note.startswith("clobber"):
        return "A call-clobbered register read after the call"
    m = re.match(r"live-in (\S+)", note)
    if m:
        r = m.group(1)
        if r.startswith("stack-"):
            return "C never-written frame slot (dead stack argument, half-written outgoing slot)"
        if r.startswith("stack+"):
            return "F stack parameter / home slot outside the signature"
        if r in ("rax", "r10", "r11", "rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15") or (r.startswith("xmm") and int(r[3:]) >= 4):
            return "B entry value of a non-argument register"
        return "E argument register that is no parameter of its kind"
    if note == "undef":
        return "D undefined value printed as a variable"
    if note.startswith("frame"):
        return "G escaped frame slot read before written"
    return "H other (no note: run decompile-all with REVERSEME_DC_UNINIT_NOTES=1)"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dir")
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 8)
    ap.add_argument("--out", default=None)
    ap.add_argument("--clang", default="clang")
    ap.add_argument("--top", type=int, default=25)
    a = ap.parse_args()
    bd = os.path.join(a.dir, ".build")
    pch = os.path.join(bd, "externs.pch")
    units = sorted(glob.glob(os.path.join(bd, "fn", "*.c")))
    if not units or not os.path.exists(pch):
        sys.exit("no .build/fn units or externs.pch under %s: run `reverseme emit <module> --out %s --compile` first" % (a.dir, a.dir))
    rows = []
    with cf.ThreadPoolExecutor(a.jobs) as ex:
        for path, err in ex.map(lambda u: run(a.clang, pch, u), units):
            if "precompiled file" in err and "error:" in err:
                sys.exit("%s: the PCH does not match these flags (%s)" % (path, err.strip().splitlines()[0]))
            lines = None
            seen = set()
            for l in err.splitlines():
                m = WARN.match(l)
                if not m:
                    continue
                rva, ln, col, var, what, flag = m.group(1), int(m.group(2)), int(m.group(3)), m.group(4), m.group(5), m.group(6)
                if (var, ln, col) in seen:
                    continue
                seen.add((var, ln, col))
                if lines is None:
                    lines = open(path, errors="replace").read().split("\n")
                src = lines[ln - 1] if ln - 1 < len(lines) else ""
                note = ""
                for d in lines[2:lines.index("") if "" in lines else 400]:
                    mm = re.match(r"\s*[^;]*\b%s(\[[^]]*\])?;\s*// \[dc\] uninit: (.*)$" % var, d)
                    if mm:
                        note = mm.group(2).strip()
                        break
                kind = "always" if flag == "uninitialized" else "sometimes"
                rows.append((rva, var, kind, bucket(src, col, var), note, src.strip()[:200]))
    fns = sorted({r[0] for r in rows})
    print("uninit-read functions: %d of %d units (%d warnings)" % (len(fns), len(units), len(rows)))
    for title, key in (("use bucket", lambda r: r[3] if not r[3].startswith("call-arg") or r[3] in ("call-arg1", "call-arg2", "call-arg3", "call-arg4") else "call-arg5+"),
                       ("root cause", lambda r: cause(r[4].split("; ")[0])),
                       ("dc note", lambda r: re.sub(r"by (?!indirect)\w+", "by F", re.sub(r"0x[0-9A-F]+", "X", r[4])) or "(none)")):
        byf = collections.defaultdict(set)
        cnt = collections.Counter()
        for r in rows:
            byf[key(r)].add(r[0]); cnt[key(r)] += 1
        print("\nby %s (functions, warnings):" % title)
        for k, v in sorted(byf.items(), key=lambda kv: -len(kv[1]))[:a.top]:
            print("  %6d %7d  %s" % (len(v), cnt[k], k))
    if a.out:
        with open(a.out, "w") as f:
            f.write("rva\tvar\tkind\tuse\tdc_note\tline\n")
            for r in rows:
                f.write("\t".join(r) + "\n")


if __name__ == "__main__":
    main()
