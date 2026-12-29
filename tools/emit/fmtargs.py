#!/usr/bin/env python3
"""fmtargs.py <emit-dir> -- printf-style calls given fewer arguments than their format string reads.

A variadic call that dc gave too few arguments reads garbage for the rest: `sprintf(buf, "%s_x%d%s", s, n)` (the
original passes ".bin" in the first stack slot) -- the last %s dereferenced a stale register and the rebuilt game
died entering Forge. The format is the literal the call names (compilable output keeps it as a comment next to the
data object: `(char *)&unk_X /* "%s_x%d%s" */`). Counts conversions (`%%` excluded, `*` widths count) and compares
them with the arguments after the format. Exit status = number of short calls (capped at 255)."""
import glob, os, re, sys

CONV = re.compile(r"%(?:%|[-+ #0']*(\*|\d+)?(?:\.(\*|\d+))?(?:hh|h|ll|l|L|z|j|t|I64|I32|I|w)?([diouxXeEfFgGaAcCsSpn]))")


def needed(fmt):
    n = 0
    for m in CONV.finditer(fmt):
        if m.group(0) == "%%": continue
        n += (m.group(1) == "*") + (m.group(2) == "*") + 1
    return n


def split_args(s):
    """Top-level comma split of a call's argument text (strings and comments respected)."""
    out, depth, cur, i = [], 0, "", 0
    while i < len(s):
        c = s[i]
        if s.startswith("/*", i):
            j = s.find("*/", i + 2); j = len(s) if j < 0 else j + 2; cur += s[i:j]; i = j; continue
        if c == '"':
            j = i + 1
            while j < len(s) and s[j] != '"': j += 2 if s[j] == "\\\\" else 1
            cur += s[i:j + 1]; i = j + 1; continue
        if c in "([": depth += 1
        elif c in ")]":
            if depth == 0: out.append(cur); return out, i
            depth -= 1
        elif c == "," and depth == 0: out.append(cur); cur = ""; i += 1; continue
        cur += c; i += 1
    return out, i


def main():
    d = sys.argv[1]
    lit = re.compile(r'/\* ("(?:[^"\\\\]|\\\\.)*") \*/')
    n, ex = 0, []
    for f in glob.glob(os.path.join(d, "src", "*.c")):
        for ln in open(f, errors="replace"):
            if "%" not in ln: continue
            for m in re.finditer(r"\b([A-Za-z_]\w*)\(", ln):
                args, _ = split_args(ln[m.end():])
                for k, a in enumerate(args):
                    q = lit.search(a)
                    if not q or "%" not in q.group(1): continue
                    fmt = bytes(q.group(1)[1:-1], "utf-8").decode("unicode_escape", "ignore")
                    need, have = needed(fmt), len(args) - k - 1
                    if need > have:
                        n += 1
                        if len(ex) < 12: ex.append(f"{os.path.basename(f)}: {m.group(1)}(... {q.group(1)}) {have} of {need} argument(s)")
                    break
    print(f"{d}: {n} printf-style call(s) with fewer arguments than the format reads")
    for e in ex: print("  " + e)
    return min(n, 255)


if __name__ == "__main__":
    sys.exit(main())
