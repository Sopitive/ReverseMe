"""Printed prototypes vs machine-level argument liveness (machfacts.py), over a decompile-all tree.

    python3 -I tools/emit/protoaudit.py <facts.json> <tree> [<tree> ...] [--list N]

<tree> is a decompile-all output directory (its fn/<RVA>.c units). For each function, each declared
register parameter (slot 0-3: rcx rdx r8 r9, xmm0-3 for float/double) is
  read     the machine code reads that register (facts livein)
  extra    declared, the machine never reads the register, and the body does not use the name (harmless:
           a compiler reads nothing for it)
  used     declared, the machine never reads the register, but the body uses the name: the rebuilt code
           reads an argument register the original does not (what an equivalence harness flags)
Functions are counted once per class (the worst slot). The oracle under-reports reads (indirect calls and
unknown imports read nothing), so `used` rows include some of its misses; compare trees, not absolutes.
"""
import collections, json, os, re, sys

ARGS = ["rcx", "rdx", "r8", "r9", "xmm0", "xmm1", "xmm2", "xmm3"]


def split_params(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return [] if out == ["void"] else out


def proto(path):
    """(params, body) of the unit's function: params as (type text, name)."""
    text = open(path, errors="replace").read()
    for m in re.finditer(r"^[^/#\s][^\n]*?\b(sub_\w+|\w+)\s*\((.*)\)\s*\n\{", text, re.M):
        ps = []
        for p in split_params(m.group(2)):
            n = re.search(r"(\w+)\s*(\[[^\]]*\])?$", p)
            ps.append((p, n.group(1) if n else ""))
        return ps, text[m.end():]
    return None, None


def audit(facts, tree):
    cnt, ex = collections.Counter(), collections.defaultdict(list)
    nparams = collections.Counter()
    for f in sorted(os.listdir(os.path.join(tree, "fn"))):
        if not f.endswith(".c"):
            continue
        rva = f[:8].lstrip("0") or "0"
        fa = facts.get(rva)
        ps, body = proto(os.path.join(tree, "fn", f))
        if fa is None or ps is None:
            cnt["skipped"] += 1
            continue
        if any(p == "..." for p, _ in ps):
            cnt["variadic"] += 1
            continue
        cnt["functions"] += 1
        live = set(fa["livein"])
        worst = "read"
        for i, (p, name) in enumerate(ps[:4]):
            flt = bool(re.match(r"(const\s+)?(float|double|__m128\w*)\b", p)) and "*" not in p
            reg = ARGS[4 + i] if flt else ARGS[i]
            if reg in live or ARGS[i] in live or ARGS[4 + i] in live:
                continue
            used = bool(name) and re.search(r"\b%s\b" % re.escape(name), body) is not None
            k = "used" if used else "extra"
            if k == "used" or worst == "read":
                worst = k
        nparams[len(ps)] += 1
        hi = max([k % 4 + 1 for k, a in enumerate(ARGS) if a in live] or [0])
        if len(ps) < hi:
            cnt["fewer"] += 1
            ex["fewer"].append(rva)
        if worst != "read":
            cnt[worst] += 1
            ex[worst].append(rva)
    return cnt, ex, nparams


def main():
    facts = json.load(open(sys.argv[1]))
    nlist = int(sys.argv[sys.argv.index("--list") + 1]) if "--list" in sys.argv else 8
    trees = [a for a in sys.argv[2:] if not a.startswith("--") and not a.isdigit()]
    for t in trees:
        cnt, ex, nparams = audit(facts, t)
        print("%s: %d functions; declared register params the machine never reads: used in body %d, unused %d;"
              " fewer params than read %d; params total %d" % (t, cnt["functions"], cnt["used"], cnt["extra"], cnt["fewer"],
                                                              sum(k * v for k, v in nparams.items())))
        for k in ("used", "extra", "fewer"):
            print("   %-6s %s" % (k, " ".join("0x" + r for r in ex[k][:nlist])))


if __name__ == "__main__":
    main()
