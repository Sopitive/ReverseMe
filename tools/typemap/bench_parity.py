#!/usr/bin/env python3
"""bench_parity.py -- Hex-Rays parity of the decompile after a type import (docs/DECOMP_SCORECARD.md, typemap).

Compares, for N functions that carry user prototypes / types in an IDA database, Hex-Rays' own pseudocode (idalib, a
COPY of the database) with ReverseMe's before the import (empty store) and after it (the imported store).

    python3 tools/typemap/bench_parity.py --rm build/reverseme --module halo3.dll --ref-db COPY.i64 \
        --annot-after DIR --annot-before DIR --n 300 --work DIR [--extra-args "--no-name-locals"]

Metrics per variant (sums over the functions, per-function means in the table): signature text equal to IDA's,
function name / return type / parameter types / parameter names equal, `->` member accesses, raw `*(T *)(p + n)` /
`*((T *)p + n)` dereferences, named locals (not v<N> / a<N>), casts, body lines.  Needs: tools/ref_ida.py (idalib).
"""
import argparse, hashlib, json, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "truthbench"))
try:
    from metrics import readability
except Exception:  # truthbench not importable: a small stand-in
    def readability(body, src):
        return {"casts": len(re.findall(r"\(\s*(?:unsigned\s+)?[A-Za-z_][\w ]*\*?\s*\)\s*[\w(*&]", body)),
                "raw_derefs": len(re.findall(r"\*\s*\(\s*\(?\s*[A-Za-z_][\w ]*\*+\s*\)", body)), "lines": body.count("\n")}


def run(cmd, env=None, out=None):
    e = dict(os.environ)
    if env:
        e.update(env)
    p = subprocess.run(cmd, env=e, capture_output=True, text=True)
    return p.stdout


def split_funcs(text):
    """one decompiled function per top-level `{ ... }` block (column-0 brace)."""
    out, cur = [], []
    for ln in text.splitlines():
        if ln.startswith("[ReverseMe]") or ln.startswith("[types]") or ln.startswith("[dc]"):
            continue
        cur.append(ln)
        if ln == "}":
            out.append("\n".join(cur)); cur = []
    return out


def sig_of(code):
    code = re.sub(r"^(?://[^\n]*\n)+", "", code)   # Hex-Rays' leading comment lines (`// attributes: thunk`, library notes)
    i = code.find("\n{")
    s = code[:i] if i >= 0 else code.splitlines()[0]
    s = re.sub(r"//[^\n]*", "", s)
    s = re.sub(r"\s+", " ", s).strip()
    return re.sub(r"\(\s+", "(", re.sub(r"\s+\)", ")", s))   # a wrapped signature (`f(\n        int a,`) reads like a one-line one


def parse_sig(s):
    m = re.match(r"^(.*?)\b(__fastcall|__cdecl|__stdcall|__thiscall|__usercall|__userpurge)\s+(.*?)\((.*)\)$", s)
    if not m:
        return None
    ret, cc, name, ps = m.group(1).strip(), m.group(2), m.group(3).strip(), m.group(4)
    params, depth, cur = [], 0, ""
    for ch in ps:
        if ch in "(<": depth += 1
        if ch in ")>": depth -= 1
        if ch == "," and depth == 0:
            params.append(cur.strip()); cur = ""
        else:
            cur += ch
    if cur.strip():
        params.append(cur.strip())
    pt, pn = [], []
    for p in params:
        mm = re.match(r"^(.*?)([A-Za-z_]\w*)$", p)
        if mm and mm.group(1).strip():
            pt.append(re.sub(r"\s+", " ", mm.group(1)).strip()); pn.append(mm.group(2))
        else:
            pt.append(p); pn.append("")
    return {"ret": ret, "cc": cc, "name": name, "ptypes": pt, "pnames": pn}


DECL = re.compile(r"^\s+(?:const\s+|unsigned\s+|signed\s+|struct\s+)*[A-Za-z_][\w:<>, ]*?[\s*]+([A-Za-z_]\w*)(?:\[[^\]]*\])*;(?:\s*//.*)?$")


def locals_of(code):
    names = []
    body = code[code.find("\n{") + 2:] if "\n{" in code else code
    for ln in body.splitlines():
        if not ln.strip():
            if names:
                break
            continue
        m = DECL.match(ln)
        if m:
            names.append(m.group(1))
        else:
            break
    return names


def metrics(code):
    sig = sig_of(code)
    body = code[code.find("\n{"):] if "\n{" in code else code
    code_nc = re.sub(r"//[^\n]*", "", body)
    ls = locals_of(code)
    r = readability(code_nc, None)
    m = {
        "arrows": len(re.findall(r"->", code_nc)),
        "raw": len(re.findall(r"\*\s*\(\s*\(?\s*(?:const\s+)?[A-Za-z_][\w ]*\*+\s*\)", code_nc)),
        "locals": len(ls),
        "named": sum(1 for n in ls if not re.match(r"^v\d+$", n)),
        "casts": r.get("casts", 0),
        "lines": len([l for l in code_nc.splitlines() if l.strip() and l.strip() not in ("{", "}")]),
        "sig": parse_sig(sig),
        "sigtext": sig,
    }
    return m


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rm", default="build/reverseme")
    ap.add_argument("--module", default="halo3.dll")
    ap.add_argument("--ref-db", required=True)
    ap.add_argument("--exe", help="the module (for ref_ida's cache key); default: derived from the db")
    ap.add_argument("--annot-after", required=True)
    ap.add_argument("--annot-before", required=True)
    ap.add_argument("--n", type=int, default=300)
    ap.add_argument("--work", required=True)
    ap.add_argument("--extra-args", default="")
    ap.add_argument("--user-rvas", help="file with the rvas whose prototype a person set (the export's user_proto): listed first, and reported as their own subset")
    ap.add_argument("--rvas", help="file with one rva per line (default: select from the applied store)")
    ap.add_argument("--out", help="write the report (markdown) here")
    a = ap.parse_args()
    os.makedirs(a.work, exist_ok=True)
    env_after = {"REVERSEME_ANNOT_DIR": a.annot_after}
    env_before = {"REVERSEME_ANNOT_DIR": a.annot_before}
    # ---- the corpus
    cand = []
    if a.rvas:
        cand = [int(x.split()[0], 0) for x in open(a.rvas) if x.strip()]
    else:
        import glob
        ap_json = glob.glob(os.path.join(a.annot_after, "usertypes", "*.applied.json"))[0]
        d = json.load(open(ap_json))
        protos = {int(p["fn"], 16): p for p in d.get("protos", [])}
        cand = sorted(protos)
        userset = set(int(x.split()[0], 0) for x in open(a.user_rvas) if x.strip()) if a.user_rvas else set()
        def prio(r):
            t = json.dumps(protos[r])
            return (0 if (r in userset or "c_bitstream" in t) else 1, hashlib.md5(str(r).encode()).hexdigest())
        cand.sort(key=prio)
        cand = cand[: max(a.n * 2, 400)]
    # ---- Hex-Rays
    ref_path = os.path.join(a.work, "ref_ida.jsonl")
    if not os.path.exists(ref_path):
        rl = os.path.join(a.work, "rvas.txt")
        open(rl, "w").write("\n".join("0x%X" % r for r in cand) + "\n")
        env = {"REVERSEME_CACHE": os.path.join(a.work, "idacache")}
        os.makedirs(env["REVERSEME_CACHE"], exist_ok=True)
        subprocess.run([sys.executable, os.path.join(HERE, "..", "ref_ida.py"), "--idb", a.exe or a.ref_db, "--out", ref_path,
                        "--rva-file", rl], env=dict(os.environ, **env), check=True, capture_output=True)
    ref = {}
    for ln in open(ref_path):
        d = json.loads(ln)
        if d.get("pseudocode") and not d.get("error"):
            ref[d["rva"]] = d["pseudocode"]
    rvas = [r for r in cand if r in ref and ref[r].count("\n") >= 6][: a.n]
    # ---- ours
    def ours(tag, env):
        path = os.path.join(a.work, "ours_%s.c" % tag)
        if not os.path.exists(path):
            chunks = []
            for i in range(0, len(rvas), 40):
                cmd = [a.rm, "func", a.module] + ["0x%X" % r for r in rvas[i:i + 40]] + a.extra_args.split()
                chunks.append(run(cmd, env))
            open(path, "w").write("\n".join(chunks))
        return split_funcs(open(path).read())
    res = {}
    for tag, env in (("before", env_before), ("after", env_after)):
        fs = ours(tag, env)
        if len(fs) != len(rvas):
            print("warning: %s produced %d functions for %d rvas" % (tag, len(fs), len(rvas)), file=sys.stderr)
        res[tag] = {r: f for r, f in zip(rvas, fs)}
    # ---- table
    rows = {"ours before import": res["before"], "ours after import": res["after"], "Hex-Rays": {r: ref[r] for r in rvas}}
    summ = {}
    per = {}
    for k, fs in rows.items():
        ms = {r: metrics(c) for r, c in fs.items()}
        per[k] = ms
        n = len(ms)
        s = {m: sum(x[m] for x in ms.values()) for m in ("arrows", "raw", "locals", "named", "casts", "lines")}
        s["n"] = n
        summ[k] = s
    def eq(k, f):
        c = 0
        for r in rvas:
            a_, b_ = per[k][r]["sig"], per["Hex-Rays"][r]["sig"]
            if a_ and b_ and f(a_, b_):
                c += 1
        return c
    subset = []
    try:
        import glob
        ap_json = glob.glob(os.path.join(a.annot_after, "usertypes", "*.applied.json"))[0]
        pr = {int(p["fn"], 16): p for p in json.load(open(ap_json)).get("protos", [])}
        userset = set(int(x.split()[0], 0) for x in open(a.user_rvas) if x.strip()) if a.user_rvas else set()
        subset = [r for r in rvas if r in pr and (r in userset if userset else "c_bitstream" in json.dumps(pr[r]))]
    except Exception:
        pass
    def table(rs, title):
        o = ["", title, "", "| variant | functions | `->` | raw derefs | casts | named / locals | lines | sig text == IDA | ret | param types | param names |", "|---|---|---|---|---|---|---|---|---|---|---|"]
        for k in rows:
            ms = [per[k][r] for r in rs]
            sm = {m: sum(x[m] for x in ms) for m in ("arrows", "raw", "locals", "named", "casts", "lines")}
            if k == "Hex-Rays":
                tail = "| | | |"
            else:
                H = per["Hex-Rays"]
                st = sum(1 for r in rs if per[k][r]["sigtext"] == H[r]["sigtext"])
                rt = sum(1 for r in rs if per[k][r]["sig"] and H[r]["sig"] and per[k][r]["sig"]["ret"] == H[r]["sig"]["ret"])
                pt = sum(1 for r in rs if per[k][r]["sig"] and H[r]["sig"] and per[k][r]["sig"]["ptypes"] == H[r]["sig"]["ptypes"])
                pn = sum(1 for r in rs if per[k][r]["sig"] and H[r]["sig"] and per[k][r]["sig"]["pnames"] == H[r]["sig"]["pnames"])
                tail = "| %d | %d | %d | %d |" % (st, rt, pt, pn)
            o.append("| %s | %d | %d | %d | %d | %d / %d | %d %s" % (k, len(rs), sm["arrows"], sm["raw"], sm["casts"], sm["named"], sm["locals"], sm["lines"], tail))
        return o
    out = []
    out.append("| variant | functions | `->` | raw derefs | casts | named locals / locals | lines | sig text == IDA | ret | name | param types | param names |")
    out.append("|---|---|---|---|---|---|---|---|---|---|---|---|")
    for k in rows:
        s = summ[k]
        if k == "Hex-Rays":
            tail = "| (100%) | | | | |"
        else:
            st = sum(1 for r in rvas if per[k][r]["sigtext"] == per["Hex-Rays"][r]["sigtext"])
            tail = "| %d | %d | %d | %d | %d |" % (st, eq(k, lambda x, y: x["ret"] == y["ret"]), eq(k, lambda x, y: x["name"] == y["name"]),
                                                  eq(k, lambda x, y: x["ptypes"] == y["ptypes"]), eq(k, lambda x, y: x["pnames"] == y["pnames"]))
        out.append("| %s | %d | %d | %d | %d | %d / %d | %d %s" % (k, s["n"], s["arrows"], s["raw"], s["casts"], s["named"], s["locals"], s["lines"], tail))
    if subset:
        out += table(subset, "Functions with a prototype a person set (%d; IDA user_proto):" % len(subset))
    # worst offenders: after-import functions farthest from IDA (raw derefs, arrows missing, sig mismatch)
    worst = []
    for r in rvas:
        a_, h_ = per["ours after import"][r], per["Hex-Rays"][r]
        score = max(0, a_["raw"] - h_["raw"]) + max(0, h_["arrows"] - a_["arrows"]) + abs(a_["casts"] - h_["casts"]) // 2 + (0 if a_["sigtext"] == h_["sigtext"] else 3)
        worst.append((score, r))
    worst.sort(reverse=True)
    out.append("")
    out.append("Worst offenders (after import; score = extra raw derefs + missing `->` + cast gap/2 + 3 for a signature mismatch):")
    out.append("")
    out.append("| rva | score | raw (ours/IDA) | `->` (ours/IDA) | casts (ours/IDA) | signature ours | signature IDA |")
    out.append("|---|---|---|---|---|---|---|")
    for sc, r in worst[:12]:
        a_, h_ = per["ours after import"][r], per["Hex-Rays"][r]
        out.append("| 0x%X | %d | %d/%d | %d/%d | %d/%d | `%s` | `%s` |" % (r, sc, a_["raw"], h_["raw"], a_["arrows"], h_["arrows"], a_["casts"], h_["casts"],
                                                                      a_["sigtext"][:110], h_["sigtext"][:110]))
    text = "\n".join(out) + "\n"
    print(text)
    if a.out:
        open(a.out, "w").write(text)
    json.dump({"rvas": rvas, "summary": summ}, open(os.path.join(a.work, "summary.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
