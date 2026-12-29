"""Build an engine directory for correct.py: header.h, units/<RVA>.c, syms.json, lang.

    python3 -I tools/truthbench/units.py dc     --emit <decompile-all + emit --compile dir> --out <dir> [--list rvas]
    python3 -I tools/truthbench/units.py ida    --jsonl ida.jsonl --types ida_types.h --out <dir> [--base 0x140000000]
    python3 -I tools/truthbench/units.py ghidra --jsonl ghidra.jsonl --types ghidra_types.h --out <dir>

dc: the emit tree as it is (prelude.h + externs.h; each .build/fn unit), C only.
ida / ghidra: header = the engine's shim (shim/ida.h: Hex-Rays' own defs.h plus Windows typedefs;
shim/ghidra.h: Ghidra's type names and macros) + the engine's exported data types; each unit = the
engine's own declaration of every function/global its text references, then the text. Names with
characters C cannot spell (demangled C++) are renamed the same way in the declaration and the text.
C first, C++ when C fails (lang "c,c++"). Also writes text/<RVA>.c: the plain pseudocode (metrics.py).
"""
import argparse, json, os, re, shutil, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "emit"))
sys.path.insert(0, HERE)


def multi_replace(text, ren):
    """Every key of ren replaced by its value in one pass (a replacement is never rescanned)."""
    if not ren:
        return text
    pat = re.compile("|".join(re.escape(k) for k in sorted(ren, key=len, reverse=True)))
    return pat.sub(lambda m: ren[m.group(0)], text)


def printed_name(proto):
    """The function name in a printed prototype line (`__int64 __fastcall std::foo<int>::operator()(int a1)`)."""
    depth, k = 0, len(proto.rstrip()) - 1
    while k >= 0:                       # the '(' that opens the parameter list: match the last ')'
        c = proto[k]
        depth += c == ")"
        depth -= c == "("
        if c == "(" and depth == 0:
            break
        k -= 1
    m = re.search(r"((?:[\w~$]|operator\s*(?:\(\)|[^\w\s(]+)|<[^()]*?>|::)+)\s*$", proto[max(0, k - 400):max(k, 0)])
    return m.group(1) if m else None


def sanitize(name):
    if re.fullmatch(r"[A-Za-z_]\w*", name):
        return name
    c = cname(name)
    return c if re.fullmatch(r"[A-Za-z_]\w*", c) else "tb_" + re.sub(r"\W", "_", name)


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


def build_dc(a):
    from equiv import externs_map
    emit = os.path.abspath(a.emit)
    write(os.path.join(a.out, "header.h"), '#include "%s/externs.h"\n' % emit)
    syms = externs_map(os.path.join(emit, "externs.h"))
    want = None
    if a.list:
        want = {int(l.split()[0], 16) for l in open(a.list) if l.split() and not l.startswith("#")}
    n = 0
    for f in sorted(os.listdir(os.path.join(emit, ".build", "fn"))):
        if not f.endswith(".c"):
            continue
        r = int(f[:8], 16)
        if want is not None and r not in want:
            continue
        shutil.copyfile(os.path.join(emit, ".build", "fn", f), os.path.join(a.out, "units", f))
        src = os.path.join(emit, "fn", f)
        if os.path.exists(src):
            shutil.copyfile(src, os.path.join(a.out, "text", f))
        n += 1
    json.dump(syms, open(os.path.join(a.out, "syms.json"), "w"))
    write(os.path.join(a.out, "lang"), "c")
    return n


QUAL = re.compile(r"[A-Za-z_$][\w$]*(?:::~?[A-Za-z_$][\w$]*)+")


def cname(text):
    """C++-qualified and IDA anonymous names (`std::exception`, `_CONTEXT::$D2EC...`) -> C identifiers."""
    text = QUAL.sub(lambda m: m.group(0).replace("::~", "__d_").replace("::", "__").replace("$", "_"), text)
    return re.sub(r"\$(\w)", r"_\1", text)


def fix_header(src, dst, pre, log, lang="c", extra=()):
    """The engine's exported types as a header clang accepts: names made C identifiers, then every
    definition block clang rejects is dropped (a struct/union/enum keeps an opaque forward declaration),
    up to 40 rounds. The dropped blocks are listed in <log>."""
    import subprocess
    text = cname(open(src, errors="replace").read())
    text = re.sub(r"^typedef[^;\n]*\bwchar_t;\s*$", "", text, flags=re.M)
    tags = sorted(set(re.findall(r"^\s*(?:typedef\s+)?(struct|union)\s+(?:__declspec\(\w+(?:\(\d+\))?\)\s+|__\w+\s+)*"
                                 r"([A-Za-z_]\w*)\b(?!\s*\()", text, re.M)))
    tags = [(k, n) for k, n in tags if not n.startswith("__declspec")]
    text = "".join("typedef %s %s %s;\n" % (k, n, n) for k, n in tags) + text      # C++-style tagless uses
    blocks = re.split(r"\n(?=/\* \d+ \*/\n|typedef |struct |union |enum |#pragma pack\(push)", text)
    dropped = []
    for _ in range(40):
        body = "\n".join(blocks)
        with open(dst, "w") as f:
            f.write(body)
        p = subprocess.run(["clang", "-fsyntax-only", "-x", lang, "-target", "x86_64-pc-windows-msvc", "-fms-extensions",
                            "-ferror-limit=0", "-w"] + (["-fms-compatibility", "-std=gnu++17"] if lang == "c++" else [])
                           + list(extra) + ["-include", pre, dst], capture_output=True, text=True)
        bad = set()
        for m in re.finditer(r"^%s:(\d+):\d+: error" % re.escape(dst), p.stderr, re.M):
            ln, acc = int(m.group(1)), 0
            for i, b in enumerate(blocks):
                acc += b.count("\n") + 1
                if ln <= acc:
                    bad.add(i)
                    break
        if not bad:
            if "error" in p.stderr:
                sys.stderr.write("units: the shim itself does not compile:\n" + p.stderr[:3000])
            break
        for i in sorted(bad, reverse=True):
            b = blocks[i]
            dropped.append(b.strip().splitlines()[0] if b.strip() else "")
            m = re.search(r"\b(struct|union|enum)\s+(?:__\w+\s+)*([A-Za-z_]\w*)\s*(?:\{|:|\n)", b)
            blocks[i] = "%s %s;" % (m.group(1), m.group(2)) if m and m.group(1) != "enum" else ""
    with open(log, "w") as f:
        f.write("\n".join(dropped) + "\n")
    return len(dropped)


# helpers an engine prints for an inlined instruction pattern (andps -> fabs, an inlined compare loop ->
# strcmp): the unit maps them to an inline form, not to a call the original never makes
HELPER_MAP = {"fabs": "__builtin_fabs", "fabsf": "__builtin_fabsf", "sqrt": "__builtin_sqrt", "sqrtf": "__builtin_sqrtf",
              "fmin": "__builtin_fmin", "fmax": "__builtin_fmax", "fminf": "__builtin_fminf", "fmaxf": "__builtin_fmaxf",
              "strcmp": "tb_strcmp", "_byteswap_ulong": "__builtin_bswap32", "_byteswap_uint64": "__builtin_bswap64",
              "_byteswap_ushort": "__builtin_bswap16"}


def build_tool(a, engine):
    shim = os.path.join(HERE, "shim", engine + ".h")
    if engine == "ghidra":
        import gen_ghidra_ops
        gen_ghidra_ops.main(os.path.join(HERE, "shim", "ghidra_ops.h"))
    pre = os.path.join(a.out, "pre.h")
    pre_text = '#include "%s"\n' % shim
    if engine == "ida":
        pre_text = '#define TB_IDA_INCLUDE "%s/include/defs.h"\n' % os.path.expanduser(a.idadir) + pre_text
    write(pre, pre_text)
    msvc = os.path.expanduser(os.environ.get("RM_MSVC_DIR", "~/tools/msvc"))
    cxx = ["-isystem", "%s/14.29/include" % msvc, "-isystem", "%s/sdk/Include/ucrt" % msvc]
    write(os.path.join(a.out, "cflags_c++"), "\n".join(cxx) + "\n")
    for lg, nm in (("c", "types.h"), ("c++", "types_cxx.h")):
        nd = fix_header(a.types, os.path.join(a.out, nm), pre, os.path.join(a.out, nm + ".dropped.txt"), lg,
                        cxx if lg == "c++" else ())
        print("units: %s types header (%s): %d definitions dropped (%s.dropped.txt)" % (engine, lg, nd, nm))
    write(os.path.join(a.out, "header.h"), '#include "%s"\n#ifdef __cplusplus\n#include "%s"\n#else\n#include "%s"\n'
          '#endif\n#include "%s"\n' % (pre, os.path.join(a.out, "types_cxx.h"), os.path.join(a.out, "types.h"),
                                     os.path.join(HERE, "shim", engine + "_post.h")))
    want = None
    if a.list:
        want = {int(l.split()[0], 16) for l in open(a.list) if l.split() and not l.startswith("#")}
    syms, names, n = {}, {}, 0
    for line in open(a.jsonl):
        r = json.loads(line)
        if want is not None and r["rva"] not in want:
            continue
        if r.get("error") or not r.get("pseudocode"):
            continue
        text = r["pseudocode"].strip("\n") + "\n"
        write(os.path.join(a.out, "text", "%08X.c" % r["rva"]), text)
        decls, body = [], text
        ren = {}
        for d in r.get("decls", []):
            nm = d["name"]
            s = sanitize(nm)
            if s != nm:
                ren[nm] = s
                if nm not in body:   # Ghidra prints some characters of a label differently (`->` as `_>`)
                    m = re.search("(?<!\\w)" + "".join(re.escape(c) if c.isalnum() or c == "_" else r"[^\s,;()\[\]{}]"
                                                         for c in nm) + "(?!\\w)", body)
                    if m:
                        ren[m.group(0)] = s
        own = printed_name(r.get("proto") or text.splitlines()[0]) or r.get("name") or ""
        if own and sanitize(own) != own:
            ren[own] = sanitize(own)
        body = cname(multi_replace(body, ren))
        seen = {"ThreadLocalStoragePointer"} if engine == "ghidra" else set()   # a shim macro (gs:[0x58])
        for d in r.get("decls", []):
            nm = ren.get(d["name"], d["name"])
            if nm in seen:
                continue
            seen.add(nm)
            decl = d.get("decl")
            decl = cname(multi_replace(decl, ren)) if decl else None
            if d["kind"] == "import":
                decls.append("__declspec(dllimport) %s;" % (decl or "__int64 %s()" % nm))
            elif d["kind"] == "func":
                if engine == "ghidra" and decl:   # `undefined f()` = return type unknown: Ghidra's caller
                    decl = re.sub(r"^undefined\s", "undefined8 ", decl)   # text uses the whole register
                decls.append("%s;" % (decl or "__int64 %s()" % nm))
            else:
                decls.append("extern %s;" % (decl or "TB_UNKNOWN %s" % nm))
            if d.get("ea") is not None and d["kind"] != "import":
                syms[nm] = d["ea"]
        if engine == "ghidra":
            body = re.sub(r"\._(\d+)_(\d+)_\b", lambda m: "._TBG_%s_%s" % (m.group(1), m.group(2)), body)
            body = re.sub(r"((?:\*\s*)?[A-Za-z_]\w*(?:\[[^\]]*\])*(?:(?:->|\.)[A-Za-z_]\w*(?:\[[^\]]*\])*)*)\._TBG_(\d+)_(\d+)",
                          r"TBG_PART(\1, \2, \3)", body)
            body = re.sub(r"\bNAN\(", "__builtin_isnan(", body)
            # registers Ghidra could not tie to a variable (in_RAX, unaff_RBX, extraout_XMM0_Da)
            for v in sorted(set(re.findall(r"\b((?:in|unaff|extraout)_\w+)", body)) - seen):
                decls.append("extern long long %s;" % v)
                seen.add(v)
            # names Ghidra prints for an address with no symbol of that spelling
            for v in sorted(set(re.findall(r"\b((?:_DAT|DAT|PTR|switchD|s|u?[a-z]*Ram)_?\w*?([0-9a-f]{8,16}))\b", body))):
                if v[0] not in seen and v[0] not in decls:
                    decls.append("extern undefined8 %s;" % v[0])
                    seen.add(v[0])
                    if int(v[1], 16) >= a.base:
                        syms[v[0]] = int(v[1], 16)
        maps = ["#define %s %s" % (h, HELPER_MAP[h]) for h in r.get("helpers", []) if h in HELPER_MAP]
        write(os.path.join(a.out, "units", "%08X.c" % r["rva"]), "\n".join(maps + decls) + "\n\n" + body)
        names["%X" % r["rva"]] = ren.get(own, own)
        n += 1
    json.dump(syms, open(os.path.join(a.out, "syms.json"), "w"))
    json.dump(names, open(os.path.join(a.out, "names.json"), "w"))
    write(os.path.join(a.out, "lang"), "c,c++")
    return n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("engine", choices=("dc", "ida", "ghidra"))
    ap.add_argument("--out", required=True); ap.add_argument("--list")
    ap.add_argument("--emit"); ap.add_argument("--jsonl"); ap.add_argument("--types")
    ap.add_argument("--base", type=lambda x: int(x, 0), default=0x140000000)
    ap.add_argument("--idadir", default=os.environ.get("REVERSEME_IDADIR", "~/ida-pro-9.3"))
    a = ap.parse_args()
    a.out = os.path.abspath(a.out)
    os.makedirs(os.path.join(a.out, "units"), exist_ok=True)
    os.makedirs(os.path.join(a.out, "text"), exist_ok=True)
    n = build_dc(a) if a.engine == "dc" else build_tool(a, a.engine)
    print("units: %s %d functions -> %s" % (a.engine, n, a.out))


if __name__ == "__main__":
    main()
