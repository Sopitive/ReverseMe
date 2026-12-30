"""rb_map: link the objects with lld-link, parse its map (every symbol incl. statics) and the PE .pdata into the ref name table."""
import json, os, re, struct, subprocess

def link(objs_in_order, outdir, toolset, libs, extra, log):
    from rb_build import lowercase_libs
    libdir = lowercase_libs(toolset)
    img = os.path.join(outdir, "ref.dll"); mp = os.path.join(outdir, "ref.lldmap")
    cmd = ["lld-link", "/dll", "/noentry", "/nologo", "/opt:noref", "/opt:noicf", "/nodefaultlib", "/force:unresolved", "/brepro",
           "/base:0x180000000", "/out:" + img, "/lldmap:" + mp, "/libpath:" + libdir] + extra + objs_in_order + libs
    r = subprocess.run(cmd, capture_output=True, text=True)
    if not os.path.isfile(img):
        raise SystemExit("refbuild: link failed:\n" + r.stderr[-1500:])
    undef = len(set(re.findall(r"undefined symbol: (\S+)", r.stderr)))
    if log: log("linked %s (%d unresolved symbols tolerated)" % (img, undef))
    return img, mp

def pdata(img):
    d = open(img, "rb").read()
    e = struct.unpack_from("<I", d, 0x3C)[0]
    nsec = struct.unpack_from("<H", d, e + 6)[0]; opt = struct.unpack_from("<H", d, e + 20)[0]
    exc = struct.unpack_from("<II", d, e + 24 + 112 + 24)
    secs = [struct.unpack_from("<8sIIII", d, e + 24 + opt + 40 * i) for i in range(nsec)]
    def off(rva):
        for n, vs, va, rs, rp in secs:
            if va <= rva < va + max(vs, rs): return rva - va + rp
        return None
    fns, o = [], off(exc[0])
    for i in range(exc[1] // 12):
        b, en, u = struct.unpack_from("<III", d, o + 12 * i)
        fns.append((b, en, u))
    return fns, secs

LINE = re.compile(r"^([0-9a-f]{8}) ([0-9a-f]{8}) +(\d+) +(\S.*)$")

def parse_map(path):
    """-> [(rva, name, obj, sect_end)] for every symbol in .text, in map order (columns: out 24, in 32, symbol 41)."""
    out, cur_sec, cur_obj, sec_end = [], "", "", 0
    for ln in open(path, errors="replace"):
        if len(ln) < 26 or not LINE.match(ln.rstrip("\n")):
            continue
        t = ln[24:]; col = 24 + len(t) - len(t.lstrip()); txt = t.strip()
        if col == 24:
            cur_sec = txt
        elif col == 32:
            mm = re.match(r"^(.+?):\(\S+\)$", txt)
            cur_obj = mm.group(1) if mm else txt
            sec_end = int(ln[0:8], 16) + int(ln[9:17], 16)
        elif cur_sec == ".text":
            out.append((int(ln[0:8], 16), txt, cur_obj, sec_end))
    return out

def build_table(img, mp, lib_objs, log):
    """Function starts = the named symbols of the map (statics included); size = up to the next symbol / section end."""
    syms = {}
    for a, s, o, e in parse_map(mp):
        if "$" in s or s.startswith("."): continue
        syms.setdefault(a, (s, o, e))
    starts = sorted(syms)
    res = []
    for i, a in enumerate(starts):
        n, o, e = syms[a]
        nxt = starts[i + 1] if i + 1 < len(starts) else e
        res.append({"rva": a, "size": max(0, min(nxt, e) - a), "name": n, "obj": os.path.basename(o.replace("\\", "/")), "order": i})
    return res
