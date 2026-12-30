"""rb_build: compile a recipe's translation units with MSVC (wine) or clang-cl, link with lld-link."""
import concurrent.futures, glob, os, subprocess, sys

def tools_dir():
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")

def msvc_root():
    return os.environ.get("RM_MSVC_DIR") or os.path.expanduser("~/tools/msvc")

def lowercase_libs(toolset):
    """lld-link is case sensitive and the MSVC / SDK trees are not: a cache of lowercase symlinks."""
    from rb_fetch import cache_root
    ver = "14.29" if toolset == "clang" else toolset
    dst = os.path.join(cache_root(), "lib", ver)
    if os.path.isdir(dst) and os.listdir(dst):
        return dst
    os.makedirs(dst, exist_ok=True)
    T = msvc_root()
    for d in (T + "/%s/lib/x64" % ver, T + "/sdk/Lib/ucrt/x64", T + "/sdk/Lib/um/x64"):
        for f in sorted(glob.glob(d + "/*")):
            b = os.path.basename(f).lower()
            if not os.path.lexists(os.path.join(dst, b)):
                os.symlink(f, os.path.join(dst, b))
    return dst

def cl_command(toolset):
    if toolset == "clang":
        T = msvc_root()
        inc = [T + "/14.29/include", T + "/sdk/Include/ucrt", T + "/sdk/Include/um", T + "/sdk/Include/shared"]
        return ["clang-cl", "--target=x86_64-pc-windows-msvc", "-fms-compatibility-version=19.29", "-Wno-everything", "-fuse-ld=lld"] + \
               ["/imsvc" + i for i in inc]
    if os.name == "nt":   # the toolset's own cl, else the one of the developer prompt this runs in
        own = os.path.join(msvc_root(), toolset, "bin", "x64", "cl.exe")
        return [own if os.path.isfile(own) else "cl.exe"]
    return ["bash", os.path.join(tools_dir(), "msvc", "cl_wine.sh")]

def cl_env(toolset):
    e = dict(os.environ)
    if toolset != "clang":
        e["RM_MSVC_VER"] = toolset
        T = e["RM_MSVC_DIR"] = msvc_root()
        if os.name == "nt" and os.path.isfile(os.path.join(T, toolset, "bin", "x64", "cl.exe")):
            e["INCLUDE"] = ";".join(os.path.join(T, *p) for p in ((toolset, "include"), ("sdk", "Include", "ucrt"), ("sdk", "Include", "um"), ("sdk", "Include", "shared")))
    return e

def resolve_sources(rec, root):
    names = []
    if rec.get("sources_file"):
        p = os.path.join(root, rec["sources_file"])
        if os.path.isfile(p):
            names += [l.strip() for l in open(p) if l.strip()]
    for pat in rec.get("sources", []):
        hits = sorted(glob.glob(os.path.join(root, pat), recursive=True))
        names += [os.path.relpath(h, root) for h in hits]
    out, seen = [], set()
    for n in names:
        n = n.replace("\\", "/")
        if n in seen or not n.endswith((".c", ".cc", ".cpp")):
            continue
        if not os.path.isfile(os.path.join(root, n)):
            continue
        seen.add(n)
        out.append(n)
    for ex in rec.get("exclude", []):
        import fnmatch
        out = [n for n in out if not fnmatch.fnmatch(n, ex)]
    return out

def rel(p, root):
    try: return os.path.relpath(p, root)
    except ValueError: return os.path.abspath(p)   # another drive

def compile_all(rec, root, srcs, outdir, toolset, opt, extra, jobs, log, deps=None):
    objdir = os.path.join(outdir, "obj"); os.makedirs(objdir, exist_ok=True)
    flags = ["/nologo", "/c", "/" + opt] + rec.get("cflags", []) + extra
    flags += ["/I" + rel(os.path.join(root, i), root) for i in rec.get("includes", ["."])]
    flags += ["/I" + os.path.relpath(os.path.join(d, i), root) for d, incs in (deps or []) for i in incs]
    flags += ["/D" + d for d in rec.get("defines", [])]
    bydir = {}
    for s in srcs:
        bydir.setdefault(os.path.dirname(s), []).append(s)
    jobs_l = []
    for d, fs in bydir.items():
        od = os.path.join(objdir, d.replace("/", "_") or "_")
        os.makedirs(od, exist_ok=True)
        for i in range(0, len(fs), 16):
            jobs_l.append((od, fs[i:i + 16]))
    failed, objs = [], {}
    def run(j):
        od, fs = j
        cmd = cl_command(toolset) + flags + ["/Fo" + rel(od, root) + "/"] + [f.replace("/", "\\") for f in fs]
        r = subprocess.run(cmd, cwd=root, env=cl_env(toolset), capture_output=True, text=True, errors="replace")
        return j, r
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, jobs)) as ex:
        for j, r in ex.map(run, jobs_l):
            od, fs = j
            for f in fs:
                o = os.path.join(od, os.path.splitext(os.path.basename(f))[0] + ".obj")
                if os.path.isfile(o): objs[f] = o
                else: failed.append(f)
            if r.returncode and log:
                tail = [l for l in (r.stdout + r.stderr).splitlines() if "error" in l.lower()][:4]
                log("compile errors in %s: %s" % (",".join(fs[:3]), " | ".join(tail)))
    return objs, failed
