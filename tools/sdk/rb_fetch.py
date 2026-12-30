"""rb_fetch: recipe loading, source download/extract (cache), recipe prep steps. Part of `sdk refbuild`."""
import glob, hashlib, json, os, shutil, subprocess, sys, tarfile, urllib.request, zipfile

def cache_root():
    return os.environ.get("RM_SDKNAMES_CACHE") or os.path.expanduser("~/.cache/reverseme-sdknames")

def load_recipe(lib, path=None):
    here = os.path.dirname(os.path.abspath(__file__))
    cand = [path] if path else [os.path.join(here, "recipes", lib + ".json"), lib]
    for c in cand:
        if c and os.path.isfile(c):
            with open(c) as f:
                r = json.load(f)
            r["_path"] = c
            return r
    raise SystemExit("refbuild: no recipe '%s' (tools/sdk/recipes/*.json, or --recipe FILE)" % lib)

def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()

def download(url, dest):
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    tmp = dest + ".part"
    req = urllib.request.Request(url, headers={"User-Agent": "reverseme-refbuild"})
    with urllib.request.urlopen(req, timeout=60) as r, open(tmp, "wb") as o:
        shutil.copyfileobj(r, o)
    os.replace(tmp, dest)

def fetch_source(rec, ver, src_override=None):
    """Return the source root directory (cached extraction; never inside the repo)."""
    if src_override:
        return os.path.abspath(src_override)
    v = rec["versions"].get(ver)
    if not v:
        raise SystemExit("refbuild: %s has no version '%s' in its recipe (have: %s); use --src DIR for your own source"
                         % (rec["name"], ver, ", ".join(sorted(rec["versions"]))))
    root = os.path.join(cache_root(), "src", "%s-%s" % (rec["name"], ver))
    if os.path.isfile(os.path.join(root, ".extracted")):
        return root
    arc = os.path.join(cache_root(), "dl", os.path.basename(v["url"].split("?")[0]) if not v.get("file") else v["file"])
    if not os.path.isfile(arc):
        print("[refbuild] fetching", v["url"], file=sys.stderr)
        try:
            download(v["url"], arc)
        except Exception as e:
            raise SystemExit("refbuild: cannot fetch %s (%s); download it yourself and pass --src DIR" % (v["url"], e))
    if v.get("sha256") and sha256(arc) != v["sha256"]:
        raise SystemExit("refbuild: sha256 mismatch for %s (got %s)" % (arc, sha256(arc)))
    os.makedirs(root, exist_ok=True)
    strip = int(v.get("strip", 1))
    if arc.endswith(".zip"):
        zipfile.ZipFile(arc).extractall(root)
    else:
        with tarfile.open(arc) as t:
            for m in t.getmembers():
                parts = m.name.split("/")[strip:]
                if not parts or m.islnk() or m.issym() or ".." in parts:
                    continue
                m.name = "/".join(parts)
                t.extract(m, root)
    open(os.path.join(root, ".extracted"), "w").write(ver)
    return root

def run_prep(rec, ver, root, log, marker=True):
    """Recipe prep steps: write / copy / run (argv list, cwd = source root, no shell)."""
    mark = os.path.join(root, ".prepped")
    if marker and os.path.isfile(mark):
        return
    for st in rec.get("prep", []):
        if st.get("versions") and ver not in st["versions"]:
            continue
        op = st["op"]
        if op == "write":
            p = os.path.join(root, st["path"]); os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, "w").write(st["content"])
        elif op == "copy":
            shutil.copyfile(os.path.join(root, st["from"]), os.path.join(root, st["to"]))
        elif op == "run":
            env = dict(os.environ); env.update(st.get("env", {}))
            out = subprocess.run(st["argv"], cwd=root, capture_output=True, text=True, env=env)
            if st.get("stdout_to"):
                open(os.path.join(root, st["stdout_to"]), "w").write(out.stdout)
            if out.returncode and not st.get("ignore_fail"):
                raise SystemExit("refbuild: prep step failed: %s\n%s" % (st["argv"], out.stderr[-800:]))
        else:
            raise SystemExit("refbuild: unknown prep op " + op)
    if marker:
        open(mark, "w").write("ok")
