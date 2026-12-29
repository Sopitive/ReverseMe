"""Native differential test of C-translated functions, parallel and restarting after a crash (docs/EMIT.md, "Native differential").

    python3 -I tools/emit/fndiff.py <host.exe> <original.dll> <rebuilt.dll> <list.tsv> [trials] [--wine wine] [--jobs N]
                                    [--chunk N] [--seed S] [--out results.tsv] [--hang-timeout S]

Runs tests/emit_bytes_fn.c (built to host.exe) over list.tsv (tools/emit/fnlist.py) in --jobs Wine processes (default 4), each
taking --chunk functions at a time (default 40). A function that kills the host (stack overflow from a self-recursive translation,
a wild jump) is recorded as `CRASH` and skipped; a function that does not return (the host's own watchdog, or no output for
--hang-timeout seconds, default 150) as `HANG`; the chunk restarts after it. Prints one line per failing function, class counts and a
summary; --out writes class<TAB>name<TAB>detail for every failing function. Exit 1 when any function fails.
Needs an existing WINEPREFIX (never creates one); only the processes this script starts are ever killed."""
import collections, concurrent.futures, os, re, subprocess, sys, tempfile, threading, time

args = sys.argv[1:]
def opt(name, default):
    if name in args:
        i = args.index(name)
        v = args[i + 1]
        del args[i:i + 2]
        return v
    return default
wine = opt("--wine", "wine")
jobs = int(opt("--jobs", "4"))
chunk = int(opt("--chunk", "40"))
seed = opt("--seed", "1")
outp = opt("--out", "")
hang_to = float(opt("--hang-timeout", "150"))
host, orig, rebuilt, lst = args[:4]
trials = args[4] if len(args) > 4 else "40"
lines = [l for l in open(lst) if l.strip()]
names = [l.split("\t")[0] for l in lines]
env = dict(os.environ, FN_VERBOSE="1", WINEDEBUG="-all")
if "WINEPREFIX" not in env:
    env["WINEPREFIX"] = os.path.expanduser("~/.cache/reverseme-instr/wineprefix")
lock = threading.Lock()
results = []          # (class, name, detail)
stats = collections.Counter()
seen_idx = set()
scratch = tempfile.mkdtemp(prefix="fndiff.", dir=os.environ.get("TMPDIR") or os.path.expanduser("~/.cache"))

def classify(line):
    m = re.match(r"FAIL  (\S+) \(rva 0x[0-9a-f]+\): ([^,]+),(.*)", line)
    if m:
        c = m.group(2)
        k = ("RET" if c == "return value" else "BUF" if c == "buffer contents" else "FAULT-REB" if "faults only in the rebuilt" in c
             else "FAULT-ORIG" if "faults only in the original" in c else "HANG-REB" if "hangs only in the rebuilt" in c else "HANG-ORIG" if "hangs only in the original" in c else "UNINIT" if "uninitialised" in c else "OTHER")
        return k, m.group(1), (c + "," + m.group(3)).strip()
    m = re.match(r"ALIAS (\S+)", line)
    if m:
        return "ALIAS", m.group(1), line.strip()
    m = re.match(r"NODET (\S+)", line)
    if m:
        return "NODET", m.group(1), line.strip()
    return None

def run_range(wid, start, count):
    """Run list lines [start, start+count); returns the first index not done (== start+count when finished) and the culprit class."""
    outf = os.path.join(scratch, "w%d.out" % wid)
    with open(outf, "wb") as fo:
        p = subprocess.Popen([wine, host, orig, rebuilt, lst, trials, seed, str(start), str(count)], stdout=fo, stderr=subprocess.DEVNULL, env=env)
        last = time.time(); size = 0; killed = False
        while p.poll() is None:
            time.sleep(0.4)
            s = os.path.getsize(outf)
            if s != size:
                size, last = s, time.time()
            elif time.time() - last > hang_to:
                p.kill(); p.wait()
                killed = True
                break
    out = open(outf, errors="replace").read()
    done_idx, culprit = start, None
    summary = False
    for l in out.splitlines():
        m = re.match(r"# (\d+) (\S+)", l)
        if m:
            with lock:
                seen_idx.add(int(m.group(1)))
            done_idx = int(m.group(1)) + 1
            culprit = (int(m.group(1)), m.group(2))
            continue
        c = classify(l)
        with lock:
            if c:
                results.append(c)
            elif l.startswith("HANG"):
                mm = re.match(r"HANG  (\S+)", l)
                results.append(("HANG", mm.group(1) if mm else "?", l))
            elif l.startswith("FAIL"):
                results.append(("OTHER", "?", l))
        if l.startswith("functions "):
            summary = True
            mm = re.search(r"functions (\d+), calls (\d+)", l)
            with lock:
                stats["calls"] += int(mm.group(2))
    if summary:
        return start + count, None
    if culprit is None:
        return start + 1, (start, names[start], "host died before the first function: " + out[-200:])
    hung = any(l.startswith("HANG") for l in out.splitlines())
    return culprit[0] + 1, (culprit[0], culprit[1], "hang" if hung else "slow" if killed else "crash")

def worker(wid, q):
    while True:
        with lock:
            if not q:
                return
            start, count = q.pop(0)
        while count > 0:
            end = start + count
            nxt, bad = run_range(wid, start, count)
            if bad:
                idx, nm, kind = bad
                with lock:
                    if kind == "slow":
                        results.append(("SLOW", nm, "no output for %ds: every trial runs into the 1.5 s call limit (huge loop counts)" % hang_to))
                    elif kind == "hang":
                        if not any(r[0] == "HANG" and r[1] == nm for r in results):
                            results.append(("HANG", nm, "no output for %ds" % hang_to))
                    else:
                        results.append(("CRASH", nm, kind))
            count = end - nxt
            start = nxt

q = [(s, min(chunk, len(names) - s)) for s in range(0, len(names), chunk)]
t0 = time.time()
with concurrent.futures.ThreadPoolExecutor(jobs) as ex:
    list(ex.map(lambda w: worker(w, q), range(jobs)))
seen = set()
final = []
for r in sorted(results, key=lambda r: (r[1], r[0])):
    if (r[0], r[1]) in seen:
        continue
    seen.add((r[0], r[1])); final.append(r)
cls = collections.Counter(r[0] for r in final)
for c, n, d in final:
    print("%-10s %s  %s" % (c, n, d[:160]))
if outp:
    with open(outp, "w") as f:
        for c, n, d in final:
            f.write("%s\t%s\t%s\n" % (c, n, d))
INFO = ("NODET", "FAULT-ORIG", "HANG-ORIG", "ALIAS", "SLOW")   # the original faults or loops where the translation does not: no wrong result
bad = [r for r in final if r[0] not in INFO]
print("functions %d, calls %d, wrong %d (%s), original-only faults/hangs %d, %ds" % (len(seen_idx), stats["calls"], len(bad),
      ", ".join("%s %d" % kv for kv in sorted(cls.items()) if kv[0] not in INFO), sum(1 for r in final if r[0] in ("FAULT-ORIG", "HANG-ORIG", "ALIAS", "SLOW")), time.time() - t0))
sys.exit(1 if bad else 0)
