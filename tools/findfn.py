#!/usr/bin/env python3
"""
findfn.py -- "find the function that does X", by enumerate-then-recognise.

    python3 tools/findfn.py --seed 0xAD530 --depth 4 \
        --goal "creates a brand-new game object from a placement descriptor"

WHAT WAS TRIED FIRST, AND WHY IT DOES NOT WORK
  The obvious design is a guided crawl: stand on a function, ask Jev "which of
  these callees leads to the target?", follow it, repeat. It was built and it
  failed, twice, from two different seeds -- 16 expansions each, never arriving,
  wandering into `assert_handle_slim_constant` both times.

  The failure is not a tuning problem. "Is the target reachable BELOW this
  candidate?" asks for a fact about a subtree the model cannot see, and Jev's
  answers said so: every candidate scored 0.2-0.35, the shape of a calibrated
  model with no evidence. Fixing the search (absolute per-candidate scores
  instead of a relative Choice, greedy best-first instead of a probability
  product that made depth unaffordable, one hop of callee-string lookahead) made
  the crawl better behaved and no more correct. There is nothing in a one-hop
  peek that says where a function lives.

WHAT WORKS
  Invert it. ReverseMe can ENUMERATE a candidate set instantly, and Jev can
  RECOGNISE the target from a digest with high precision. So do not search --
  enumerate a ball around a seed and score ALL of it at once. Measured on
  reach_tag_test.exe, seeded from `main_loop_body_main_part`:

    goal                         pool    rank   score   runner-up
    creates a game object        1322      1     0.80        0.49
    creates a game object        6008      1     0.80        0.62
    applies damage to an object  6008      1     0.77        0.56

  Both goals were scored in the SAME sweep: questions run in parallel against
  one state, so asking three "find the function that..." questions costs barely
  more than asking one. 6008 functions, 3 goals, 63s, $0.49.

  A goal whose answer was NOT in the pool topped out at 0.74 with nothing above
  0.80 -- the two functions it did surface were genuine sound-REPORTING code,
  near misses rather than nonsense.

  THE ABSOLUTE SCORE DOES NOT TRANSFER BETWEEN BINARIES. All of the numbers above
  come from a TOOL build, whose assert strings are most of the evidence. Run the
  same question against groundhog.dll (MCC's Halo 2 Anniversary MP, Halo 4 engine -- a
  SHIPPING build with the asserts compiled out) and every score compresses: the true object_new scored
  0.39 in a blind sweep of 2871 functions and 0.50 in a 207-function ball -- and
  still came 1st in that ball, and 25th of 2870 blind. Read the ORDER and the gap
  to #2. A threshold tuned on one build will call the answer absent on another.

  Wording matters less than expected: "is this the function that spawns/creates
  game objects?" also ranked it 1 of 1322, and even "is this object_new" did --
  at 0.56, low enough that the score stops being a usable threshold while the
  ranking still holds.
"""
import argparse, json, re, subprocess, sys, tempfile, os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


class Rm:
    """A warm `rm repl --json`: the PE is parsed and indexed once, not once per
    command. A ball expansion issues hundreds of digests; without this it is all
    re-analysis."""

    def __init__(self, rm, module, dll):
        self.dec = json.JSONDecoder()
        self.base = None    # learned from the first digest; see rva_of
        self.p = subprocess.Popen([rm, "repl", "--json"], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  text=True, bufsize=1)
        self._send(f"module {module}"); self._send(f"dll {dll}")

    def _send(self, line):
        self.p.stdin.write(line + "\n"); self.p.stdin.flush()

    def _read(self):
        buf = ""
        while True:
            ln = self.p.stdout.readline()
            if not ln: raise RuntimeError("rm repl closed")
            if not buf and not ln.lstrip().startswith("{"): continue
            buf += ln
            try: return self.dec.raw_decode(buf.lstrip())[0]
            except json.JSONDecodeError: continue

    def cmd(self, line):
        self._send(line); o = self._read()
        return o.get("result") if o.get("ok") else None

    def digest(self, rvas):
        if not rvas: return {}
        doc = self.cmd("digest " + " ".join(hex(r) for r in rvas) + " --json --max 400")
        if not isinstance(doc, dict): return {}
        if self.base is None and doc.get("imageBase"):
            self.base = int(doc["imageBase"], 16)
        return {int(f["rva"], 16): f for f in doc.get("functions", [])}


def rva_of(name, base):
    """sub_180283474 -> 0x283474. A stripped build names every callee this way.

    `base` is the image base read from the digest document, NOT a constant: an
    .exe here is based at 0x140000000 and a .dll at 0x180000000, and hardcoding
    the first silently produced garbage RVAs on the second -- every callee of
    every function resolved to nonsense and the ball came back nearly empty."""
    m = re.fullmatch(r"sub_([0-9A-Fa-f]+)", name)
    if not m: return None
    va = int(m.group(1), 16)
    return va - base if va >= base else va


def ball(rm, seed, depth, cap):
    """Every function reachable from `seed` by up to `depth` direct calls."""
    out, frontier = {seed: 0}, [seed]
    for d in range(1, depth + 1):
        nxt = []
        for i in range(0, len(frontier), 350):
            for r, f in rm.digest(frontier[i:i + 350]).items():
                for nm in f.get("calls", []):
                    c = rva_of(nm, rm.base or 0)
                    if c is not None and c not in out:
                        out[c] = d; nxt.append(c)
        frontier = nxt
        print(f"  depth {d}: +{len(nxt)} -> {len(out)} functions", file=sys.stderr, flush=True)
        if len(out) >= cap: break
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rm", default="build/reverseme")
    ap.add_argument("--module", default="reach_tag_test.exe")
    ap.add_argument("--dll", default="bins/reach_tag_test.exe")
    ap.add_argument("--goal", action="append", required=True,
                    help="what the function does; repeatable — extra goals are nearly free")
    ap.add_argument("--seed", help="hex rva to expand from; omit with --where")
    ap.add_argument("--where", action="append", default=[],
                    help="use a trait query as the pool instead of a call ball")
    ap.add_argument("--depth", type=int, default=4)
    ap.add_argument("--cap", type=int, default=6000)
    ap.add_argument("--jobs", type=int, default=16)
    ap.add_argument("--top", type=int, default=10)
    ap.add_argument("--truth", help="hex rva, to score the run")
    a = ap.parse_args()

    qs = {}
    for i, g in enumerate(a.goal):
        qs[f"goal{i}"] = {"type": "noul", "instructions":
            "The state is a static-analysis digest of ONE function from a compiled game engine: its "
            "string literals, the functions it calls, the struct fields it reads and writes, and its "
            "call arguments. Names of the form sub_<address> are placeholders and carry no "
            f"information. Does THIS function do the following? {g}",
            "criteria": {"true": f"This is the function that does exactly that: {g}",
                         "false": "Anything else — including a caller that merely leads to it, a "
                                  "wrapper around it, or adjacent code in the same subsystem."}}

    argv = [a.rm, "classify", a.module, "--dll", a.dll, "--jobs", str(a.jobs), "--json"]
    if a.where:
        for w in a.where: argv += ["--where", w]
        argv += ["--max", str(a.cap)]
        pool = None
    else:
        if not a.seed: sys.exit("give --seed or --where")
        rm = Rm(a.rm, a.module, a.dll)
        pool = ball(rm, int(a.seed, 16), a.depth, a.cap)
        argv = argv[:3] + [hex(r) for r in pool] + argv[3:] + ["--max", str(len(pool) + 10)]

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(qs, f); qpath = f.name
    argv += ["--questions", qpath]

    p = subprocess.run(argv, capture_output=True, text=True)
    os.unlink(qpath)
    if not p.stdout.strip():
        sys.exit(f"classify produced nothing (exit {p.returncode})\n{p.stderr[-800:]}")
    d = json.loads(p.stdout)

    print(f"\nswept {len(d['functions'])} functions in {d['seconds']}s "
          f"({d['inputTokens']:,} tokens ~${d['inputTokens']*0.042/1e6:.2f}), {d['failed']} failed")
    for i, g in enumerate(a.goal):
        key = f"goal{i}"
        rows = sorted(((f["answers"][key]["noul"], f["rva"])
                       for f in d["functions"] if key in f.get("answers", {})), reverse=True)
        print(f"\n=== {g}")
        for n, (sc, rva) in enumerate(rows[:a.top], 1):
            mark = "   <== ground truth" if a.truth and rva.lower() == a.truth.lower() else ""
            print(f"  {n:>2}. {sc:.2f}  {a.module}+{rva}{mark}")
        if a.truth:
            r = [n for n, (sc, rva) in enumerate(rows, 1) if rva.lower() == a.truth.lower()]
            print(f"  ground truth rank: {r[0] if r else 'NOT IN POOL'} of {len(rows)}")
        # CALIBRATION DOES NOT TRANSFER BETWEEN BUILDS -- only the RANKING does.
        # On reach_tag_test.exe (a TOOL build, full of assert strings) a true hit
        # scored 0.77-0.80 and a near miss 0.72-0.74. On groundhog.dll (SHIPPING,
        # asserts compiled out) the true object_new scored 0.39 in a blind sweep
        # and 0.50 in an anchored one -- while still ranking 1st in that pool. An
        # absolute-score threshold tuned on the first binary therefore declares
        # the answer absent on the second, which is exactly what it did. So: read
        # the ORDER, and treat the score only as a within-run comparison.
        top = rows[0][0] if rows else 0.0
        gap = top - (rows[1][0] if len(rows) > 1 else 0.0)
        if gap < 0.08:
            print(f"  NOTE: top two are within {gap:.2f} of each other — no clear winner in this pool. "
                  f"Read several, do not trust the order alone.")
        elif top < 0.60:
            print(f"  NOTE: top score {top:.2f} is low in absolute terms, but that is expected on a "
                  f"STRIPPED build — scores compress when the asserts are gone. The {gap:.2f} gap to "
                  f"#2 is the signal here, not the score.")

if __name__ == "__main__":
    main()
