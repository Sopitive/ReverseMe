#!/usr/bin/env python3
"""rmagent -- a token-frugal reverse-engineering agent loop for a local model (llama-server) over ReverseMe.

The model never writes prose while working: every turn is ONE action line, forced by a GBNF grammar
  f <pattern>        functions matching a name pattern          (funcs)
  x <fn>             one-page summary: callers, callees, strings (explain)
  d <fn> [a-b]       decompiled C, optionally lines a..b         (func)
  r <fn>             callers                                     (callers)
  e <fn>             callees                                     (callees)
  s <pattern>        strings + where they are used               (findstr)
  q <sql>            read-only SQL over the analysis             (sql)
  v @<n> <a>-<b>     lines a..b of an earlier result kept behind handle @n
  n <text>           note a finding (kept for the whole session)
  a <text>           final answer (ends the task)
One warm `reverseme repl --json` process serves every call. Results are cleaned of banners, capped, and the rest is
kept behind @n handles; old results are summarised when the prompt nears the context limit. Sessions are logged
(JSONL) for evaluation and future fine-tuning.

  rmagent.py run  --module haloreach.orig.dll "who calls XMMatrixMultiply and what do they compute?"
  rmagent.py eval tasks.jsonl --module halo3_tag_test.xex
Server: --server http://127.0.0.1:8080 (llama-server started separately; see README.md).
"""
import argparse, json, os, re, subprocess, sys, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
RM = os.environ.get("REVERSEME", os.path.join(HERE, "..", "..", "build", "reverseme"))

SYSTEM = """You reverse-engineer binaries with ReverseMe. Each reply is exactly ONE action line, no other text:
f <pattern> | x <fn> | d <fn> [a-b] | r <fn> | e <fn> | s <pattern> | q <sql> | v @<n> <a>-<b> | n <note> | a <answer>
fn = name, sub_<VA>, or 0x<address>. Prefer x (cheap summary) before d (full C). Use v to read more of a long result.
Write n for each finding you will need later. End with a: the answer only, as short as possible, no explanation unless asked."""

GRAMMAR = r'''
root   ::= act "\n"
act    ::= ("f" | "s") " " text | ("x" | "r" | "e") " " fn | "d " fn (" " range)? | "q " text | "v @" num " " range | "n " text | "a " text
fn     ::= [A-Za-z0-9_:@$?.<>,~+-]+
range  ::= num "-" num
num    ::= [0-9]+
text   ::= [^\n]+
'''

def clean(text):
    """Drop ReverseMe banners, hint footers and noise; collapse the module prefix."""
    out = []
    skip = False
    for l in text.split("\n"):
        if l.startswith(("[ReverseMe]", "[WARN]", "// [", "// index:", "  indexed ")): continue
        if l.strip() in ("NEXT STEPS",): skip = True; continue
        if skip and (not l.strip() or l.startswith("  ")): continue
        skip = False
        out.append(l)
    t = "\n".join(out)
    t = re.sub(r"\b[\w.-]+\.(?:dll|exe|xex)\+0x", "+0x", t)       # module+0xRVA -> +0xRVA
    # `sub_1802512DC   (+0x2512DC)`: the name already is the address
    def same(m):
        va, rva = int(m.group(2), 16), int(m.group(3), 16)
        return m.group(1) if va & 0xFFFFFFF == rva or va - rva in (0x180000000, 0x82000000, 0x140000000, 0x400000) else m.group(0)
    t = re.sub(r"\b(sub_([0-9A-F]{8,9}))\s+\(\+0x([0-9A-F]+)\)", same, t)
    # caller / callee tables: `  +0xRVA   name   N b   k caller(s)  [...]` -> the name (with its address only when the name hides it)
    def row(m):
        rva, name = m.group(1), m.group(2)
        return "  " + (name if name.startswith("sub_") else f"{name}@+0x{rva}")
    t = re.sub(r"^\s+\+0x([0-9A-F]+)\s+(\S+)\s+\d+ b\b.*$", row, t, flags=re.M)
    t = re.sub(r"^// (callers|callees) of \+0x[0-9A-F]+\s+(\S+).*?(\d+) (caller|function)\(s\).*$", r"\1 of \2 (\3):", t, flags=re.M)
    # decompiled C: the local declaration block grouped by type (`float v10, v11;`), every type kept
    lines, decl, res = t.split("\n"), [], []
    def flush_decl():
        if not decl: return
        by = {}
        for ty, nm in decl: by.setdefault(ty, []).append(nm)
        for ty, nms in by.items(): res.append(f"  {ty} {', '.join(nms)};")
        decl.clear()
    for l in lines:
        m = re.fullmatch(r"  ([A-Za-z_][\w ]*?[\w*]) ?(\**v\d+)(\[\d+\])?;", l)
        if m and not m.group(3): decl.append((m.group(1).strip(), m.group(2))); continue
        flush_decl(); res.append(l)
    flush_decl()
    t = "\n".join(res).replace(" __fastcall ", " ")
    # runs of one-item indented lines (caller / callee lists) -> one comma-separated line
    out, run = [], []
    def flush():
        if len(run) > 2: out.append("  " + ", ".join(run))
        else: out.extend("  " + x for x in run)
        run.clear()
    for l in t.split("\n"):
        m = re.fullmatch(r"\s{2,}(\S+)", l)
        if m: run.append(m.group(1)); continue
        flush(); out.append(l)
    flush()
    t = "\n".join(out)
    t = re.sub(r"[ \t]+\n", "\n", t)
    t = re.sub(r"\n{3,}", "\n\n", t)
    return t.strip()

class Backend:
    """One warm `reverseme repl --json`: the binary's analysis is built once and shared by every call."""
    def __init__(self, module):
        self.module = module
        self.p = subprocess.Popen([RM, "repl", "--json"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, text=True, bufsize=1)
    def run(self, cmd):
        self.p.stdin.write(cmd + "\n"); self.p.stdin.flush()
        line = self.p.stdout.readline()
        try: j = json.loads(line)
        except ValueError: return "(no result)"
        r = j.get("result", {})
        t = r.get("text", "") if isinstance(r, dict) else str(r)
        return t if j.get("ok") else "ERROR: " + (t or j.get("error", ""))[:300]
    def close(self):
        try: self.p.stdin.close(); self.p.wait(timeout=10)
        except Exception: self.p.kill()

def q_(s):   # one shell-like argument for the repl line
    return '"' + s.replace('"', '\\"') + '"' if re.search(r'\s', s) else s

class Session:
    def __init__(self, server, module, ctx=131072, obs_cap=1500, log=None, max_turns=30):
        self.server, self.module, self.ctx, self.obs_cap, self.max_turns = server.rstrip("/"), module, ctx, obs_cap, max_turns
        self.be = Backend(module)
        self.handles = []          # full cleaned results, @n = handles[n]
        self.notes = []
        self.log = open(log, "a") if log else None
        self.stats = dict(turns=0, out_tokens=0, in_tokens=0, cached=0, gen_ms=0.0, pp_ms=0.0, tool_ms=0.0)

    # ---- model
    def complete(self, prompt, max_tokens):
        body = dict(prompt=prompt, n_predict=max_tokens, temperature=0, cache_prompt=True, grammar=GRAMMAR, stop=["\n"])
        req = urllib.request.Request(self.server + "/completion", data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
        r = json.loads(urllib.request.urlopen(req, timeout=3600).read())
        t = r.get("timings", {})
        self.stats["out_tokens"] += t.get("predicted_n", 0); self.stats["in_tokens"] += t.get("prompt_n", 0)
        self.stats["cached"] += r.get("tokens_cached", 0) or 0
        self.stats["gen_ms"] += t.get("predicted_ms", 0); self.stats["pp_ms"] += t.get("prompt_ms", 0)
        return r.get("content", "").strip()

    def render(self, task, history):
        # Qwen chat format by hand: the system block never changes, so the server's prompt cache keeps it
        p = "<|im_start|>system\n" + SYSTEM + "\nModule: " + self.module + "<|im_end|>\n"
        p += "<|im_start|>user\n" + task + ("\nNotes so far:\n" + "\n".join("- " + n for n in self.notes) if self.notes else "") + "<|im_end|>\n"
        for act, obs in history:
            p += "<|im_start|>assistant\n" + act + "<|im_end|>\n<|im_start|>user\n" + obs + "<|im_end|>\n"
        return p + "<|im_start|>assistant\n<think>\n\n</think>\n\n"

    # ---- tools
    def observe(self, text):
        text = clean(text)
        lines = text.split("\n")
        cap_chars = self.obs_cap * 3
        if len(text) <= cap_chars:
            return text
        self.handles.append(text); h = len(self.handles) - 1
        shown, n = [], 0
        for l in lines:
            if n + len(l) > cap_chars: break
            shown.append(l); n += len(l) + 1
        return "\n".join(shown) + f"\n[... {len(lines) - len(shown)} more lines: v @{h} {len(shown) + 1}-{min(len(lines), len(shown) + 80)}]"

    def act(self, line):
        m = re.match(r"(\w) ?(.*)", line)
        if not m: return "bad action"
        k, arg = m.group(1), m.group(2).strip()
        M = self.module
        t0 = time.time()
        try:
            if k == "f": out = self.be.run(f"funcs {M} {q_(arg)}")
            elif k == "x": out = self.be.run(f"explain {M} {q_(arg)}")
            elif k == "d":
                mm = re.match(r"(\S+)(?: (\d+)-(\d+))?", arg); fn = mm.group(1)
                out = self.be.run(f"func {M} {q_(fn)}")
                if mm.group(2):
                    ls = clean(out).split("\n"); a, b = int(mm.group(2)), int(mm.group(3)); out = "\n".join(ls[a - 1:b])
            elif k == "r": out = self.be.run(f"callers {M} {q_(arg)}")
            elif k == "e": out = self.be.run(f"callees {M} {q_(arg)}")
            elif k == "s": out = self.be.run(f"findstr {M} {q_(arg)}")
            elif k == "q": out = self.be.run(f"sql {M} {q_(arg)}")
            elif k == "v":
                mm = re.match(r"@(\d+) (\d+)-(\d+)", arg)
                h, a, b = int(mm.group(1)), int(mm.group(2)), int(mm.group(3))
                ls = self.handles[h].split("\n") if h < len(self.handles) else []
                return "\n".join(ls[a - 1:b]) or "(empty)"
            elif k == "n": self.notes.append(arg); return "ok"
            else: return "bad action"
        finally:
            self.stats["tool_ms"] += (time.time() - t0) * 1000
        return self.observe(out)

    def compact(self, history, task):
        """Keep the prompt under ~75% of the window: oldest observations become one-line summaries."""
        def size(): return len(self.render(task, history)) // 3
        i = 0
        while size() > self.ctx * 0.75 and i < len(history) - 2:
            act, obs = history[i]
            if not obs.startswith("[summary]"):
                first = obs.split("\n", 1)[0][:120]
                names = sorted(set(re.findall(r"\b(?:sub_[0-9A-F]{9}|[a-z][a-z0-9_]*_[a-z0-9_]+)\b", obs)))[:12]
                history[i] = (act, f"[summary] {first} | {len(obs.splitlines())} lines | {' '.join(names)}")
            i += 1

    def solve(self, task):
        history = []
        t0 = time.time()
        answer = None
        for _ in range(self.max_turns):
            self.compact(history, task)
            line = self.complete(self.render(task, history), 48)
            self.stats["turns"] += 1
            if not line: break
            if line.startswith("a "):
                answer = line[2:]
                break
            obs = self.act(line)
            history.append((line, obs))
            if self.log: self.log.write(json.dumps(dict(task=task, act=line, obs=obs[:4000])) + "\n")
        self.stats["wall_s"] = round(time.time() - t0, 1)
        if self.log: self.log.write(json.dumps(dict(task=task, answer=answer, stats=self.stats, notes=self.notes)) + "\n"); self.log.flush()
        return answer, history

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["run", "tool"]); ap.add_argument("task")
    ap.add_argument("--module", required=True); ap.add_argument("--server", default="http://127.0.0.1:8080")
    ap.add_argument("--ctx", type=int, default=131072); ap.add_argument("--obs-cap", type=int, default=1500)
    ap.add_argument("--max-turns", type=int, default=30)
    ap.add_argument("--log", default=os.path.expanduser("~/.reverseme/rmagent-sessions.jsonl"))
    a = ap.parse_args()
    os.makedirs(os.path.dirname(a.log), exist_ok=True)
    s = Session(a.server, a.module, a.ctx, a.obs_cap, a.log, a.max_turns)
    try:
        if a.cmd == "tool":        # debug the tool side without a model: `rmagent.py tool "x sub_180251B00" --module ...`
            print(s.act(a.task)); return
        ans, hist = s.solve(a.task)
        for act, obs in hist: print(">", act)
        print("ANSWER:", ans)
        print(json.dumps(s.stats))
    finally:
        s.be.close()

if __name__ == "__main__":
    main()
