#!/usr/bin/env python3
"""tests/mcp_client.py -- a minimal MCP client (Python stdlib only) that drives
`reverseme mcp` over stdio and HTTP for tests/mcp.sh. Usage:

    mcp_client.py <reverseme> <module> stdio|http|sdk

Each check prints `ok    <what>` or `FAIL  <what>`; exit status = number of failures.
The environment (REVERSEME_ROOT, REVERSEME_CACHE_DIR, ...) is set by tests/mcp.sh.
"""
import json
import os
import queue
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

FAILS = 0


def check(what, cond, detail=""):
    global FAILS
    if cond:
        print("ok    " + what)
    else:
        FAILS += 1
        print("FAIL  " + what + (("\n      " + str(detail)[:600]) if detail else ""))
    sys.stdout.flush()
    return cond


class Stdio:
    """One `reverseme mcp` child over stdio. Every stdout line must be a JSON-RPC message."""

    def __init__(self, exe, *args, env=None):
        e = dict(os.environ)
        e.update(env or {})
        self.p = subprocess.Popen([exe, "mcp", *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, env=e)
        self.q = queue.Queue()
        self.bad = []          # stdout lines that are not JSON-RPC
        self.notes = []        # server notifications
        self.err = []
        self.next = 1
        threading.Thread(target=self._read, daemon=True).start()
        threading.Thread(target=self._read_err, daemon=True).start()

    def _read(self):
        for raw in self.p.stdout:
            try:
                m = json.loads(raw)
                assert isinstance(m, dict) and m.get("jsonrpc") == "2.0"
            except Exception:
                self.bad.append(raw)
                continue
            if "id" in m and ("result" in m or "error" in m):
                self.q.put(m)
            else:
                self.notes.append(m)

    def _read_err(self):
        for raw in self.p.stderr:
            self.err.append(raw.decode("utf-8", "replace"))

    def send(self, obj):
        self.p.stdin.write((json.dumps(obj) + "\n").encode())
        self.p.stdin.flush()

    def request(self, method, params=None, timeout=300, rid=None):
        rid = self.next if rid is None else rid
        self.next += 1
        self.send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}})
        return self.wait(rid, timeout)

    def wait(self, rid, timeout=300):
        end = time.time() + timeout
        held = []
        try:
            while time.time() < end:
                try:
                    m = self.q.get(timeout=max(0.05, end - time.time()))
                except queue.Empty:
                    break
                if m.get("id") == rid:
                    return m
                held.append(m)
            return None
        finally:
            for m in held:
                self.q.put(m)

    def notify(self, method, params=None):
        self.send({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def call(self, name, args, timeout=300):
        return self.request("tools/call", {"name": name, "arguments": args}, timeout)

    def init(self, version="2025-06-18"):
        r = self.request("initialize", {"protocolVersion": version, "capabilities": {},
                                        "clientInfo": {"name": "mcp_client.py", "version": "1"}})
        self.notify("notifications/initialized")
        return r

    def close(self):
        try:
            self.p.stdin.close()
        except Exception:
            pass
        try:
            self.p.wait(timeout=60)
        except subprocess.TimeoutExpired:
            self.p.kill()
        time.sleep(0.2)
        return self.p.returncode


def text_of(resp):
    try:
        return "\n".join(c.get("text", "") for c in resp["result"]["content"])
    except Exception:
        return json.dumps(resp)[:400]


def tool_names(resp):
    return [t["name"] for t in resp["result"]["tools"]]


def is_ok(resp):
    return resp is not None and "result" in resp and resp["result"].get("isError") is False


def is_err_result(resp):
    return resp is not None and "result" in resp and resp["result"].get("isError") is True


def live_verbs(exe):
    out = subprocess.run([exe, "help", "--list"], capture_output=True, text=True).stdout
    return {line.split("\t")[0] for line in out.splitlines() if line}


def test_init_and_lists(exe):
    s = Stdio(exe)
    r = s.init()
    res = (r or {}).get("result", {})
    check("initialize: protocol 2025-06-18", res.get("protocolVersion") == "2025-06-18", r)
    caps = res.get("capabilities", {})
    check("initialize: tools/resources/prompts/logging capabilities",
          all(k in caps for k in ("tools", "resources", "prompts", "logging")), caps)
    check("initialize: serverInfo + instructions",
          res.get("serverInfo", {}).get("name") == "reverseme" and "list_modules" in res.get("instructions", ""), res)
    check("ping", (s.request("ping") or {}).get("result") == {})
    tl = s.request("tools/list")
    names = tool_names(tl)
    core = ["list_modules", "functions", "decompile", "disasm", "xrefs", "callers", "callees", "calltree",
            "explain", "table", "strings", "sql", "sql_schema", "names_list", "names_resolve", "types_show",
            "fieldio", "bytesearch", "readstatic", "sigs_match", "resources", "inlines", "templates", "devirt", "class", "help", "howto", "run"]
    check("tools/list (default): the read-only core set", all(n in names for n in core),
          [n for n in core if n not in names])
    check("tools/list (default): no write or live tools",
          not any(n in names for n in ("names_set", "types_apply", "class_set", "attach", "read", "write", "bp", "detach")), names)
    tools = {t["name"]: t for t in tl["result"]["tools"]}
    check("every tool: object inputSchema + annotations",
          all(t["inputSchema"].get("type") == "object" and "readOnlyHint" in t.get("annotations", {})
              for t in tools.values()))
    a = tools["decompile"]["annotations"]
    check("decompile annotations: readOnly, idempotent, closed world",
          a["readOnlyHint"] and a["idempotentHint"] and not a["openWorldHint"] and not a["destructiveHint"], a)
    check("run is read-only without allow flags", tools["run"]["annotations"]["readOnlyHint"] is True)
    s.close()
    check("stdio: stdout carried only JSON-RPC messages (default server)", not s.bad, s.bad[:3])

    s = Stdio(exe)
    r = s.init("2025-03-26")
    check("initialize: a 2025-03-26 client gets 2025-03-26", r["result"]["protocolVersion"] == "2025-03-26", r)
    r = s.request("initialize", {"protocolVersion": "1999-01-01", "capabilities": {}, "clientInfo": {"name": "x", "version": "0"}})
    check("initialize: an unknown version gets the newest", r["result"]["protocolVersion"] == "2025-06-18", r)
    s.close()

    s = Stdio(exe, "--allow-write")
    s.init()
    names = tool_names(s.request("tools/list"))
    check("--allow-write lists names_set + types_apply + class_set, no live tools",
          "names_set" in names and "types_apply" in names and "class_set" in names and "attach" not in names, names)
    s.close()
    s = Stdio(exe, "--allow-live")
    s.init()
    tl = s.request("tools/list")
    names = tool_names(tl)
    live = ["attach", "read", "write", "bp", "hook", "call", "status", "detach"]
    check("--allow-live lists the live tools, no write tools",
          all(n in names for n in live) and "names_set" not in names, names)
    verbs = live_verbs(exe)
    for v in ("trace", "instrument"):
        check("--allow-live: %s tool listed iff the build has the verb (%s)" % (v, v in verbs), (v in names) == (v in verbs))
    tools = {t["name"]: t for t in tl["result"]["tools"]}
    check("live annotations: write is destructive + open world, read is read-only",
          tools["write"]["annotations"]["destructiveHint"] and tools["write"]["annotations"]["openWorldHint"]
          and tools["read"]["annotations"]["readOnlyHint"], tools["write"]["annotations"])
    check("run is not read-only with --allow-live", tools["run"]["annotations"]["readOnlyHint"] is False)
    s.close()

    s = Stdio(exe, "--lean")
    s.init()
    tl = s.request("tools/list")
    lean_names = tool_names(tl)
    lean_core = ["list_modules", "functions", "decompile", "disasm", "xrefs", "callers", "callees", "calltree",
                 "explain", "table", "strings", "sql", "sql_schema", "names_list", "names_resolve", "types_show",
                 "fieldio", "bytesearch", "readstatic", "help", "howto", "run"]
    niche = ["code_search", "code_symbols", "ask", "sigs_match", "templates", "inlines",
             "sdk", "devirt", "class", "winapp", "hermes", "rpc", "etw", "driver", "resources"]
    check("--lean: every core tool still listed", all(n in lean_names for n in lean_core),
          [n for n in lean_core if n not in lean_names])
    check("--lean: every niche tool hidden", not any(n in lean_names for n in niche),
          [n for n in niche if n in lean_names])
    full_payload = len(json.dumps(tl))
    s.close()
    s2 = Stdio(exe)
    s2.init()
    default_payload = len(json.dumps(s2.request("tools/list")))
    s2.close()
    check("--lean: tools/list payload meaningfully smaller than default (a small-context client's "
          "whole point)", full_payload < default_payload * 0.6, (full_payload, default_payload))


def test_calls(exe, mod):
    s = Stdio(exe)
    s.init()
    r = s.call("list_modules", {})
    mods = [m["module"] for m in r["result"].get("structuredContent", {}).get("modules", [])]
    check("list_modules names the test module", mod in mods, r)
    r = s.call("decompile", {"module": mod, "function": "object_create"})
    check("decompile object_create: C text", is_ok(r) and "object_create(" in text_of(r), r)
    r = s.call("xrefs", {"module": mod, "target": "object_create"})
    sc = (r or {}).get("result", {}).get("structuredContent", {})
    check("xrefs: structured content (target, sites, indirect)",
          is_ok(r) and sc.get("target", {}).get("name") == "object_create" and "sites" in sc and "indirect" in sc, r)
    # The tool's own description promises data pointers alongside call sites, but its
    # backing verb (`xref`) does not cover them on its own -- a second `dataxref --json`
    # call is merged in (see CallTool in McpToolsRun.cpp). Without this, a string/global
    # referenced only via a raw data pointer silently looked like "nothing references it".
    check("xrefs: data_pointers present (merged dataxref) and a list",
          is_ok(r) and isinstance(sc.get("data_pointers"), list), r)
    r = s.call("xrefs", {"module": mod, "target": "object_create", "direct": True})
    sc = (r or {}).get("result", {}).get("structuredContent", {})
    check("xrefs --direct: data_pointers omitted (indirect refs, including these, excluded)",
          is_ok(r) and "data_pointers" not in sc, r)
    r = s.call("sql", {"module": mod, "query": "SELECT name, rva FROM functions WHERE name = 'object_create'"})
    rows = (r or {}).get("result", {}).get("structuredContent", {}).get("rows")
    check("sql: rows as structured content", is_ok(r) and rows and rows[0]["name"] == "object_create", r)
    r = s.call("sql", {"module": mod, "query": "DELETE FROM functions"})
    check("sql: a write is an error result (read-only database)", is_err_result(r), r)
    r = s.call("resources", {"module": mod, "section": "version"})
    sc = (r or {}).get("result", {}).get("structuredContent", {})
    check("resources version: structured content (FileVersion 1.903.0.0)",
          is_ok(r) and sc.get("versions", [{}])[0].get("fixed", {}).get("file_version") == "1.903.0.0", r)
    r = s.call("resources", {"module": mod})
    sc = (r or {}).get("result", {}).get("structuredContent", {})
    check("resources list: 4 resources, VERSION among them",
          is_ok(r) and sc.get("count") == 4 and any(x["type"] == "VERSION" for x in sc.get("resources", [])), r)
    r = s.call("inlines", {"module": mod})
    sc = (r or {}).get("result", {}).get("structuredContent", {})
    check("inlines: structured sites (conf >= 1, function templates)",
          is_ok(r) and isinstance(sc.get("sites"), list) and len(sc["sites"]) > 0 and all(x["conf"] >= 1 for x in sc["sites"]), str(r)[:300])
    r = s.call("devirt", {"module": mod, "function": "0xBDE250", "local": True})
    sc = (r or {}).get("result", {}).get("structuredContent", {})
    check("devirt: structured sites (c_http_post_stream::unit_test: an exact vcall)",
          is_ok(r) and isinstance(sc.get("sites"), list) and any(x.get("status") == "exact" and x.get("slot") == 5 for x in sc["sites"]), str(r)[:300])
    r = s.call("resources", {"module": "/etc/hostname"})
    check("resources: a path is refused (module is a file name)", is_err_result(r), r)
    r = s.call("run", {"verb": "resources", "args": [mod, "extract", "3", "--out", "/tmp/x"]})
    check("run resources extract --out is refused without --allow-write", is_err_result(r), r)
    r = s.call("run", {"verb": "funcs", "args": [mod, "object_create", "--json", "--max", "3"], "json": True})
    sc = (r or {}).get("result", {}).get("structuredContent", {})
    check("run funcs --json: structured content", is_ok(r) and len(sc.get("functions", [])) == 3, r)
    r = s.call("run", {"verb": "sections", "args": [mod]})
    check("run sections: text result", is_ok(r) and ".text" in text_of(r), r)
    r = s.call("callers", {"module": mod, "function": "datum_get", "limit": 5})
    sc = (r or {}).get("result", {}).get("structuredContent", {})
    check("callers datum_get limit 5: 5 callers + _page.next_offset",
          is_ok(r) and len(sc.get("callers", [])) == 5 and sc.get("_page", {}).get("next_offset") == 5, r)
    r2 = s.call("callers", {"module": mod, "function": "datum_get", "limit": 5, "offset": 5})
    sc2 = (r2 or {}).get("result", {}).get("structuredContent", {})
    check("callers offset 5: the next window", is_ok(r2) and sc2.get("callers") and sc2["callers"][0] != sc["callers"][0], r2)
    full = s.call("decompile", {"module": mod, "function": "datum_get", "limit": 5000})
    part = s.call("decompile", {"module": mod, "function": "datum_get", "limit": 3})
    part2 = s.call("decompile", {"module": mod, "function": "datum_get", "limit": 3, "offset": 3})
    fl = text_of(full).split("\n")
    check("text paging: limit 3 = the first 3 lines + 'offset=3' hint",
          is_ok(part) and part["result"]["content"][0]["text"].split("\n")[:3] == fl[:3] and "offset=3" in text_of(part), text_of(part))
    check("text paging: offset 3 continues", is_ok(part2) and part2["result"]["content"][0]["text"].split("\n")[:3] == fl[3:6], text_of(part2))
    # Regression: text-paged results (unlike JSON-paged ones, see "callers ... _page.next_offset"
    # above) used to carry the "there is more" signal only in a free-text hint sentence, with no
    # machine-readable equivalent -- a caller reading only content[0]'s text (as the GUI's
    # decompile/disassemble loaders did) had no way to know output was truncated, let alone
    # continue it. A large function's decompiled C or raw disassembly silently got cut off.
    part_page = (part or {}).get("result", {}).get("_page", {})
    full_page = (full or {}).get("result", {}).get("_page", {})
    check("text paging: result._page.next_offset matches the text hint",
          is_ok(part) and part_page.get("next_offset") == 3
          and part_page.get("total_lines") == len(text_of(full).splitlines()), part)
    check("text paging: a complete (unpaged) result has no next_offset",
          is_ok(full) and "next_offset" not in full_page, full)

    # errors are results, not protocol errors
    r = s.call("decompile", {"module": mod, "function": "no_such_function_qqq"})
    check("unknown function: isError result with the CLI's message", is_err_result(r) and "no_such_function_qqq" in text_of(r), r)
    r = s.call("decompile", {"module": "no_such_module.dll", "function": "f"})
    check("unknown module: isError result", is_err_result(r) and "no_such_module.dll" in text_of(r), r)
    r = s.call("decompile", {"module": mod, "function": "--dll"})
    check("an argument that reads as a flag is refused", is_err_result(r) and "may not start with '-'" in text_of(r), r)
    r = s.call("no_such_tool", {})
    check("unknown tool: JSON-RPC error -32602", r and r.get("error", {}).get("code") == -32602, r)
    r = s.call("names_set", {"module": mod, "target": "object_create", "name": "x"})
    check("names_set without --allow-write: unknown tool (not listed)", r and "error" in r and "--allow-write" in r["error"]["message"], r)
    r = s.call("class_set", {"module": mod, "op": "define", "class": "c_x"})
    check("class_set without --allow-write: unknown tool (not listed)", r and "error" in r and "--allow-write" in r["error"]["message"], r)
    r = s.call("run", {"verb": "class", "args": ["assign", mod, "0x678C20", "c_x"]})
    check("run class assign without --allow-write: refused, names the flag", is_err_result(r) and "--allow-write" in text_of(r), r)
    r = s.call("run", {"verb": "class", "args": ["assign", mod, "0x678C20", "c_x", "--dry-run"]})
    check("run class assign --dry-run: allowed (writes nothing)", not is_err_result(r), r)
    r = s.call("class", {"module": mod, "action": "list", "pattern": "c_http", "limit": 5})
    check("class (read): list returns classes as json", is_ok(r) and "c_http" in text_of(r), r)
    r = s.call("class", {"module": mod, "action": "methods", "class": "c_http_post_stream"})
    check("class (read): methods of c_http_post_stream (virtual slots + a constructor)", is_ok(r) and "virtual" in text_of(r) and "ctor" in text_of(r), r)
    r = s.call("class", {"module": mod, "action": "methods"})
    check("class (read): a missing `class` argument is an error naming it", is_err_result(r) and "class" in text_of(r), r)
    r = s.call("run", {"verb": "tag", "args": [mod, "object_create", "--name", "x"]})
    check("run tag without --allow-write: refused, names the flag", is_err_result(r) and "--allow-write" in text_of(r), r)
    r = s.call("run", {"verb": "import", "args": [mod, "--from", "file", "/nonexistent/x.json"]})
    check("run import without --allow-write: refused, names the flag", is_err_result(r) and "--allow-write" in text_of(r), r)
    r = s.call("run", {"verb": "import", "args": [mod, "--from", "ida", "/nonexistent/x.i64", "--dry-run"]})
    check("run import --from ida --dry-run: still write-class (runs an external program)", is_err_result(r) and "--allow-write" in text_of(r), r)
    r = s.call("run", {"verb": "funcs", "args": [mod, "--dll", "/nonexistent/x.dll"]})
    check("run with --dll: refused (it would rewrite dllpaths.txt)", is_err_result(r) and "dllpaths" in text_of(r), r)
    r = s.call("run", {"verb": "attach", "args": ["1"]})
    check("run attach without --allow-live: refused", is_err_result(r) and "--allow-live" in text_of(r), r)
    r = s.call("run", {"verb": "mcp", "args": []})
    check("run mcp: blocked", is_err_result(r) and "refused" in text_of(r), r)
    s.close()
    check("stdio: stdout carried only JSON-RPC messages (calls)", not s.bad, s.bad[:3])


def test_resources_prompts_logging(exe, mod):
    s = Stdio(exe)
    s.init()
    r = s.request("resources/list")
    uris = [x["uri"] for x in r["result"]["resources"]]
    want = ["reverseme://docs/USAGE", "reverseme://docs/LIVE", "reverseme://docs/MCP", "reverseme://docs/COMMANDS",
            "reverseme://schema/sql", "reverseme://help/callers"]
    check("resources/list: docs, COMMANDS, schema, help/<verb>", all(u in uris for u in want), [u for u in want if u not in uris])
    r = s.request("resources/templates/list")
    check("resources/templates/list: help/{id}", any(t["uriTemplate"] == "reverseme://help/{id}" for t in r["result"]["resourceTemplates"]), r)
    for uri, needle in (("reverseme://help/callers", "callers"), ("reverseme://docs/MCP", "Claude Desktop"),
                        ("reverseme://schema/sql", "functions"), ("reverseme://docs/COMMANDS", "decompilegrep"),
                        ("reverseme://help/addresses", "RVA")):
        r = s.request("resources/read", {"uri": uri})
        c = (r or {}).get("result", {}).get("contents", [{}])[0]
        check("resources/read %s" % uri, c.get("uri") == uri and needle in c.get("text", ""), r)
    r = s.request("resources/read", {"uri": "reverseme://help/no-such-verb-qq"})
    check("resources/read unknown: error -32002", r and r.get("error", {}).get("code") == -32002, r)
    r = s.request("prompts/list")
    names = [p["name"] for p in r["result"]["prompts"]]
    check("prompts/list: three prompts", names == ["investigate_function", "find_global_writers", "find_by_string"], names)
    r = s.request("prompts/get", {"name": "investigate_function", "arguments": {"module": mod, "function": "object_create"}})
    msg = (r or {}).get("result", {}).get("messages", [{}])[0]
    check("prompts/get investigate_function: a user message naming the function",
          msg.get("role") == "user" and "object_create" in msg.get("content", {}).get("text", ""), r)
    r = s.request("prompts/get", {"name": "find_by_string", "arguments": {"module": mod}})
    check("prompts/get without a required argument: error", r and "error" in r, r)
    r = s.request("logging/setLevel", {"level": "debug"})
    check("logging/setLevel debug", r and r.get("result") == {}, r)
    s.call("help", {"topic": "callers"})
    check("debug log: a notifications/message per call",
          any(n.get("method") == "notifications/message" and "tools/call help" in n["params"]["data"] for n in s.notes), s.notes)
    r = s.request("no/such/method")
    check("unknown method: -32601", r and r.get("error", {}).get("code") == -32601, r)
    s.p.stdin.write(b"this is not json\n")
    s.p.stdin.flush()
    r = s.wait(None, timeout=10)
    check("a garbage line gets a -32700 parse error (id null)", r and r.get("error", {}).get("code") == -32700, r)
    s.close()
    check("stdio: stdout carried only JSON-RPC messages (resources/prompts)", not s.bad, s.bad[:3])


def test_cancel_timeout(exe, mod):
    # REVERSEME_NO_CACHE makes the scan slow and keeps it slow across runs.
    s = Stdio(exe, env={"REVERSEME_NO_CACHE": "1"})
    s.init()
    slow = {"verb": "decompilegrep", "args": [mod, "zzzz_nomatch_qq", "--name", "e", "--jobs", "1"]}
    t0 = time.time()
    s.send({"jsonrpc": "2.0", "id": 900, "method": "tools/call", "params": {"name": "run", "arguments": slow}})
    time.sleep(2.0)
    s.notify("notifications/cancelled", {"requestId": 900, "reason": "test"})
    p = s.request("ping", timeout=10)
    check("cancel: the server still answers", p and p.get("result") == {}, p)
    late = s.wait(900, timeout=3)
    check("cancel: no response for the cancelled request", late is None, late)
    time.sleep(0.5)
    check("cancel: the call stopped quickly (logged as cancelled)",
          any("cancelled" in l and "tools/call run" in l for l in s.err) and time.time() - t0 < 20, s.err[-3:])
    r = s.call("run", dict(slow, timeout_sec=2), timeout=30)
    check("timeout_sec: isError 'timed out'", is_err_result(r) and "timed out" in text_of(r), r)
    s.close()


def test_write(exe, mod):
    annot = os.environ.get("MCP_TEST_ANNOT")
    if not annot:
        print("skip  names_set (MCP_TEST_ANNOT not set)")
        return
    s = Stdio(exe, "--allow-write", env={"REVERSEME_ANNOT_DIR": annot})
    s.init()
    name = "mcp_test_name_%d" % os.getpid()
    r = s.call("names_set", {"module": mod, "target": "0x678C20", "name": name, "note": "set by tests/mcp.sh",
                             "confidence": "low"})
    check("names_set (scratch store): ok", is_ok(r), r)
    r = s.call("names_resolve", {"module": mod, "items": [name]})
    check("names_resolve finds the new name at 0x678C20", is_ok(r) and "678C20" in text_of(r).upper(), r)
    r = s.call("types_apply", {"module": mod, "op": "set-arg", "target": "object_create"})
    check("types_apply with missing fields: isError naming them", is_err_result(r) and "slot" in text_of(r), r)
    cname = "mcp_test_class_%d" % os.getpid()
    r = s.call("class_set", {"module": mod, "op": "assign", "class": cname, "functions": ["0x678C20"], "role": "method", "dry_run": True})
    check("class_set assign dry_run: previews, writes nothing", is_ok(r) and "would assign" in text_of(r) or is_ok(r) and "dry_run" in text_of(r), r)
    r = s.call("class_set", {"module": mod, "op": "assign", "class": cname, "functions": ["0x678C20"], "role": "method"})
    check("class_set assign (scratch store): ok, json", is_ok(r) and "assigned" in text_of(r), r)
    r = s.call("class", {"module": mod, "action": "methods", "class": cname})
    check("class (read) sees the assignment, marked user", is_ok(r) and "0x678C20" in text_of(r).replace("0x678c20", "0x678C20") and "\"user\":true" in text_of(r).replace(" ", ""), r)
    r = s.call("class_set", {"module": mod, "op": "unassign", "functions": ["0x678C20"], "forget": True})
    check("class_set unassign --forget (the undo): ok", is_ok(r), r)
    r = s.call("class_set", {"module": mod, "op": "bogus"})
    check("class_set with a bad op: isError naming the choices", is_err_result(r) and "define" in text_of(r), r)
    s.close()


class Http:
    def __init__(self, exe, *args, env=None):
        e = dict(os.environ)
        e.update(env or {})
        self.p = subprocess.Popen([exe, "mcp", "--http", "127.0.0.1:0", *args], stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=e)
        self.port = None
        end = time.time() + 20
        while time.time() < end and self.port is None:
            line = self.p.stderr.readline().decode()
            m = re.search(r"listening on http://127\.0\.0\.1:(\d+)/mcp", line)
            if m:
                self.port = int(m.group(1))
        threading.Thread(target=lambda: [None for _ in self.p.stderr], daemon=True).start()
        self.url = "http://127.0.0.1:%d/mcp" % (self.port or 0)
        self.sid = None

    def post(self, obj, headers=None, method="POST", raw=None):
        body = raw if raw is not None else (json.dumps(obj).encode() if obj is not None else None)
        h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if self.sid:
            h["Mcp-Session-Id"] = self.sid
        h.update(headers or {})
        req = urllib.request.Request(self.url, data=body, headers=h, method=method)
        try:
            with urllib.request.urlopen(req, timeout=300) as resp:
                data = resp.read()
                return resp.status, dict(resp.headers), (json.loads(data) if data else None)
        except urllib.error.HTTPError as e:
            data = e.read()
            try:
                j = json.loads(data)
            except Exception:
                j = data.decode("utf-8", "replace")
            return e.code, dict(e.headers), j

    def close(self):
        self.p.terminate()
        try:
            self.p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.p.kill()


INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "mcp_client.py", "version": "1"}}}


def test_http(exe, mod):
    h = Http(exe)
    if not check("http: server started on an ephemeral port", h.port, "no 'listening on' line"):
        h.close()
        return
    st, hd, j = h.post(INIT)
    sid = hd.get("Mcp-Session-Id") or hd.get("mcp-session-id")
    check("http initialize: 200 + Mcp-Session-Id", st == 200 and j["result"]["protocolVersion"] == "2025-06-18" and sid, (st, hd, j))
    h.sid = sid
    pv = {"MCP-Protocol-Version": "2025-06-18"}
    st, _, j = h.post({"jsonrpc": "2.0", "method": "notifications/initialized"}, pv)
    check("http notification: 202, no body", st == 202 and j is None, (st, j))
    st, _, j = h.post({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, pv)
    check("http tools/list", st == 200 and "decompile" in [t["name"] for t in j["result"]["tools"]], (st, j))
    st, _, j = h.post({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                       "params": {"name": "decompile", "arguments": {"module": mod, "function": "object_create"}}}, pv)
    check("http tools/call decompile", st == 200 and is_ok(j) and "object_create(" in text_of(j), (st, j))
    st, _, j = h.post({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                       "params": {"name": "sql", "arguments": {"module": mod, "query": "SELECT count(*) AS n FROM functions"}}}, pv)
    check("http tools/call sql", st == 200 and is_ok(j) and j["result"]["structuredContent"]["rows"][0]["n"] > 1000, (st, j))
    st, _, _ = h.post(None, method="GET")
    check("http GET (no SSE stream): 405", st == 405, st)
    st, _, _ = h.post({"jsonrpc": "2.0", "id": 5, "method": "ping"}, {"Origin": "http://evil.example"})
    check("http Origin http://evil.example: 403", st == 403, st)
    st, _, j = h.post({"jsonrpc": "2.0", "id": 6, "method": "ping"}, {"Origin": "http://localhost:6274"})
    check("http Origin http://localhost:6274: allowed", st == 200 and j.get("result") == {}, (st, j))
    st, _, _ = h.post({"jsonrpc": "2.0", "id": 7, "method": "ping"}, {"Host": "evil.example:80"})
    check("http Host evil.example (DNS rebinding): 403", st == 403, st)
    st, _, _ = h.post({"jsonrpc": "2.0", "id": 8, "method": "ping"}, {"MCP-Protocol-Version": "1999-01-01"})
    check("http unsupported MCP-Protocol-Version: 400", st == 400, st)
    st, _, _ = h.post(None, raw=b"{not json", headers=pv)
    check("http malformed JSON: 400", st == 400, st)
    st, _, _ = h.post({"jsonrpc": "2.0", "id": 9, "method": "ping"}, {"Mcp-Session-Id": "nonexistent"})
    check("http unknown session id: 404", st == 404, st)
    st, _, _ = h.post(None, method="DELETE")
    check("http DELETE session: 200", st == 200, st)
    st, _, _ = h.post({"jsonrpc": "2.0", "id": 10, "method": "ping"})
    check("http after DELETE the session is gone: 404", st == 404, st)
    h.close()

    h = Http(exe, env={"REVERSEME_MCP_TOKEN": "s3cret-token"})
    st, hd, _ = h.post(INIT)
    check("http token: no Authorization -> 401 + WWW-Authenticate",
          st == 401 and any(k.lower() == "www-authenticate" for k in hd), (st, hd))
    st, _, _ = h.post(INIT, {"Authorization": "Bearer wrong"})
    check("http token: wrong token -> 401", st == 401, st)
    st, _, j = h.post(INIT, {"Authorization": "Bearer s3cret-token"})
    check("http token: right token -> 200", st == 200 and "result" in j, (st, j))
    h.close()
    p = subprocess.run([exe, "mcp", "--http", "0.0.0.0:0"], capture_output=True, text=True, timeout=30,
                       env={k: v for k, v in os.environ.items() if k != "REVERSEME_MCP_TOKEN"})
    check("http non-loopback bind without a token: refused (exit 2)", p.returncode == 2 and "token" in p.stderr, (p.returncode, p.stderr))


def main():
    exe, mod, mode = sys.argv[1], sys.argv[2], sys.argv[3]
    if mode == "stdio":
        test_init_and_lists(exe)
        test_calls(exe, mod)
        test_resources_prompts_logging(exe, mod)
        test_write(exe, mod)
        test_cancel_timeout(exe, mod)
    elif mode == "http":
        test_http(exe, mod)
    else:
        print("usage: mcp_client.py <reverseme> <module> stdio|http")
        return 2
    return min(FAILS, 100)


if __name__ == "__main__":
    sys.exit(main())
