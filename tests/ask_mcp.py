#!/usr/bin/env python3
"""tests/ask_mcp.py -- the MCP side of `ask` and `code` (docs/MCP.md), driven with tests/mcp_client.py's
Stdio client. Usage: ask_mcp.py <reverseme> <module>. The environment (scratch store, REVERSEME_JEV_URL
pointing at tests/ask_mock.py, REVERSEME_CODE_DB, ...) is set by tests/ask.sh.

  * default server: code_search / code_symbols are listed and read-only, `ask` is not listed
  * `run` with verb ask: the question form is refused without --allow-write, --dry-run and
    --list-questions are allowed; `run` with `code index` is refused, `code search` allowed
  * --allow-write: `ask` is listed (readOnlyHint false, openWorldHint true) and answers against the mock
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mcp_client as c  # noqa: E402

exe, module = sys.argv[1], sys.argv[2]
SEL = ("rva IN (SELECT rva FROM functions WHERE in_index = 1 AND is_thunk = 0 AND is_stub = 0 "
       "AND size BETWEEN 60 AND 200 ORDER BY rva LIMIT 8)")


def structured(resp):
    return resp["result"].get("structuredContent")


s = c.Stdio(exe)
s.init()
tl = s.request("tools/list")
names = c.tool_names(tl)
tools = {t["name"]: t for t in tl["result"]["tools"]}
c.check("default server lists code_search and code_symbols", "code_search" in names and "code_symbols" in names, names)
c.check("default server does not list ask (it sends data off the machine)", "ask" not in names, names)
c.check("code_search is read-only", tools["code_search"]["annotations"]["readOnlyHint"] is True)

r = s.call("code_search", {"query": "zanzibar", "in": "source"})
c.check("code_search returns hits as structured content", c.is_ok(r) and structured(r) and structured(r)["items"][0]["path"].endswith("README.md"), c.text_of(r))
r = s.call("code_symbols", {"pattern": "widget_create", "exact": True})
c.check("code_symbols returns the definition", c.is_ok(r) and any(h.get("name") == "widget_create" for h in structured(r)["items"]), c.text_of(r))
r = s.call("code_search", {"query": "sub_ OR _CxxThrowException", "in": "decompiled", "module": module})
c.check("code_search in the decompiled functions of a module", c.is_ok(r) and len(structured(r)["items"]) >= 1, c.text_of(r))

r = s.call("run", {"verb": "ask", "args": [module, "--question", "unhandled-exception", "--where", SEL, "--json"], "json": True})
c.check("run ask <question form> is refused without --allow-write", c.is_err_result(r) and "refused" in c.text_of(r) and "--allow-write" in c.text_of(r), c.text_of(r))
r = s.call("run", {"verb": "ask", "args": [module, "--question", "unhandled-exception", "--where", SEL, "--force", "--dry-run", "--json"], "json": True})
c.check("run ask --dry-run is allowed (read-only) and prices the run", c.is_ok(r) and structured(r)["dryRun"] is True and structured(r)["functionsToAsk"] > 0, c.text_of(r))
r = s.call("run", {"verb": "ask", "args": ["--list-questions", "--json"], "json": True})
c.check("run ask --list-questions is allowed", c.is_ok(r) and len(structured(r)["questions"]) == 12, c.text_of(r))
r = s.call("run", {"verb": "code", "args": ["index", "."]})
c.check("run code index is refused without --allow-write", c.is_err_result(r) and "refused" in c.text_of(r), c.text_of(r))
r = s.call("run", {"verb": "code", "args": ["stats", "--json"], "json": True})
c.check("run code stats is allowed", c.is_ok(r) and structured(r)["files"] > 0, c.text_of(r))
r = s.call("run", {"verb": "ask", "args": [module, "--tag", "unhandled-exception", "--budget", "2000"]})
c.check("the bundle form of ask stays read-only", c.is_ok(r) and "=== ASK" in c.text_of(r), c.text_of(r))
s.close()

w = c.Stdio(exe, "--allow-write")
w.init()
tl = w.request("tools/list")
tools = {t["name"]: t for t in tl["result"]["tools"]}
c.check("--allow-write lists ask", "ask" in tools, list(tools))
a = tools["ask"]["annotations"]
c.check("ask: not read-only, open world (it talks to a service)", a["readOnlyHint"] is False and a["openWorldHint"] is True, a)
r = w.call("ask", {"module": module, "question": "unhandled-exception", "where": SEL, "dry_run": True})
c.check("ask dry_run", c.is_ok(r) and structured(r)["dryRun"] is True, c.text_of(r))
r = w.call("ask", {"module": module, "question": "unhandled-exception", "where": SEL, "limit": 5})
ok = c.is_ok(r) and structured(r) and structured(r)["questions"][0]["id"] == "unhandled-exception"
c.check("ask answers against the mock and returns the ranked list", ok, c.text_of(r)[:400])
if ok:
    q = structured(r)["questions"][0]
    c.check("...ranked rows carry rva, p_first and evidence", len(q["results"]) <= 5 and all("p_first" in x and "evidence" in x for x in q["results"]), q["results"][:2])
r = w.call("ask", {"module": module, "question": "does this function look small and simple?", "names": "tag_files_", "dry_run": True})
c.check("ask with a free-text question", c.is_ok(r) and structured(r)["selected"] >= 1, c.text_of(r))
r = w.call("ask", {"module": module, "question": "unhandled-exception"})
c.check("ask without a selector is an error result", c.is_err_result(r), c.text_of(r))
r = w.call("ask", {"list_questions": True})
c.check("ask list_questions needs no module", c.is_ok(r) and len(structured(r)["questions"]) == 12, c.text_of(r))
w.close()
sys.exit(c.FAILS)
