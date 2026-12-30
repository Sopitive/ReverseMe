#!/usr/bin/env python3
"""tests/mcp_sdk_check.py <reverseme> <module> -- interop with the official MCP Python SDK
(`pip install mcp`): connect over stdio and over Streamable HTTP with mcp.Client in its
default mode (it probes server/discover, then falls back to the initialize handshake),
list tools, call decompile and sql, read a resource, get a prompt. Run by tests/mcp.sh
with the venv python when ~/.cache/reverseme-mcp/venv exists. Exit status = failures."""
import asyncio
import os
import re
import subprocess
import sys
import time

from mcp import Client, StdioServerParameters

EXE, MOD = sys.argv[1], sys.argv[2]
FAILS = 0


def check(what, cond, detail=""):
    global FAILS
    print(("ok    " if cond else "FAIL  ") + what + ("" if cond or not detail else "\n      " + str(detail)[:500]))
    sys.stdout.flush()
    FAILS += 0 if cond else 1


def attr(obj, *names):
    """SDK 1.x spells result fields camelCase (isError), 2.x snake_case (is_error)."""
    for n in names:
        if hasattr(obj, n):
            return getattr(obj, n)
    return None


async def exercise(client, label):
    tools = await client.list_tools()
    names = [t.name for t in tools.tools]
    check("sdk %s: list_tools" % label, "decompile" in names and "sql" in names, names)
    r = await client.call_tool("decompile", {"module": MOD, "function": "object_create"})
    check("sdk %s: call_tool decompile" % label, not attr(r, "is_error", "isError") and "object_create(" in r.content[0].text, r)
    r = await client.call_tool("sql", {"module": MOD, "query": "SELECT name FROM functions WHERE name = 'object_create'"})
    check("sdk %s: call_tool sql (structured)" % label,
          not attr(r, "is_error", "isError") and (attr(r, "structured_content", "structuredContent") or {}).get("rows", [{}])[0].get("name") == "object_create", r)
    r = await client.call_tool("decompile", {"module": MOD, "function": "no_such_function_qqq"})
    check("sdk %s: error result" % label, attr(r, "is_error", "isError") is True, r)
    res = await client.read_resource("reverseme://help/callers")
    check("sdk %s: read_resource" % label, "callers" in res.contents[0].text, res)
    p = await client.get_prompt("investigate_function", {"module": MOD, "function": "object_create"})
    check("sdk %s: get_prompt" % label, "object_create" in p.messages[0].content.text, p)


async def main():
    env = dict(os.environ)
    params = StdioServerParameters(command=EXE, args=["mcp"], env=env)
    async with Client(params) as c:
        await exercise(c, "stdio")
    srv = subprocess.Popen([EXE, "mcp", "--http", "127.0.0.1:0"], stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    port = None
    end = time.time() + 20
    while time.time() < end and port is None:
        m = re.search(rb"listening on http://127\.0\.0\.1:(\d+)/mcp", srv.stderr.readline())
        port = int(m.group(1)) if m else None
    try:
        async with Client("http://127.0.0.1:%d/mcp" % port) as c:
            await exercise(c, "http")
    finally:
        srv.terminate()
        srv.wait(timeout=10)


asyncio.run(main())
sys.exit(FAILS)
