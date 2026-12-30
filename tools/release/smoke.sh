#!/bin/sh
# runs inside a clean container: /pkg = extracted release, /pe = test PE (read-only), /w = scratch
set -e
cd /w
R=/pkg/reverseme
echo "--- $(head -1 /etc/os-release) / $(ldd --version | head -1)"
$R --version
export REVERSEME_ROOT=/w REVERSEME_DLL_ROOTS=/pe HOME=/w
$R funcs vcruntime140.dll 2>/dev/null | head -2
$R func vcruntime140.dll memchr 2>/dev/null | head -4
$R sigs vcruntime140.dll match 2>/dev/null | head -2
$R types vcruntime140.dll stats 2>/dev/null | head -2
$R resources vcruntime140.dll version 2>/dev/null | sed -n 2,4p
$R resources vcruntime140.dll rich --json 2>/dev/null | head -c 120; echo
$R db vcruntime140.dll 2>/dev/null | head -2
$R sql vcruntime140.dll "SELECT count(*) AS functions, (SELECT count(*) FROM xrefs) AS xrefs FROM functions" 2>/dev/null | tail -3
$R decompile-all vcruntime140.dll --out /w/da --jobs 4 2>/dev/null | head -2
echo "fn files: $(ls /w/da/fn | wc -l)"
TYPESAFE_API_KEY=dummy $R classify vcruntime140.dll memchr 2>&1 | tail -2 || true
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"smoke","version":"1"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"decompile","arguments":{"module":"vcruntime140.dll","function":"memchr"}}}' \
  | $R mcp 2>/dev/null | grep -c '"isError":false' | sed 's/^/mcp tool results ok: /'
$R attach 999999 2>&1 | tail -1 || true
echo SMOKE-OK
