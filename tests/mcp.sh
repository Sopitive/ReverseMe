#!/usr/bin/env bash
# tests/mcp.sh [path/to/reverseme] -- the MCP server (`reverseme mcp`, docs/MCP.md), driven by
# tests/mcp_client.py (Python stdlib) over stdio and HTTP, then -- when the official SDK is
# installed in ~/.cache/reverseme-mcp/venv (python3 -m venv ...; pip install mcp) -- by
# tests/mcp_sdk_check.py for interop. Covers: initialize + version fallback, tools/list and the
# --allow-write / --allow-live gating, decompile / xrefs / sql / run calls, error results,
# refusals, paging, cancellation and timeouts, resources, prompts, logging, stdout purity,
# HTTP sessions, the Origin and Host checks, and the bearer token.
#
# NEVER touches the real store: a scratch copy of the store's annotations + a profile naming
# reach_tag_test.exe under $RM_MCP_SCRATCH (default ~/.cache/reverseme-mcp/test), its own cache,
# and names_set writes into a fresh REVERSEME_ANNOT_DIR copy there.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="$(cd "$(dirname "${1:-$ROOT/build/reverseme}")" && pwd)/$(basename "${1:-$ROOT/build/reverseme}")"
SRC="${RM_SRC_ROOT:-${REVERSEME_ROOT:-}}"
for c in "$SRC" "$ROOT" "$HOME/repos/reverseme"; do
  [ -n "$c" ] && [ -d "$c/.reverseme/annotations" ] && { SRC="$c"; break; }
done
[ -d "$SRC/.reverseme/annotations" ] || { echo "no source store with annotations (set RM_SRC_ROOT)"; exit 2; }
RTT="${RM_TEST_RTT:-}"
if [ -z "$RTT" ]; then
  RTT="$(grep -h 'reach_tag_test.exe' "$SRC/.reverseme/profile" 2>/dev/null | sed -n 's/^dll=//p' | head -1)"
  [ -f "$RTT" ] || RTT="$(awk -F'\t' '$1=="reach_tag_test.exe"{print $2}' "$SRC/.reverseme/dllpaths.txt" 2>/dev/null | head -1)"
fi
[ -f "$RTT" ] || { echo "reach_tag_test.exe not found (set RM_TEST_RTT)"; exit 2; }

W="${RM_MCP_SCRATCH:-$HOME/.cache/reverseme-mcp/test}"
S="$W/store"
mkdir -p "$S/.reverseme" "$W/cache"
[ -d "$S/.reverseme/annotations" ] || cp -r "$SRC/.reverseme/annotations" "$S/.reverseme/"
printf 'dll=%s\n' "$RTT" > "$S/.reverseme/profile"
printf 'reach_tag_test.exe\t%s\n' "$RTT" > "$S/.reverseme/dllpaths.txt"
# names_set target: a fresh copy each run (never the real store, never the shared scratch copy)
A="$W/annot-$(date +%s)-$$"
cp -r "$S/.reverseme/annotations" "$A"
export REVERSEME_ROOT="$S" REVERSEME_CACHE_DIR="$W/cache" REVERSEME_NO_PREFETCH=1 MCP_TEST_ANNOT="$A"
unset REVERSEME_ANNOT_DIR REVERSEME_PROFILE REVERSEME_DLL_ROOTS REVERSEME_MCP_TOKEN
DP_BEFORE="$(cat "$S/.reverseme/dllpaths.txt")"

FAIL=0
echo "== stdio"; python3 "$ROOT/tests/mcp_client.py" "$B" reach_tag_test.exe stdio; FAIL=$((FAIL + $?))
echo "== http";  python3 "$ROOT/tests/mcp_client.py" "$B" reach_tag_test.exe http;  FAIL=$((FAIL + $?))
VPY="$HOME/.cache/reverseme-mcp/venv/bin/python"
if [ -x "$VPY" ] && "$VPY" -c 'import mcp' 2> /dev/null; then
  echo "== official SDK ($("$VPY" -c 'import importlib.metadata as m; print("mcp", m.version("mcp"))'))"
  "$VPY" "$ROOT/tests/mcp_sdk_check.py" "$B" reach_tag_test.exe 2> "$W/sdk.stderr"; FAIL=$((FAIL + $?))
else
  echo "== official SDK: skipped (no venv at ~/.cache/reverseme-mcp/venv)"
fi
[ "$(cat "$S/.reverseme/dllpaths.txt")" = "$DP_BEFORE" ] && echo "ok    dllpaths.txt untouched" \
  || { echo "FAIL  dllpaths.txt changed"; FAIL=$((FAIL + 1)); }
echo
[ "$FAIL" -eq 0 ] && echo "mcp: all checks passed" || echo "mcp: $FAIL failure(s)"
[ "$FAIL" -eq 0 ]
