#!/usr/bin/env bash
# tests/help_paths.sh [path/to/reverseme]
# Every docs/<X>.md and tools/<path> file that `reverseme help` (the whole command reference) points
# to must be in the release: docs/release/*.md, docs/MCP.md, docs/INSTRUMENT.md, docs/COMMANDS.md, or
# a file listed in tools/release/shipped_tools.txt (tools/package.sh ships exactly those).
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="${1:-$ROOT/build/reverseme}"
FAIL=0
cd "$ROOT"   # `docs` reads the guides next to the program or here
text="$("$B" help --markdown 2>/dev/null; "$B" docs 2>/dev/null; for d in $("$B" docs 2>/dev/null | awk 'NR>1 && $1 ~ /^[a-z_]+$/ {print $1}'); do "$B" docs "$d" 2>/dev/null; done)"
shipped_docs="$( { ls "$ROOT"/docs/release/*.md; echo "$ROOT/docs/MCP.md"; echo "$ROOT/docs/INSTRUMENT.md"; echo "$ROOT/docs/COMMANDS.md"; } | xargs -n1 basename )"
refs="$(printf '%s\n' "$text" | grep -oP '(?<![~/\w.-])(docs|tools)/[A-Za-z0-9_./<>-]*[A-Za-z0-9_]\.(md|py|sh|csv|txt|json|h)' | sort -u)"
for r in $refs; do
  case "$r" in
    docs/*) f="${r#docs/}"; if printf '%s\n' "$shipped_docs" | grep -qx "$f"; then :; else echo "FAIL  $r is not shipped (docs/release/$f)"; FAIL=$((FAIL + 1)); fi ;;
    tools/*) if grep -qx "$r" "$ROOT/tools/release/shipped_tools.txt"; then :; else echo "FAIL  $r is not in tools/release/shipped_tools.txt"; FAIL=$((FAIL + 1)); fi ;;
  esac
done
[ "$FAIL" -eq 0 ] && echo "ok    help_paths: $(printf '%s\n' "$refs" | grep -c .) referenced file(s), all shipped"
exit "$FAIL"
