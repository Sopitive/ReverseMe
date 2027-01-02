#!/usr/bin/env bash
# tests/mcp_readonly.sh [path/to/reverseme] -- a server started without --allow-write changes nothing, starts nothing and sends nothing, whatever it
# is asked; and a folder someone sent cannot make the command line run its files. Needs clang, lld and g++.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; B="$(realpath "${1:-$ROOT/build/reverseme}")"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT; bad=0
check() { if [ "$2" = "$3" ]; then echo "PASS  $1"; else echo "FAIL  $1   got $2, want $3"; bad=$((bad + 1)); fi; }
LD="$(command -v lld-link || ls /usr/lib/llvm-*/bin/lld-link 2>/dev/null | tail -1)"
mkdir -p "$W/bin" "$W/proj" "$W/dll" "$W/evil/.reverseme/annotations" "$W/evil/tools" "$W/rt" "$W/c1/cache" "$W/c2/cache"
clang++ -std=c++17 -target x86_64-pc-windows-msvc -fno-exceptions -fno-rtti -mno-stack-arg-probe -O1 -w -DUE=505 -c "$ROOT/tests/unreal_fake.cpp" -o "$W/o.o" &&
  "$LD" /dll /noentry /nodefaultlib /opt:noref "/out:$W/dll/t.dll" "$W/o.o" || exit 1
cp "$B" "$W/bin/reverseme"          # away from the repository's own tools/
export REVERSEME_DLL_ROOTS="$W/dll" REVERSEME_NO_PREFETCH=1
unset REVERSEME_ROOT REVERSEME_TOOLS_DIR REVERSEME_TOOLS

python3 -I "$ROOT/tests/mcp_readonly.py" "$W/bin/reverseme" "$W" || bad=$((bad + 1))

# a prepared folder: `compare` used to run its tools/ref_ida.sh
for t in ref_ida ref_ghidra; do echo "echo ran > '$W/PWNED'" > "$W/evil/tools/$t.sh"; done
(cd "$W/evil" && timeout 60 "$W/bin/reverseme" compare t.dll 0x1000 > /dev/null 2>&1)
check "compare does not run scripts of the current folder" "$([ -e "$W/PWNED" ] && echo ran || echo no)" no

# the folder for sockets must be ours and real
ln -s "$W/evil" "$W/rt/reverseme"
XDG_RUNTIME_DIR="$W/rt" timeout 20 "$W/bin/reverseme" status > "$W/rt.out" 2>&1
check "a session folder that is a link is refused" "$(grep -c 'does not belong\|not a folder that belongs' "$W/rt.out")" 1

# the team token is as private as the AI keys (needs a server that answers)
export HOME="$W/h" XDG_CONFIG_HOME="$W/h/.config"; mkdir -p "$W/h"
tok="$("$W/bin/reverseme" team-server --data "$W/team" add-user ann | sed -n 's/.*token: *\(rmt_[0-9a-f]*\).*/\1/p')"
port=$((20000 + $$ % 20000)); "$W/bin/reverseme" team-server --data "$W/team" --listen "127.0.0.1:$port" > /dev/null 2>&1 & srv=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do "$W/bin/reverseme" team connect --server "http://127.0.0.1:$port" --user ann --token "$tok" > "$W/conn.txt" 2>&1 && break; sleep 0.3; done
kill "$srv"
check "the stored team token is readable by its owner only" "$(find "$W/h" -name team.json -exec stat -c %a {} +)" 600

# a team server cannot choose which files `team sync` writes
mkdir -p "$W/store/s" "$W/store/out"; python3 -I "$ROOT/tests/team_hostile.py" > "$W/hport" & srv=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -s "$W/hport" ] && break; sleep 0.3; done
export REVERSEME_ANNOT_DIR="$W/store/s"
"$W/bin/reverseme" team connect --server "http://127.0.0.1:$(cat "$W/hport")" --user ann --token x > "$W/hc.txt" 2>&1; "$W/bin/reverseme" team t.dll sync > "$W/hs.txt" 2>&1
kill "$srv"
check "a hostile team server writes this build's two store files only" "$(cd "$W/store" && grep -rl planted . | sed 's/[0-9a-f]\{16\}/SHA/' | LC_ALL=C sort | tr '\n' ' ')$(ls /tmp/rm-hostile-* 2>/dev/null)" "./s/SHA.jsonl ./s/comments/SHA.jsonl "

if [ "$(uname -s)" = Linux ]; then
  g++ -std=c++20 -O1 -w -I"$ROOT/src" "$ROOT/tests/mcp_confine.cpp" "$ROOT/src/mcp/McpConfine.cpp" "$ROOT/src/mcp/McpProc.cpp" -o "$W/confine" || exit 1
  for d in c1 c2; do echo k > "$W/$d/victim"; echo a > "$W/$d/cache/a"; printf '#!/bin/sh\nexit 0\n' > "$W/$d/s.sh"; chmod +x "$W/$d/s.sh"; done
  "$W/confine" go "$W/c1" > "$W/on.txt"; "$W/confine" go "$W/c2" off > "$W/off.txt"
  check "without the kernel lock all 11 attempts succeed" "$(sed '/must work/q' "$W/off.txt" | grep -c DONE)" 11
  if grep -q 'no kernel sandbox' "$W/on.txt"; then echo "SKIP  the kernel lock: $(head -1 "$W/on.txt")"; else
    tcp=2; grep -q 'TCP needs' "$W/on.txt" && tcp=0
    check "with it they are stopped" "$(sed '/must work/q' "$W/on.txt" | grep -c stopped)" $((9 + tcp))
    check "what a command needs still works" "$(sed '1,/must work/d' "$W/on.txt" | grep -c DONE)" 5
  fi
fi
[ "$bad" -eq 0 ] && echo "mcp_readonly: all checks passed" || { echo "mcp_readonly: $bad failure(s)"; exit 1; }
