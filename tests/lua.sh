#!/bin/bash
# tests/lua.sh -- `lua`: the listings against the official ones, `luac -l -l` of each version and `luajit -bl`, line by line.
#   LUA_BIN=<reverseme>  the binary under test (default build/reverseme)
#   LUACS="a b c"        the luac binaries (default: luac5.1 .. luac5.5 and luac on PATH); LUAJIT=<luajit>
#   LUA_CORPUS="dirs"    more .lua files to compile (default: the ones the system has under /usr/share/lua*)
# A version whose compiler is not installed is skipped and said so. Nothing is written outside a temporary folder.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; BIN="${LUA_BIN:-$ROOT/build/reverseme}"; W="$(mktemp -d)"; trap 'rm -r "$W"' EXIT
pass=0; fail=0; ok() { echo "ok    $1"; pass=$((pass+1)); }; bad() { echo "FAIL  $1"; fail=$((fail+1)); }

cat > "$W/all.lua" <<'L'
local a, b <const>, t = 1, 2.5, { 1, 2, 3, x = "y", [10] = true, [false] = 0 }
g = "text\n\"quoted\"\\ \1\200 end"; big = 123456789012; neg = -7; fl = 3.0; huge = 1e300; tiny = 0.1
function t.f(self, n, ...) local v = { ... }; for i = 1, n do v[i] = i * 2 % 5 ^ 2 / 3 - 1 end; for i = 10, 1, -3 do a = a + i end; return #v, ... end
function t:m(k) if k == nil or k ~= "z" and k < 5 then return self.x .. k .. "!" elseif not k then return end; while k > 0 do k = k - 1; if k == 3 then break end end; repeat local up = k; g = function() up = up + 1; b2 = up; return up end until k <= 0; return t.f(self, k) end
for k, v in pairs(t) do print(k, v, t[k], t.x) end
local s = a == 1 and "one" or a >= 2 and "two" or -a; t[a], t.y = t.y, s; t[1] = nil; t.z = false
local long = {}; for i = 1, 3 do long[#long + 1] = function(...) return select("#", ...), i, (...) end end
return t:m(3), (t.f(t, 2))
L
{ sed 's/ <const>//' "$W/all.lua"; echo; } > "$W/plain.lua"
{ printf 'return {'; for i in $(seq 1 700); do printf '%s,' "$i.5"; done; echo '}'; } > "$W/table.lua"     # EXTRAARG / SETLIST over several batches, constants past 255
{ for i in $(seq 1 300); do echo "local function f$((i % 150))(x) return x.k$i + $i end g$i = f$((i % 150))"; [ $((i % 140)) = 0 ] && echo 'do return end' ; done; } | sed 's/do return end//;s/^local function/function/' > "$W/many.lua"
{ echo 'local x = 0'; for i in $(seq 1 40); do printf 'x = x + 1\n%.0s' $(seq 1 9); printf '\n%.0s' $(seq 1 $((i * 9))); done; echo 'return x'; } > "$W/lines.lua"     # line deltas over 127: absolute line entries
printf 'local ffi = nil\nlocal t = {1,2,"a",k={}, n=nil, x=1.5, [3]=-4}\nreturn t, -1, 40000, 1e10, "s"\n' > "$W/tab.lua"
corpus=("$W/plain.lua" "$W/table.lua" "$W/many.lua" "$W/lines.lua" "$W/tab.lua")
while IFS= read -r f; do corpus+=("$f"); done < <(find ${LUA_CORPUS:-/usr/share/lua /usr/share/luajit-2.1} -name '*.lua' -size +1k 2>/dev/null | sort | head -150)

# the instruction lines and the counts, without addresses, labels and what luac leaves out
ours() { "$BIN" lua "$1" | grep -aP '^\t\d+\t|^\d+\+? params' | sed -E 's/; function main[.0-9]*$/; function/; s/upval [0-9]+/-/g' | sort; }
norm() { grep -aP '^\t\d+\t\[[-\d]+\]\t[A-Z]|^\d+\+? params?,' | sed -E 's/\t; 0x[0-9a-f]+$/\t; function/; /^[0-9]+\+? param/{s/\b(param|slot|upvalue|local|constant|function)\b/\1s/g}' | sort; }

compare() { # <luac> <version> <lua file> <strip flag>
  "$1" ${4:-} -o "$W/$2.out" "$3" 2>/dev/null || return 2
  ours "$W/$2.out" > "$W/$2.a"; "$1" -l -p "$W/$2.out" 2>/dev/null | norm > "$W/$2.b"
  if [ "$2" = 5.1 ] || [ "$2" = 5.2 ]; then sed -i -E '/\tMOD  /s/\t;.*//' "$W/$2.a" "$W/$2.b"; fi          # their own listings forget the constants of MOD
  [ -s "$W/$2.b" ] && cmp -s "$W/$2.a" "$W/$2.b"
}
for luac in ${LUACS:-luac5.1 luac5.2 luac5.3 luac5.4 luac5.5 luac}; do
  command -v "$luac" > /dev/null || { echo "skip  $luac: not installed"; continue; }
  v="$("$luac" -v 2>&1 | grep -oE '5\.[0-9]' | head -1)"; case " ${seen:-} " in *" $v "*) continue;; esac; seen="${seen:-} $v"
  n=0; no=0; first=""; files=("${corpus[@]}"); case "$v" in 5.4|5.5) files+=("$W/all.lua");; esac
  for f in "${files[@]}"; do for strip in "" "-s"; do compare "$luac" "$v" "$f" $strip; case $? in 0) n=$((n+1));; 1) no=$((no+1)); [ -z "$first" ] && { first="$f"; diff "$W/$v.a" "$W/$v.b" | head -6 > "$W/$v.first"; };; esac; done; done
  if [ $no = 0 ] && [ $n -ge 8 ]; then ok "Lua $v: $n listings are the ones of luac"; else bad "Lua $v: $no of $((n+no)) listings differ, first $first"; cat "$W/$v.first" 2>/dev/null; fi
  "$luac" -o "$W/c.out" "$W/plain.lua"; miss=0
  for cut in 10 20 40 80 160 320; do head -c $cut "$W/c.out" > "$W/cut"; "$BIN" lua "$W/cut" > /dev/null 2>&1; [ $? = 2 ] || miss=1; done
  [ $miss = 0 ] && ok "Lua $v: a cut-off file is refused" || bad "Lua $v: a cut-off file was read"
done

J="${LUAJIT:-luajit}"
if command -v "$J" > /dev/null && "$J" -bl "$W/tab.lua" > /dev/null 2>&1; then
  # bc.lua cuts strings at 40 characters, escapes fewer characters and does not say what some constants are
  same() { LC_ALL=C grep -aP '^\d{4} ' | LC_ALL=C sed -E 's/; (function main[.0-9]*|[^ ;"]+:[0-9]+)$/; function/; s/upval [0-9]+/-/g; / (KPRI|USETP|ISEQP|ISNEP|TDUP|KCDATA) /s/ +;.*//; /; "/{s/\\([0-9]{3}|[a-z])//g; s/["\\~]//g; s/[\x80-\xff]//g}' | cut -c1-46 | sed 's/ *$//' | sort; }
  n=0; no=0; first=""
  for f in "${corpus[@]}"; do
    "$J" -b -g "$f" "$W/j.raw" 2>/dev/null || continue
    "$BIN" lua "$W/j.raw" | same > "$W/j.a"; "$J" -bl "$f" | same > "$W/j.b"
    if [ -s "$W/j.b" ] && cmp -s "$W/j.a" "$W/j.b"; then n=$((n+1)); else no=$((no+1)); [ -z "$first" ] && { first="$f"; diff "$W/j.a" "$W/j.b" | head -8 > "$W/j.first"; }; fi
  done
  [ $no = 0 ] && [ $n -ge 4 ] && ok "LuaJIT: $n listings are the ones of luajit -bl" || { bad "LuaJIT: $no of $((n+no)) listings differ, first $first"; cat "$W/j.first" 2>/dev/null; }
else echo "skip  LuaJIT: not installed"; fi
echo "lua: $pass passed, $fail failed"; [ $fail = 0 ]
