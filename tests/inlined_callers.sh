#!/bin/bash
# tests/inlined_callers.sh [reverseme] -- a function the LINKER pasted into its callers (clang LTO through lld-link, across
# source files) shows up in `callers`, `callees`, `inlines --of` and nowhere it was not.
# The callers have code of their own: a function that is little more than the pasted body counts as a twin of it and is not listed.
# They also share no values with it: where the optimiser merged the two, the copy is often not found (docs/DECOMPILER.md, "Inlined functions").
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; B="$(realpath "${1:-$ROOT/build/reverseme}")"; W="$(mktemp -d)"; trap 'rm -r "$W"' EXIT
command -v clang > /dev/null && command -v lld-link > /dev/null || { echo "skip  needs clang and lld-link"; exit 0; }
pass=0; fail=0; ok() { echo "ok    $1"; pass=$((pass+1)); }; bad() { echo "FAIL  $1"; fail=$((fail+1)); }
cat > "$W/helper.c" <<'C'
typedef struct { unsigned cap, used, sum, *data; int busy; } buf;
extern void grow(buf *);
void push(buf *b, unsigned v) { if (b->used == b->cap) grow(b); b->data[b->used] = v; b->used++; b->sum += v; b->busy = 0; }
void mark(buf *b, unsigned v) { b->data[v & 15] ^= b->sum; b->cap += b->used * 3; b->busy = (int)v + 9; }
C
cat > "$W/main.c" <<'C'
typedef struct { unsigned cap, used, sum, *data; int busy; } buf;
void push(buf *, unsigned); void mark(buf *, unsigned);
__declspec(noinline) void grow(buf *b) { b->cap = b->cap * 2 + 8; b->busy = 7; }
__declspec(dllexport) unsigned one(buf *b, unsigned x) { unsigned h = x; for (unsigned i = 0; i < x; i++) h = h * 31 + (b->data[i] >> 3); push(b, h); return x ^ h; }
__declspec(dllexport) unsigned two(buf *b, unsigned x) { unsigned r = b->used + x; while (r > 100) { r = r / 7 + b->data[r & 7]; b->sum -= r; } if (b->busy > 4) r |= 0x40; push(b, r); return r * 5 + b->cap; }
__declspec(dllexport) unsigned none(buf *b, unsigned x) { return b->sum * x + b->used; }
__declspec(dllexport) void real(buf *b) { [[clang::noinline]] push(b, 1); b->busy = 3; }
__declspec(dllexport) unsigned marks(buf *b, unsigned x) { unsigned r = x + 5; for (unsigned i = 1; i < x; i += 2) r ^= b->data[i] * i + 11; mark(b, r); return r * 9; }
int _DllMainCRTStartup(void *a, unsigned b, void *c) { return 1; }
C
F="--target=x86_64-pc-windows-msvc -O2 -flto -ffreestanding -fno-stack-protector -c"
clang $F "$W/helper.c" -o "$W/helper.obj" && clang $F -std=c23 "$W/main.c" -o "$W/main.obj" &&
lld-link /nologo /dll /nodefaultlib /entry:_DllMainCRTStartup /export:push /export:mark "/out:$W/lto.dll" "$W/main.obj" "$W/helper.obj" > /dev/null || { bad "fixture build"; exit 1; }
export REVERSEME_ROOT="$W/root" REVERSEME_ANNOT_DIR="$W/ann"; mkdir -p "$W/root/.reverseme" "$W/ann"; printf 'lto.dll\t%s\n' "$W/lto.dll" > "$W/root/.reverseme/dllpaths.txt"
rva() { "$B" exports lto.dll 2> /dev/null | grep -wE "$1" | grep -oiE '\.dll\+0x[0-9a-f]+' | cut -d+ -f2 | head -1; }
P=$(rva push); O=$(rva one); T=$(rva two); N=$(rva none); R=$(rva real); M=$(rva mark); S=$(rva marks)
[ -n "$P" ] && [ -n "$O" ] && [ -n "$T" ] && [ -n "$N" ] || { bad "exports of the fixture"; "$B" exports lto.dll 2>&1 | head; exit 1; }
row() { grep -qiE "lto\.dll\+$2 .*$3" <<< "$1"; }
c="$("$B" callers lto.dll "$P" 2> /dev/null)"
row "$c" "$O" '\[inlined' && row "$c" "$T" '\[inlined' && ok "callers: both functions the linker pasted it into" || { bad "callers"; echo "$c"; }
row "$c" "$N" . && bad "callers: a function without it is listed" || ok "callers: a function without it is not listed"
row "$c" "$R" 'inlined' && bad "callers: a real call is also called inlined" || { row "$c" "$R" . && ok "callers: the real call is a plain caller" || { bad "callers: the real call is missing"; echo "$c"; }; }
c="$("$B" callers lto.dll "$M" 2> /dev/null)"
row "$c" "$S" '\[inlined\?\]' && ok "callers: a function whose every call was pasted in" || { bad "callers: every call pasted in"; echo "$c"; }
row "$c" "$N" . && bad "callers: ... and nothing else" || ok "callers: ... and nothing else"
"$B" callers lto.dll "$P" --no-inlined 2> /dev/null | grep -q inlined && bad "--no-inlined" || ok "--no-inlined leaves them out"
"$B" callers lto.dll "$P" --json 2> /dev/null | grep -qE '"inlined":\[\{' && ok "callers --json: inlined" || bad "callers --json"
row "$("$B" callees lto.dll "$O" 2> /dev/null)" "$P" '\[inlined' && ok "callees: what was pasted into a function" || bad "callees"
VA="$(printf '0x%X' $((0x180000000 + P)))"
a="$("$B" inlines lto.dll --of "$P" 2> /dev/null | grep -c "inlines push")"; b="$("$B" inlines lto.dll --of "$VA" 2> /dev/null | grep -c "inlines push")"
[ "$a" -ge 2 ] && [ "$a" = "$b" ] && ok "inlines --of takes an offset or a full address" || bad "inlines --of: $a by offset, $b by address"
echo "inlined_callers: $pass passed, $fail failed"; [ "$fail" = 0 ]
