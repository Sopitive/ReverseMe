#!/bin/bash
# tests/emit_inlined.sh [reverseme] -- helpers the linker pasted into their callers, in the emitted source (src/emit/EmitInlined.*):
# a copy becomes a call of one definition, a copy that cannot is labelled, the tree compiles, and editing the helper once changes every shared copy.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; B="$(realpath "${1:-$ROOT/build/reverseme}")"; W="$(mktemp -d)"; trap 'rm -r "$W"' EXIT
command -v clang > /dev/null && command -v lld-link > /dev/null || { echo "skip  needs clang and lld-link"; exit 0; }
pass=0; fail=0; ok() { echo "ok    $1"; pass=$((pass+1)); }; bad() { echo "FAIL  $1"; fail=$((fail+1)); }
cat > "$W/helper.c" <<'C'
typedef struct { unsigned a, b, c, d, e, f; } box;
extern void note(box *);
void reset(box *x) { x->a = 0x11; x->b = 0x22; note(x); x->c = 0x33; x->d = 0x44; note(x); x->e = 0x55; }
unsigned pick(box *x) { note(x); x->f = 0x99; note(x); if (x->b == 0x88) return 4; x->d = 0x66; note(x); return x->c; }
C
cat > "$W/main.c" <<'C'
typedef struct { unsigned a, b, c, d, e, f; } box;
void reset(box *); unsigned pick(box *);
volatile unsigned g;
__declspec(noinline) void note(box *b) { g += b->a; }
__declspec(dllexport) void one(box *b, unsigned n) { for (unsigned i = 0; i < n; i++) g = i * 7; reset(b); g = 5; }
__declspec(dllexport) void two(box *b, unsigned n) { if (n > 9) { g = n; reset(b); } g = n * 3; }
__declspec(dllexport) unsigned three(box *b, unsigned n) { while (n > 3) { g = n; n = n / 3 + g; } g = pick(b); return n; }
__declspec(dllexport) void real(box *b) { [[clang::noinline]] reset(b); [[clang::noinline]] pick(b); g = 1; }
int _DllMainCRTStartup(void *a, unsigned b, void *c) { return 1; }
C
F="--target=x86_64-pc-windows-msvc -O2 -flto -ffreestanding -fno-stack-protector -fno-vectorize -fno-slp-vectorize -std=c23 -c"
clang $F "$W/helper.c" -o "$W/helper.obj" && clang $F "$W/main.c" -o "$W/main.obj" &&
lld-link /nologo /dll /nodefaultlib /entry:_DllMainCRTStartup /export:reset /export:pick "/out:$W/lto.dll" "$W/main.obj" "$W/helper.obj" > /dev/null || { bad "fixture build"; exit 1; }
export REVERSEME_ROOT="$W/root" REVERSEME_ANNOT_DIR="$W/ann" REVERSEME_CACHE_DIR="$W/cache"; mkdir -p "$W/root/.reverseme" "$W/ann"; printf 'lto.dll\t%s\n' "$W/lto.dll" > "$W/root/.reverseme/dllpaths.txt"
T="$W/tree"; "$B" decompile-all lto.dll --out "$T" --jobs 2 > "$W/d.log" 2>&1 || { bad "decompile-all"; tail -5 "$W/d.log"; exit 1; }
cp -r "$T" "$W/plain"; "$B" emit lto.dll --out "$W/plain" --no-share-inlined > "$W/p.log" 2>&1
"$B" emit lto.dll --out "$T" --compile > "$W/e.log" 2>&1
all() { cat "$1"/src/*.c; }
[ "$(all "$T" | grep -c '__inl(')" = 2 ] && ok "both copies call one definition" || { bad "shared copies"; all "$T"; }
[ "$(grep -c '^RM_INL .*__inl(' "$T/externs.h")" = 1 ] && ok "one definition, in externs.h" || bad "definition in externs.h"
all "$T" | grep -qE '^ +/\* RM:inlined\??[^:]* pick ' && ok "a copy with returns of its own is labelled" || { bad "label"; all "$T"; }
all "$T" | grep -q 'RM:pasted-into' && ok "the helper says where its copies are" || bad "pasted-into"
grep -h '"status"' "$T"/*.jsonl | grep -qE '"(fail|error)"' && bad "the tree does not compile" || { grep -qiE 'compiled|compile' "$W/e.log" && ok "the tree compiles"; }
all "$W/plain" | grep -q '__inl(' && bad "--no-share-inlined shares" || { [ "$(all "$W/plain" | grep -cE '^ +/\* RM:inlined')" -ge 3 ] && ok "--no-share-inlined only labels" || bad "--no-share-inlined labels"; }
grep -rq '@inl' "$T/src" "$T/externs.h" && bad "a mark was left in the source" || ok "no marks left"
# the helper, edited where it stands
H="$(grep -l 'RM:pasted-into' "$T"/src/*.c | head -1)"; grep -q '= 0x55;' "$H" || H="$(grep -l '= 0x55;' "$T"/src/*.c | head -1)"
sed -i 's/= 0x55;/= 0x5555;/' "$H"; "$B" emit lto.dll --out "$T" --compile > "$W/e2.log" 2>&1
grep -q '= 0x5555;' "$T/externs.h" && ! grep -q '= 0x55;' "$T/externs.h" && ok "an edit of the helper reaches the shared definition" || { bad "edit not carried"; tail -5 "$W/e2.log"; }
[ "$(all "$T" | grep -c '= 0x5555;')" = 1 ] && [ "$(all "$T" | grep -c '__inl(')" = 2 ] && ok "the edit stays in the helper, the calls stay" || bad "after the edit"
"$B" emit lto.dll --out "$T" > "$W/e3.log" 2>&1; [ ! -s "$T/edits/stale.txt" ] && ! all "$T" | grep -q STALE && grep -q '= 0x5555;' "$T/externs.h" && ok "the edit is not stale on the next run" || bad "stale"
# a caller edited while its text holds a call and labels
sed -i 's/= 5;/= 6;/' "$T"/src/*.c; "$B" emit lto.dll --out "$T" > "$W/e4.log" 2>&1
all "$T" | grep -q '= 6;' && ! all "$T" | grep -q STALE && [ "$(all "$T" | grep -c '__inl(')" = 2 ] && ok "an edited caller keeps its edit and its call" || { bad "edited caller"; all "$T" | grep -n 'STALE\|__inl(\|= 6;'; }
echo "emit_inlined: $pass passed, $fail failed"; [ "$fail" = 0 ]
