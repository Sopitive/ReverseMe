#!/usr/bin/env bash
# tests/crash.sh [path/to/reverseme] -- `crash` symbolization, `symbolize`, `symstore`.
#
#   1. fixture PE + PDB (clang -gcodeview + lld-link, built here): inline frames + file:line match
#      llvm-symbolizer --inlines exactly; `symbolize` RVA / VA / module+0x forms, --ret, --find, stdin filter
#   2. crash on a synthetic minidump of the fixture: frame 0 = inner_leaf <- mid_inline <- crash_here+0x14,
#      the unwound caller = caller_fn+0x9 (return address looked up at -1), `symbols:` names the PDB
#   2b. crashreport: the same dump in plain words; earlier cases, Unreal's own report, a watched folder
#   3. a sibling build's PDB beside the exe (different GUID) is refused, never applied
#   4. the user's failure: the dump's build was overwritten by a rebuild -> crash says so (no names, no
#      garbage); after `symstore add` of the old build, the same dump symbolizes fully from the store
#   5. no exe at all, but the dump carries a CodeView record (Windows-written dumps do): frame 0 is
#      named from the GUID-matched PDB found in --modules
#   6. VIctory, when its release build is present: a dump of victory.exe faulting in
#      mi_page_thread_collect_to_local, returning into victory_gpu::draw::State::dispatch, names both;
#      plus tests/symdiff.py against llvm-symbolizer on 600 random .text addresses
# Scratch: $RM_TEST_SCRATCH (default ~/.cache/reverseme-crash-test); never the real symbol store.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="$(cd "$(dirname "${1:-$ROOT/build/reverseme}")" && pwd)/$(basename "${1:-$ROOT/build/reverseme}")"
FAIL=0; PASS=0
fail() { printf 'FAIL  %s\n' "$1"; [ $# -gt 1 ] && printf '%s\n' "$2" | head -40 | sed 's/^/      /'; FAIL=$((FAIL + 1)); }
ok()   { printf 'ok    %s\n' "$*"; PASS=$((PASS + 1)); }
has()  { local what="$1" pat="$2" out="$3"; if printf '%s\n' "$out" | grep -qE -- "$pat"; then ok "$what"; else fail "$what" "$out"; fi; }
hasnt(){ local what="$1" pat="$2" out="$3"; if printf '%s\n' "$out" | grep -qE -- "$pat"; then fail "$what" "$out"; else ok "$what"; fi; }

W="${RM_TEST_SCRATCH:-$HOME/.cache/reverseme-crash-test}"
mkdir -p "$W/a" "$W/b" "$W/store" "$W/nofile"
export REVERSEME_SYMSTORE="$W/store" REVERSEME_PDB_PATH=""
MK="python3 -I $ROOT/tests/mkdump.py"

command -v clang >/dev/null && command -v lld-link >/dev/null || { echo "SKIP: needs clang + lld-link for the fixture"; exit 0; }

# ---- the fixture: two leaf-inlined callees, a caller with a prolog -----------------------------------
cat > "$W/t.c" <<'EOF'
static volatile int g_sink;
__attribute__((always_inline)) static inline int inner_leaf(int *p) { return *p + 1; }
__attribute__((always_inline)) static inline int mid_inline(int *p) { g_sink = 3; return inner_leaf(p) * 2; }
__attribute__((noinline)) int crash_here(int *p) { g_sink = 1; return mid_inline(p); }
__attribute__((noinline)) int caller_fn(int *p) { int r = crash_here(p); g_sink = r; return r + 7; }
int mainCRTStartup(void) { return caller_fn((int*)0); }
EOF
build() {   # build <dir> [extra cflags]: t.exe + t.pdb in <dir>
  clang --target=x86_64-pc-windows-msvc -O2 -g -gcodeview -ffreestanding -fno-stack-protector -funwind-tables $2 -c "$W/t.c" -o "$1/t.obj" &&
  lld-link /nologo /entry:mainCRTStartup /subsystem:console /nodefaultlib /debug /pdb:"$1/t.pdb" /out:"$1/t.exe" "$1/t.obj" >/dev/null
}
build "$W/a" "" || { fail "fixture build"; exit 1; }
# the layout this test depends on (checked, not assumed): the fault and the return address
DIS="$(llvm-objdump -d "$W/a/t.exe" 2>/dev/null)"
printf '%s\n' "$DIS" | grep -q '140001014: 8b 01' && printf '%s\n' "$DIS" | grep -q '140001024: e8' \
  && ok "fixture layout: fault at +0x1014 (mov eax,[rcx]), call crash_here at +0x1024" || { fail "fixture layout changed" "$DIS"; exit 1; }

# ---- 1. symbolize vs llvm-symbolizer ----------------------------------------------------------------
o="$("$B" symbolize "$W/a/t.exe" 0x1014 2>&1)"
has "symbolize: inline chain innermost first" 'inner_leaf  t.c:2   \(inlined\)' "$o"
has "symbolize: middle inline frame" 'mid_inline  t.c:3   \(inlined\)' "$o"
has "symbolize: real function + offset + line" 'crash_here\+0x14  t.c:4' "$o"
has "symbolize: PDB found beside the exe, GUID checked" 'symbols: .*t\.pdb \(GUID matched\)' "$o"
if command -v llvm-symbolizer >/dev/null; then
  o="$(python3 -I "$ROOT/tests/symdiff.py" "$B" "$W/a/t.exe" 60 3 2>&1)"
  has "symdiff vs llvm-symbolizer on the fixture: every address the same" 'symdiff: 60 addrs, 60 same frames' "$o"
fi
o="$("$B" symbolize "$W/a/t.exe" 0x140001029 t.exe+0x1029 2>/dev/null)"
[ "$(printf '%s\n' "$o" | grep -c 'caller_fn+0x9  t.c:5')" = 2 ] && ok "symbolize: VA and module+0xRVA forms" || fail "VA/module forms" "$o"
o="$("$B" symbolize "$W/a/t.exe" --ret 0x1029 2>/dev/null)"
has "symbolize --ret: looks up the call, reports the return offset" 'caller_fn\+0x9  t.c:5' "$o"
o="$("$B" symbolize "$W/a/t.exe" --find caller 2>/dev/null)"
has "symbolize --find: name -> RVA" 't\.exe\+0x1020  len 0x17  caller_fn' "$o"
o="$(printf 'boom at T.EXE+0x1014 then t.exe+0x1029 done\n' | "$B" symbolize "$W/a/t.exe" 2>/dev/null)"
has "symbolize stdin: tokens annotated in place, case-insensitive module" 'T\.EXE\+0x1014 \{inner_leaf  t\.c:2   \(inlined\) <- mid_inline  t\.c:3   \(inlined\) <- crash_here\+0x14  t\.c:4\} then t\.exe\+0x1029 \{caller_fn\+0x9  t\.c:5\} done' "$o"

# ---- 2. crash on a dump of the fixture ---------------------------------------------------------------
$MK "$W/a/t.dmp" --module "$W/a/t.exe" --rip t.exe+0x1014 --ret t.exe+0x1029
o="$("$B" crash "$W/a/t.dmp" 2>&1)"
has "crash In: names the inlined callee and its function" 'In: +t\.exe\+0x1014   inner_leaf  \[inlined into crash_here\+0x14\]' "$o"
has "crash frame 00: innermost inline frame on the frame line" '^  00  t\.exe\+0x1014  inner_leaf  t\.c:2   \(inlined\)' "$o"
has "crash frame 00: the real function under it" '^ +crash_here\+0x14  t\.c:4$' "$o"
has "crash frame 01: unwound caller (return address -> the call's line)" '^  01  t\.exe\+0x1029  caller_fn\+0x9  t\.c:5' "$o"
has "crash: symbols line names the GUID-matched PDB" 'symbols: t\.exe: .*a/t\.pdb \(GUID matched\)' "$o"

# ---- 2b. crashreport: the same dump in plain words, as JSON ---------------------------------------------
jq_() { python3 -Ic 'import json,sys; r=json.loads(sys.stdin.read().splitlines()[-1]); print(eval(sys.argv[1]))' "$1"; }
R1="$("$B" crashreport "$W/a/t.dmp" 2>&1)"
has "crashreport: what was attempted, and where" '^The thread at t\.exe\+0x1014 tried to read from 0x0\.$' "$(printf '%s' "$R1" | jq_ 'r["summary"]')"
has "crashreport: the register that explains it" 'RCX = 0x0; \[rcx\] resolves to 0x0' "$(printf '%s' "$R1" | jq_ 'r["evidence"]')"
has "crashreport: the function decompiled, the faulting statement found" '^True$' "$(printf '%s' "$R1" | jq_ '"{" in r["decompiled"]["function"] and len(r["decompiled"]["mapped"])>0')"
has "crashreport: the caller on the path" "caller_fn|t\.exe\+0x1029" "$(printf '%s' "$R1" | jq_ 'r["route"][1]')"
"$B" crashreport "$W/a/t.dmp" --label "null pointer passed by caller_fn" > "$W/cases.jsonl"
has "crashreport --cases: a diagnosis made before is named again" '^null pointer passed by caller_fn$' "$("$B" crashreport "$W/a/t.dmp" --cases "$W/cases.jsonl" 2>&1 | jq_ 'r["related_case"]')"
sed 's/"t.exe+0x1029/"other.exe+0x1/; s/"instruction":"[^"]*"/"instruction":""/; s/"statement":"[^"]*"/"statement":""/' "$W/cases.jsonl" > "$W/cases2.jsonl"
has "crashreport --cases: nothing in common, no case" '^None$' "$("$B" crashreport "$W/a/t.dmp" --cases "$W/cases2.jsonl" 2>&1 | jq_ 'r.get("related_case")')"
# Unreal's own report counts only when it is about this crash
U="$W/ue/UE4CC-1"; mkdir -p "$U"; cp "$W/a/t.dmp" "$U/UE4Minidump.dmp"
ctx() { printf '<root><RuntimeProperties><CrashGUID>%s</CrashGUID><ErrorMessage>Resize  failed &amp; gave up</ErrorMessage><PCallStack>t 0x40000000 + 1014&#10;t 0x40000000 + 1029</PCallStack></RuntimeProperties></root>' "$1" > "$U/CrashContext.runtime-xml"; }
ctx unrelated; has "crashreport: Unreal's report of another crash is not used" '^None$' "$("$B" crashreport "$U/UE4Minidump.dmp" --modules "$W/a" 2>&1 | jq_ 'r.get("engine_message")')"
ctx UE4CC-1; has "crashreport: Unreal's report of this crash is quoted" '^Resize failed & gave up$' "$("$B" crashreport "$U/UE4Minidump.dmp" --modules "$W/a" 2>&1 | jq_ 'r["engine_message"]')"
# a folder: what appears after the start is reported once it stops growing; a broken file is reported as such
mkdir -p "$W/watch"; find "$W/watch" -name '*.dmp' -delete; cp "$W/a/t.dmp" "$W/watch/before.dmp"
timeout 14 "$B" crashreport --watch "$W/watch" --modules "$W/a" > "$W/watch.out" 2>&1 &
sleep 1.5; cp "$W/a/t.dmp" "$W/watch/new.dmp"; head -c 40 "$W/a/t.dmp" > "$W/watch/cut.dmp"; wait $!
o="$(python3 -Ic 'import json,sys
for l in open(sys.argv[1]): r=json.loads(l); print(r["dump"].split("/")[-1], "error" if "error" in r else r["summary"][:20])' "$W/watch.out" | sort)"
[ "$o" = "$(printf 'cut.dmp error\nnew.dmp The thread at t.exe+')" ] && ok "crashreport --watch: the new dump once, the cut one as an error, the old one not" || fail "crashreport --watch" "$o"

# ---- 3. a sibling build's PDB is refused --------------------------------------------------------------
build "$W/b" "-DSIBLING=1 -O1" || fail "sibling build"
cp "$W/b/t.pdb" "$W/nofile/t.pdb"
o="$("$B" symbolize "$W/a/t.exe" --pdb "$W/nofile/t.pdb" 0x1014 2>&1)"; rc=$?
[ $rc = 3 ] && has "symbolize --pdb of another build: refused (exit 3), says why" 'different build' "$o" || fail "sibling pdb refused (rc=$rc)" "$o"

# ---- 4. the dump's build was overwritten; the symbol store brings it back --------------------------
# the old build = a/, archived; then a/ is rebuilt (new TimeDateStamp, new GUID) under the same path
mkdir -p "$W/old"; cp "$W/a/t.exe" "$W/a/t.pdb" "$W/old/"
o="$("$B" symstore add "$W/old/t.exe" 2>&1)"
has "symstore add: exe stored by TimeDateStamp+SizeOfImage" 't\.exe  [0-9A-F]{8}[0-9A-F]+  (stored|already stored)' "$o"
has "symstore add: GUID-matched pdb stored by GUID+age" 't\.pdb  [0-9A-F]{32}[0-9A-F]+  (stored|already stored)' "$o"
$MK "$W/a/t-old.dmp" --module "$W/a/t.exe" --rip t.exe+0x1014 --ret t.exe+0x1029
sleep 1.1; build "$W/a" "-DREBUILD=1"   # same source, new link: new TimeDateStamp (seconds) + GUID
export REVERSEME_SYMSTORE="$W/empty-store"
o="$("$B" crash "$W/a/t-old.dmp" 2>&1)"
has "rebuilt exe: crash says the dump's build is gone and how to keep the next one" 'the build this dump ran .* is not on disk any more' "$o"
hasnt "rebuilt exe: the new build's PDB is NOT applied to the old dump" 'crash_here|inner_leaf' "$o"
export REVERSEME_SYMSTORE="$W/store"
o="$("$B" crash "$W/a/t-old.dmp" 2>&1)"
has "rebuilt exe + symstore: frame 0 named from the archived pdb" '^  00  t\.exe\+0x1014  inner_leaf  t\.c:2   \(inlined\)' "$o"
has "rebuilt exe + symstore: unwinds with the archived exe's .pdata" '^  01  t\.exe\+0x1029  caller_fn\+0x9  t\.c:5' "$o"
has "rebuilt exe + symstore: modules list shows the store copy" '\[disk: .*/store/t\.exe/' "$o"
o="$("$B" symstore list t.exe 2>&1)"
has "symstore list: the archived builds, newest first" 't\.exe  \([0-9]+ builds?\)' "$o"

# ---- 5. no exe on disk, CodeView record in the dump ----------------------------------------------------
$MK "$W/nofile/t-cv.dmp" --module "$W/old/t.exe,,C:\\gone\\t.exe" --cv "$W/old/t.exe" --rip t.exe+0x1014 --ret t.exe+0x1029
export REVERSEME_SYMSTORE="$W/empty-store"
o="$("$B" crash "$W/nofile/t-cv.dmp" --modules "$W/old" --dll /nonexistent 2>&1)"
# --modules finds t.exe too (it matches); force the no-exe path by hiding it
mkdir -p "$W/pdbonly"; cp "$W/old/t.pdb" "$W/pdbonly/"
o="$("$B" crash "$W/nofile/t-cv.dmp" --modules "$W/pdbonly" 2>&1)"
has "no exe, CV record in the dump: frame 0 named from the PDB alone" 'In: +t\.exe\+0x1014   inner_leaf  \[inlined into crash_here\+0x14\]' "$o"
has "no exe: the stack scan accepts PDB-validated return addresses" '01~ t\.exe\+0x1029  caller_fn\+0x9  t\.c:5' "$o"
o="$("$B" crash "$W/nofile/t-cv.dmp" --modules "$W/b" 2>&1)"
hasnt "no exe, only a sibling-build PDB: not applied" 'inner_leaf|crash_here' "$o"
has "no exe, sibling PDB: symbols line says why" 'symbols: t\.exe: no PDB with GUID .*different build' "$o"
export REVERSEME_SYMSTORE="$W/store"

# ---- 6. VIctory's real build -------------------------------------------------------------------------------
VR="${RM_TEST_VICTORY:-$HOME/repos/VIctory-NVIDIA-combo/target/x86_64-pc-windows-msvc/release}"
if [ -f "$VR/victory.exe" ] && [ -f "$VR/victory.pdb" ]; then
  E="$VR/victory.exe"
  mi="$("$B" symbolize "$E" --find mi_page_thread_collect_to_local 2>/dev/null | sed -n 's/^victory\.exe+0x\([0-9A-F]*\)  .*  mi_page_thread_collect_to_local$/\1/p' | head -1)"
  dsp="$("$B" symbolize "$E" --find 'victory_gpu::draw::State::dispatch' 2>/dev/null | sed -n 's/^victory\.exe+0x\([0-9A-F]*\)  len 0x\([0-9A-F]*\)  victory_gpu::draw::State::dispatch$/\1 \2/p' | head -1)"
  if [ -n "$mi" ] && [ -n "$dsp" ]; then
    set -- $dsp; ds=$((16#$1)); de=$((16#$1 + 16#$2))
    # a return address inside dispatch = the byte after one of its call instructions
    ra="$(llvm-objdump -d --no-show-raw-insn --start-address=$((0x140000000 + ds)) --stop-address=$((0x140000000 + de)) "$E" 2>/dev/null \
          | awk '/\tcall/{getline; sub(":","",$1); print $1; exit}')"
    if [ -n "$ra" ]; then
      rr=$(printf '0x%X' $((16#$ra - 0x140000000)))
      $MK "$W/victory.dmp" --module "$E,6FFFFBEC0000" --rip "victory.exe+0x$mi" --ret "victory.exe+$rr"
      o="$("$B" crash "$W/victory.dmp" 2>&1)"
      has "victory.exe: fault frame names mi_page_thread_collect_to_local" '^  00  victory\.exe\+0x[0-9A-F]+  mi_page_thread_collect_to_local' "$o"
      # frame 01's real function is dispatch; inlined callees at the call site (drop_glue...) come first
      f1="$(printf '%s\n' "$o" | awk '/^  01  /{p=1} p&&/^  (0[2-9]|--)/{exit} p')"
      has "victory.exe: caller frame 01 is victory_gpu::draw::State::dispatch+off  draw.rs:N" 'victory_gpu::draw::State::dispatch\+0x[0-9A-F]+  draw\.rs:[0-9]+$' "$f1"
      has "victory.exe: victory.pdb GUID-matched" 'symbols: victory\.exe: .*victory\.pdb \(GUID matched\)' "$o"
    else fail "victory: no call found in dispatch"; fi
  else fail "victory: --find did not locate mi_page_thread_collect_to_local / State::dispatch" "$mi / $dsp"; fi
  if command -v llvm-symbolizer >/dev/null; then
    o="$(timeout 600 python3 -I "$ROOT/tests/symdiff.py" "$B" "$E" 600 5 2>&1)"; rc=$?
    [ $rc = 0 ] && ok "symdiff vs llvm-symbolizer on victory.exe: $(printf '%s\n' "$o" | head -1)" || fail "symdiff on victory.exe" "$o"
  fi
else
  echo "SKIP  VIctory checks ($VR/victory.{exe,pdb} not found; set RM_TEST_VICTORY)"
fi

echo "crash.sh: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
