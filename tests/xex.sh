#!/usr/bin/env bash
# tests/xex.sh [path/to/reverseme] -- the Xbox 360 loader and link-map importer (docs/XEX.md):
#   1. AES-128 known-answer vectors (`xex selftest`)
#   2. synthetic XEX2 containers (tests/xex/make_fixture.py): plain / encrypted / basic-compressed / LZX, exact header
#      fields, imports (with ordinals read from the image), exports, static libraries, byte-exact extraction
#   3. refusals: a container whose key is not a documented one, a truncated file, not-an-XEX
#   4. transparent use: sections / funcs / strings / readstatic / db / sql on a .xex by name, path and --dll;
#      content-addressed cache reuse and invalidation
#   5. `names import-map`: exact counts, proposals vs --apply, real names win, wrong-build refusal, map_symbols,
#      `// from <obj>` in the func header, signature hint (decorated name) kept
#   6. (when present) real builds from $RM_XEX_REAL_DIR (default ~/.cache/reverseme-ppc/beta): any *.xex with its *.map
# Scratch only: $RM_TEST_SCRATCH (default ~/.cache/reverseme-xex/test); the real stores are never touched.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="$(cd "$(dirname "${1:-$ROOT/build/reverseme}")" && pwd)/$(basename "${1:-$ROOT/build/reverseme}")"
FAIL=0; PASS=0
fail() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
ok()   { printf 'ok    %s\n' "$*"; PASS=$((PASS + 1)); }
eq()   { local what="$1" a="$2" b="$3"; if [ "$a" = "$b" ]; then ok "$what ($a)"; else fail "$what: '$a' != '$b'"; fi; }
has()  { local what="$1" hay="$2" needle="$3"; if printf '%s' "$hay" | grep -qF -- "$needle"; then ok "$what"; else fail "$what: missing '$needle'"; fi; }
hasnt(){ local what="$1" hay="$2" needle="$3"; if printf '%s' "$hay" | grep -qF -- "$needle"; then fail "$what: unexpected '$needle'"; else ok "$what"; fi; }
[ -x "$B" ] || { echo "no binary: $B"; exit 2; }

W="${RM_TEST_SCRATCH:-$HOME/.cache/reverseme-xex/test}"
TRASH="$W/trash"; mkdir -p "$TRASH"
for d in annot cache fx root out; do [ -e "$W/$d" ] && mv "$W/$d" "$TRASH/$d.$(date +%s%N)"; done
mkdir -p "$W/annot" "$W/cache" "$W/fx" "$W/root/.reverseme" "$W/out"
python3 -I "$ROOT/tests/xex/make_fixture.py" "$W/fx" || { echo "fixture generation failed"; exit 2; }
export REVERSEME_ROOT="$W/root" REVERSEME_ANNOT_DIR="$W/annot" REVERSEME_CACHE_DIR="$W/cache" REVERSEME_DLL_ROOTS="$W/fx" \
       REVERSEME_NO_PREFETCH=1 REVERSEME_QUIET_NAMES=1
unset REVERSEME_PROFILE REVERSEME_SIGDIR
FX="$W/fx"; O="$W/out"
sha() { sha256sum "$1" | cut -d' ' -f1; }
q() { "$B" "$@" 2>"$W/err.txt"; }

# ---- 1. crypto known answers ---------------------------------------------------------------
st="$(q xex selftest)"; rc=$?
eq "xex selftest exit" "$rc" "0"
has "AES-128 FIPS-197 vector" "$st" "AES-128 encrypt (FIPS-197)"
has "selftest passed" "$st" "selftest passed"

# ---- 2. containers -------------------------------------------------------------------------
want_flat="$(sha "$FX/fixture.flat.pe")"
for v in plain enc basic basic_plain lzx; do
  out="$(q xex extract "$FX/$v.xex" --out "$O/$v.pe")"; rc=$?
  eq "extract $v exit" "$rc" "0"
  if [ "$v" = lzx ]; then exp="$(python3 -I -c "
import importlib.util,sys
sp=importlib.util.spec_from_file_location('m','$ROOT/tests/xex/make_fixture.py'); m=importlib.util.module_from_spec(sp); sp.loader.exec_module(m)
import hashlib; print(hashlib.sha256(m.flat(open('$FX/lzx_big.pe','rb').read())).hexdigest())")"
  else exp="$want_flat"; fi
  eq "extract $v is byte-exact" "$(sha "$O/$v.pe")" "$exp"
done
has "extract reports machine" "$out" "PowerPC big-endian code"
q xex extract "$FX/plain.xex" --raw --out "$O/raw.pe" >/dev/null
eq "extract --raw keeps the memory image" "$(sha "$O/raw.pe")" "$(sha "$FX/fixture.pe")"
j="$(q xex extract "$FX/enc.xex" --out "$O/e.pe" --json)"
has "extract json key" "$j" '"key":"devkit"'
has "extract json flat" "$j" '"flat":true'
j="$(q xex extract "$FX/plain.xex" --out "$O/p.pe" --json)"; has "unencrypted container: key none" "$j" '"key":"none"'

i="$(q xex info "$FX/basic.xex")"
has "info: title module" "$i" "[title]"
has "info: original name" "$i" "original name   fixture.exe"
has "info: base and entry" "$i" "entry point     0x82001000  (rva 0x00001000)"
has "info: image size" "$i" "image size      0x00008000 (32768)"
has "info: format" "$i" "encryption 1=normal (AES-128-CBC)  compression 1=basic  (2 blocks)"
has "info: execution info" "$i" "title id BAADD00D  media id 11223344"
has "info: tls" "$i" "tls info        slots 64"
has "info: resources" "$i" "res1     0x82002040 size 0x0000000C"
has "info: static lib" "$i" "XAPILIB  2.0.9328.13  approval 64"
has "info: import libs" "$i" "xam.xex        v2.0.36.144 (min 0.7.53504.0)  2 import slots"
has "info: exports" "$i" "exports         table present (3 ordinals from 7, 2 bound)"
has "info: image check" "$i" "valid PE (machine 0x01F2, 32768 bytes, key: devkit)"
has "info lzx format" "$(q xex info "$FX/lzx.xex")" "compression 2=normal (LZX)"
ij="$(q xex info "$FX/basic.xex" --json)"
has "info json: static libs" "$ij" '"static_libraries":[{"name":"XAPILIB","version":"2.0.9328.13","approval":64},{"name":"LIBCPMT"'
has "info json: title id" "$ij" '"title_id":3131953165'
has "info --no-image" "$(q xex info "$FX/basic.xex" --no-image)" "not extracted (--no-image)"

im="$(q xex imports "$FX/basic.xex")"
has "imports: library header" "$im" "xam.xex  v2.0.36.144  (2 slots)"
has "imports: variable ordinal from the image" "$im" "0x82002000  rva 0x00002000  variable ordinal 291"
has "imports: function thunk" "$im" "0x82002010  rva 0x00002010  function ordinal 291"
has "imports: second library" "$im" "0x82002004  rva 0x00002004  variable ordinal 66"
has "imports json" "$(q xex imports "$FX/basic.xex" --json)" '{"lib":"xboxkrnl.exe","addr":2181046276,"rva":8196,"type":0,"ordinal":66}'
imm="$(q xex imports "$FX/basic.xex" --map "$FX/fixture.map")"
has "imports --map: slot named" "$imm" "0x82002000  rva 0x00002000  variable ordinal 291  XamFake"
has "imports --map: coverage" "$imm" "1 of 3 import slots named by"
has "imports --map json" "$(q xex imports "$FX/basic.xex" --map "$FX/fixture.map" --json)" '"ordinal":291,"name":"XamFake"'
ex="$(q xex exports "$FX/basic.xex")"
has "exports: bound ordinal 7" "$ex" "ordinal 7     0x82001000"
has "exports: bound ordinal 9" "$ex" "ordinal 9     0x82001020"
hasnt "exports: unbound ordinal skipped" "$ex" "ordinal 8 "

# ---- 3. refusals ---------------------------------------------------------------------------
out="$(q xex extract "$FX/badkey.xex" --out "$O/bad.pe")"; rc=$?
eq "undocumented container key: exit" "$rc" "2"
has "undocumented container key: message" "$(cat "$W/err.txt")" "did not decrypt to a valid PE with the documented container keys"
[ -e "$O/bad.pe" ] && fail "no output file for a refused image" || ok "no output file for a refused image"
head -c 5000 "$FX/basic.xex" > "$O/trunc.xex"
q xex extract "$O/trunc.xex" --out "$O/trunc.pe" >/dev/null; rc=$?; eq "truncated container: extract refused (exit)" "$rc" "2"
has "truncated container: reason" "$(cat "$W/err.txt")" "payload truncated"
has "truncated container: info still reads the headers" "$(q xex info "$O/trunc.xex")" "not extractable: payload truncated"
printf 'MZ not an xex' > "$O/notxex.xex"
q xex info "$O/notxex.xex" >/dev/null; rc=$?; eq "not an XEX: exit" "$rc" "2"
has "not an XEX: message" "$(cat "$W/err.txt")" "bad magic"

# ---- 4. transparent use --------------------------------------------------------------------
sec="$(q sections basic.xex)"
has "sections by module name" "$sec" ".text     0x1000     0x100      0x200      0x1000"
has "sections: flat layout" "$sec" ".pdata    0x3000"
eq "sections by path" "$(q sections "$FX/basic.xex" | sed -n 3,6p | md5sum)" "$(q sections basic.xex | sed -n 3,6p | md5sum)"
cp "$FX/enc.xex" "$O/elsewhere.xex"
has "sections via --dll X.xex" "$(q sections elsewhere.xex --dll "$O/elsewhere.xex")" "image base 0x82000000"
nc="$(ls "$W/cache"/*.xexpe 2>/dev/null | wc -l)"
eq "cache: one entry per distinct xex content" "$nc" "2"   # basic.xex (by name and by path) and enc.xex (copied)
fu="$(q funcs basic.xex)"
has "funcs: 3 pdata functions" "$fu" "3 function(s)"
has "funcs: PPC .pdata entry size (func length x 4)" "$fu" "0x82001020  sub_82001020"
has "funcs: sizes 8/16/4" "$(printf '%s' "$fu" | tr -s ' ' | tr '\n' '|')" "basic.xex+0x1020 16 b"
has "strings" "$(q strings basic.xex)" '"hello_xex"'
has "readstatic" "$(q readstatic basic.xex 0x82002040 9)" "68 65 6C 6C 6F 5F 78 65  78"
t0="$(stat -c %Y "$W/cache"/*.xexpe | sort -n | tail -1)"; q sections basic.xex >/dev/null
eq "cache reuse: no rewrite" "$(stat -c %Y "$W/cache"/*.xexpe | sort -n | tail -1)" "$t0"
has "cache index" "$(cat "$W/cache/xexmap.tsv")" "basic.xex"
# a changed file at the same path is a new content address
cp "$FX/basic_plain.xex" "$O/chg.xex"; q sections "$O/chg.xex" >/dev/null; n1="$(ls "$W/cache"/*.xexpe | wc -l)"
cp "$FX/lzx.xex" "$O/chg.xex"; touch -d '2031-01-01' "$O/chg.xex"; q sections "$O/chg.xex" >/dev/null; n2="$(ls "$W/cache"/*.xexpe | wc -l)"
[ "$n2" -gt "$n1" ] && ok "changed file: re-extracted under a new content address ($n1 -> $n2)" || fail "changed file reused the old cache entry"
rc=0; q db basic.xex >/dev/null || rc=$?; eq "db on a .xex" "$rc" "0"
eq "sql on a .xex: function count" "$(q sql basic.xex -q --csv --raw 'SELECT count(*) FROM functions' | tail -1)" "3"
eq "sql: image base" "$(q sql basic.xex -q --csv --raw "SELECT value FROM meta WHERE key='image_base'" | tail -1)" "0x82000000"

# ---- 5. link-map importer ------------------------------------------------------------------
M="$FX/fixture.map"
p="$(q names import-map basic.xex "$M")"; rc=$?
eq "import-map proposals: exit" "$rc" "0"
has "report: header" "$p" "module fixture, timestamp 4E000000, preferred load address 0x82000000, 8 public(s) + 2 static(s), 2 section(s)"
has "report: trailing junk ignored" "$p" "ignored 304 byte(s) of binary data after the symbol listing"
has "report: usable symbols" "$p" "usable 7 of 10: 5 function(s), 1 import slot(s), 1 data symbol(s)"
has "report: skipped" "$p" "skipped: 1 EH/unwind labels, 1 string-literal pool symbols, 1 absolute/linker-defined, 0 outside the image, 0 duplicate rva"
has "report: pdata match" "$p" "functions: 5 in code, 3 start exactly on a .pdata function start, 2 have no .pdata entry"
has "report: unmatched" "$p" "2 function symbol(s) with no matching .pdata function start"
has "report: per section" "$p" "per section: .rdata 2, .text 5"
has "proposals only" "$p" "proposals only: 7 record(s) would be written (by=map)"
[ -s "$W/annot/00e2ea9df2584dd2.jsonl" ] && fail "proposals wrote to the store" || ok "proposals wrote nothing"
nm="$(q funcs basic.xex)"; has "names unchanged before --apply" "$nm" "sub_82001000"
a="$(q names import-map basic.xex "$M" --apply)"
has "apply: wrote 7" "$a" "wrote 7 record(s) (by=map)"
has "apply: sidecar" "$a" "wrote 7 map symbol(s)"
fu="$(q funcs basic.xex)"
has "apply: 5 functions named (incl. 2 without .pdata)" "$fu" "5 function(s)"
has "named from the map" "$fu" "first_fn"
has "map-only function sized from the symbol list" "$(printf '%s' "$fu" | tr -s ' ')" "static_fn basic.xex+0x1040 64 b"
has "pdata size wins over the symbol distance" "$(printf '%s' "$fu" | tr -s ' ')" "first_fn basic.xex+0x1000 8 b"
st="$(q names basic.xex stats)"; has "stats: by map" "$st" "by map"
fh="$(q func basic.xex 0x82001020 2>/dev/null)"
has "func header: object file" "$fh" "// from core:unit_b.obj"
rs="$(q names basic.xex resolve 0x82001020)"; has "resolve" "$rs" "second_fn"
rec="$(cat "$W/annot/00e2ea9df2584dd2.jsonl")"
has "record keeps the decorated name (signature hint)" "$rec" "decorated: ?second_fn@@YAHPAXH@Z"
has "record keeps obj" "$rec" "obj: core:unit_b.obj"
has "import slot recorded" "$rec" "__imp_XamFake"
# existing real names win
q label basic.xex 0x82001000 my_real_name >/dev/null 2>&1
q names import-map basic.xex "$M" --apply >/dev/null
has "a real name is kept over the map" "$(q funcs basic.xex)" "my_real_name"
hasnt "map did not replace it" "$(q funcs basic.xex)" " first_fn "
# SQL
sq="$(q sql basic.xex -q --csv --raw "SELECT rva, name, demangled, flags, obj, lib, size FROM map_symbols ORDER BY rva")"
has "map_symbols row" "$sq" '4128,?second_fn@@YAHPAXH@Z,second_fn,f,unit_b.obj,core,16'
eq "map_symbols rows" "$(printf '%s\n' "$sq" | grep -c ,)" "8"   # header + 7
eq "map_symbols per object" "$(q sql basic.xex -q --csv --raw "SELECT obj||'='||count(*) FROM map_symbols WHERE flags LIKE '%f%' GROUP BY obj ORDER BY obj" | tail -n +2 | tr '\n' ' ')" "unit_a.obj=2 unit_b.obj=2 unit_c.obj=1 "
# db --map FILE builds the table without an apply
q db plain.xex --map "$M" >/dev/null 2>&1; eq "db --map exit" "$?" "0"
eq "db --map rows" "$(q sql plain.xex -q --csv --raw 'SELECT count(*) FROM map_symbols' | tail -1)" "7"
# wrong build: a map whose base differs is refused
sed 's/Preferred load address is 82000000/Preferred load address is 82100000/' "$M" > "$O/other.map"
q names import-map basic.xex "$O/other.map" >/dev/null; eq "map of another base: exit" "$?" "5"
# a map that lands functions on other addresses is refused (layout check)
python3 -I - "$M" "$O/shifted.map" <<'PY'
import sys,re
t=open(sys.argv[1],'rb').read().decode('latin1')
t=re.sub(r'(\s)(82001[0-9a-f]{3})(\s+f)',lambda m:m.group(1)+("%08x"%(int(m.group(2),16)+0x10))+m.group(3),t)
open(sys.argv[2],'wb').write(t.encode('latin1'))
PY
q names import-map basic.xex "$O/shifted.map" >/dev/null; eq "map of another layout: exit" "$?" "5"
has "layout refusal message" "$(cat "$W/err.txt")" "belongs to a DIFFERENT build"
# plain x64 map layout (16-digit Rva+Base) parses
cat > "$O/x64.map" <<'MAP'
 sample

 Timestamp is 5d000000 (Mon Jan  1 00:00:00 2019)

 Preferred load address is 0000000140000000

 Start         Length     Name                   Class
 0001:00000000 00000100H .text$mn                CODE

  Address         Publics by Value              Rva+Base               Lib:Object

 0001:00000000       ?x_fn@@YAXXZ               0000000140001000 f   x.obj
 0001:00000040       ?y_fn@@YAHH@Z              0000000140001040 f i foo.lib:y.obj

 entry point at        0001:00000000
MAP
mp="$("$B" names import-map basic.xex "$O/x64.map" 2>&1)"
has "x64 map: refused for the wrong base" "$mp" "preferred load address 0x140000000 is not this image's base"
mp="$("$B" names import-map basic.xex "$O/x64.map" --force 2>&1)"
has "x64 map (16-digit Rva+Base, f / i flags, lib:obj): parsed" "$mp" "usable 2 of 2: 2 function(s), 0 import slot(s), 0 data symbol(s)"

# ---- 6. real builds, when present ------------------------------------------------------------
R="${RM_XEX_REAL_DIR:-$HOME/.cache/reverseme-ppc/beta}"
ran=0
for x in "$R"/*.xex; do
  [ -f "$x" ] || continue
  head -c 4 "$x" | grep -q XEX2 || continue
  ran=$((ran + 1)); n="$(basename "$x" .xex)"
  out="$(q xex extract "$x" --out "$O/real_$n.pe" --json)"; rc=$?
  eq "real $n: extract exit" "$rc" "0"
  has "real $n: PowerPC image" "$out" '"machine":498'
  mach="$(python3 -I -c "
import struct;d=open('$O/real_$n.pe','rb').read(0x400);e=struct.unpack('<I',d[0x3c:0x40])[0];print(d[:2].decode(),d[e:e+4]==b'PE\0\0',hex(struct.unpack('<H',d[e+4:e+6])[0]))")"
  eq "real $n: MZ/PE, machine 0x1f2" "$mach" "MZ True 0x1f2"
  ij="$(q xex info "$x" --json)"
  has "real $n: image check" "$ij" '"valid":true'
  m="${x%.xex}.map"
  if [ -f "$m" ]; then
    mod="$(basename "$x")"
    p="$(q names import-map "$mod" "$m" --dll "$x" 2>&1)"; rc=$?
    # a map belongs to its image only when both carry the same link time stamp; the loader must refuse the others
    mts="$(sed -n 's/.*Timestamp is \([0-9a-f]*\).*/\1/p' "$m" | head -1 | tr 'a-f' 'A-F')"
    its="$(printf '%s' "$ij" | sed -n 's/.*"timestamp":\([0-9]*\).*/\1/p' | head -1)"; its="$(printf '%X' "${its:-0}")"
    if [ "$mts" = "$its" ]; then
      eq "real $n: import-map proposals exit (map and image share time stamp $its)" "$rc" "0"
      has "real $n: function table coverage" "$p" "function table:"
      cnt="$(printf '%s' "$p" | sed -n 's/.*function table: \([0-9]*\) of \([0-9]*\) entries.*/\1 \2/p')"
      set -- $cnt
      [ -n "${1:-}" ] && [ "${1:-0}" -ge $(( ${2:-1} * 90 / 100 )) ] && ok "real $n: $1 of $2 function-table entries are named by the map" || fail "real $n: map/function-table fit too low ($cnt)"
    else
      eq "real $n: a map from another link ($mts vs $its) is refused" "$rc" "5"
    fi
  fi
done
[ "$ran" = 0 ] && echo "skip  real builds: none in $R"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" = 0 ]
