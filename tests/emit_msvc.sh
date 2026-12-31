#!/usr/bin/env bash
# tests/emit_msvc.sh [path/to/reverseme] [workdir]
# `emit --target msvc` and manifest.jsonl (docs/EMIT.md "MSVC target") on ~40 haloreach.dll functions,
# in a fresh store:
#   1. manifest fields of known functions (stack probe, callee_regs, tail jump, opt, left out),
#      checked against the disassembly once by hand (see the comments)
#   2. the MSVC tree compiles with plain cl as C++ (/TP) and as C11 (/TC /std:c11), every file + globals.c
#   3. the same with the user types of tests/usertypes imported (typed pointers: C++ needs the casts)
# Needs haloreach.dll (REVERSEME_HALOREACH, default: the Steam MCC install) and, for 2-3, an MSVC
# wrapper (RM_MSVC_CL, default ~/tools/msvc/cl.sh: cl.exe under wine). The work directory (default:
# a new mktemp dir) is left in place.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="${1:-$ROOT/build/reverseme}"
W="${2:-$(mktemp -d "${TMPDIR:-/tmp}/rmemitmsvc.XXXXXX")}"
DLL="${REVERSEME_HALOREACH:-/path/to/SteamLibrary/steamapps/common/Halo The Master Chief Collection/haloreach/haloreach.dll}"
CL="${RM_MSVC_CL:-$HOME/tools/msvc/cl.sh}"
[ -f "$DLL" ] || { echo "SKIP  haloreach.dll not found (set REVERSEME_HALOREACH)"; exit 0; }
mkdir -p "$W/.reverseme/annotations"
printf 'haloreach.dll\t%s\n' "$DLL" > "$W/.reverseme/dllpaths.txt"
export REVERSEME_ROOT="$W" REVERSEME_QUIET_NAMES=1
unset REVERSEME_ANNOT_DIR
FAIL=0
fail() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
ok()   { printf 'ok    %s\n' "$*"; }

# probe/callee/tail spot functions, an omitted __asm function and a recovered vector temporary, _OWORD stores,
# 64-bit constants, labels closing a block, variadic functions, OpenSSL (/Ot /Gs0 region)
cat > "$W/fns.txt" <<'EOF'
0x7E4500
0x11F240
0x473DC0
0x2E97A0
0x2AAEB0
0x180EF8
0x67A30
0x1000
0xDF6C
0x5A44A0
0x4F4E88
0x1DF50
0x145168
0x145580
0x3800
0x3814
0xFB968
0xFC820
0x390DB0
0xD030
0x11918
0x1381C
0x9F3F8
0x6DD40
0x53B88
0x5092C
0x26DBFC
0x57C130
0x2D49B4
0x2CBD68
0x76A80
0x7E4BB0
0x7CBEC0
0x798BE0
0x1E030
0x647D80
0x84948
0x602AC0
0x9A670
0x789378
0x78957E
0x28BDA8
EOF
D="$W/tree"
"$B" decompile-all haloreach.dll --out "$D" --list "$W/fns.txt" --jobs 8 > "$W/dall.txt" 2>&1 || { tail -5 "$W/dall.txt"; fail "decompile-all"; }
"$B" emit haloreach.dll --out "$D" --target msvc --flags-map "$ROOT/tools/msvc/haloreach_regions.csv" > "$W/emit.txt" 2>&1 \
  && ok "emit --target msvc" || { tail -5 "$W/emit.txt"; fail "emit --target msvc"; }
# link recipe and the data image (docs/EMIT.md "Linking the tree"): files, link.rsp, the data as globals.S, symbolic globals.c
for f in globals.S link.rsp exports.def rm_support.S rm_support.c holes.txt; do [ -s "$D/$f" ] && ok "emit wrote $f" || fail "emit: no $f"; done
{ grep -q '^/DLL$' "$D/link.rsp" && { grep -q '^/ENTRY:sub_' "$D/link.rsp" || grep -q '^/NOENTRY$' "$D/link.rsp"; } && grep -q '^/DEF:exports.def$' "$D/link.rsp" && grep -q '^obj/src/.*\.obj$' "$D/link.rsp" && grep -q '^obj/globals_s.obj$' "$D/link.rsp"; } &&
    ok "link.rsp: /DLL /ENTRY (/NOENTRY: the entry is not in a sampled tree) /DEF and the .obj inputs (msvc)" || fail "link.rsp content"
grep -q '^dll: \$(OUT_DLL)' "$D/Makefile" && grep -q 'MSVC_LINK' "$D/Makefile" && ok "Makefile: dll target (link.exe)" || fail "Makefile dll"
grep -q '^EXPORTS' "$D/exports.def" && ok "exports.def" || fail "exports.def"
if command -v clang > /dev/null; then
    clang -target x86_64-pc-windows-msvc -c "$D/globals.S" -o "$W/globals_s.o" 2> "$W/globals_s.err" && ok "globals.S assembles (clang)" || { head -3 "$W/globals_s.err"; fail "globals.S"; }
fi
grep -q '^	\.quad sub_[0-9A-F]*$' "$D/globals.S" && ok "globals.S: a relocated pointer is .quad <symbol>" || fail "globals.S: no symbolic pointer"
grep -q '= (_QWORD)(&\|(_QWORD)(&' "$D/globals.c" && ok "globals.c: a relocated pointer is (_QWORD)(&symbol)" || echo "note  no symbolic initialiser in this sample's globals.c"
M="$D/manifest.jsonl"
field() { python3 -I -c 'import json,sys
for l in open(sys.argv[1]):
    r = json.loads(l)
    if r["rva"] == sys.argv[2]: print(json.dumps(r.get(sys.argv[3])))' "$M" "$1" "$2"; }
check() { local got; got="$(field "$1" "$2")"; [ "$got" = "$3" ] && ok "$1 $2 = $3" || fail "$1 $2: got $got, want $3"; }

# 1. manifest (checked against the disassembly, haloreach.dll 2026-10-12):
#   0x1807E4500 opens `mov eax, 30h; call __chkstk; sub rsp, rax` (OpenSSL, /Gs0 region)
#   0x18000DF6C opens `mov eax, 1FA00h; call __chkstk; sub rsp, rax` (a big frame, default /Gs)
#   0x18011F240 `mov r11, rcx; ... call 0x180473DC0; ... lea rdi, [r11+2Ch]` (r11 kept across the call)
#   0x1802E97A0 `movss xmm0, [..]; call 0x1802AAEB0; ... divss xmm6, xmm0` (xmm0 kept)
#   0x180180EF8 only sets r8/rdx for a vcall after its direct call: nothing kept
#   0x180067A30 `jmp qword ptr [rax+40h]`; 0x180001000 ends in `jmp 0x180003370`
check 0x7E4500 probe 48
check 0x7E4500 opt '"/Ot /Gs0"'
check 0xDF6C probe 129536
check 0xDF6C opt '"/Os"'
check 0x11F240 callee_regs '["r10", "r11"]'
check 0x2E97A0 callee_regs '["r11", "xmm0"]'
check 0x180EF8 callee_regs '[]'
check 0x67A30 tail '"indirect"'
check 0x1000 tail '"direct"'
check 0x1000 tail_to '"0x180003370"'
check 0x5A44A0 emitted true
check 0x4F4E88 emitted true
# /EHa, /GS, thread-local, per-region language (docs/EMIT.md), checked against the disassembly 2026-10-12:
#   0x1802D49B4 `sub rsp, 38h; mov qword ptr [rsp+20h], -2; mov ecx, 130h; call ...` (the /EHa unwind-state slot)
#   0x1802CBD68 `mov rax, [180AFA010h]; xor rax, rsp; mov [rsp+40h], rax ... call 180787E00h` (the /GS cookie and its check)
#   0x180076A80 `mov r8d, [180C17B18h]; mov rax, gs:[58h]; mov ecx, 10h; mov rax, [rax+8*r8]; mov r8, [rax+rcx]` (TLS offset 0x10)
#   0x1807E4500 is OpenSSL: the c region of tools/msvc/haloreach_regions.csv
check 0x2D49B4 eha true
check 0x2D49B4 gs false
[ "$(field 0x2D49B4 helpers)" != "null" ] && field 0x2D49B4 helpers | grep -q '"0x1802D4A24"' && ok "0x2D49B4 helpers include 0x1802D4A24 (its only caller)" || fail "0x2D49B4 helpers"
check 0x2CBD68 gs true
check 0x2CBD68 eha false
check 0x2CBD68 gs_cookie '"0x180AFA010"'
check 0x2CBD68 gs_check '"0x180787E00"'
check 0x76A80 tls '["rm_tls_C17B18_10"]'
check 0x7E4500 lang '"c"'
check 0x7E4500 region_tag '"openssl-1.1.1c"'
check 0x2CBD68 lang '"c++"'
check 0x2CBD68 region_tag null
grep -q 'extern __declspec(thread) _QWORD rm_tls_C17B18_10;' "$D/externs.h" && ok "externs.h declares the thread-local variable" || fail "rm_tls extern"
grep -q '^/\* /GS (manifest "gs"): the compiler.s cookie load and check call reference __security_cookie (0x180AFA010) and' "$D/externs.h" && ok "externs.h: /GS cookie and check named" || fail "gs externs"
fntext() { awk -v va="$2" '/^\/\* 0x1[0-9A-F]+ / { on = ($2 == va) } on' "$1"/src/*.c; }
# Both scalar arguments to this call arrive through MOVAPS. The callee consumes
# their low floats. Reading a double lane or converting the integer bits loses them.
lane_call=$(fntext "$D" 0x18028BDA8 | grep 'sub_18028BF50(')
if [ -n "$lane_call" ] && [[ "$lane_call" != *"_mm_cvtsd_f64("* ]] && [[ "$lane_call" != *", COERCE_UNSIGNED_INT("* ]]; then
    ok "scalar XMM call arguments retain their low float lanes"
else
    fail "0x28BDA8 float arguments: $lane_call"
fi
{ fntext "$D" 0x180076A80 | grep -q 'rm_tls_C17B18_10 + 0x50' && ! fntext "$D" 0x180076A80 | grep -q 'readgsqword'; } && ok "src: 0x76A80 reads the thread-local as a variable" || fail "tls text"
grep -q '^/\* /GS: stack cookie 0x180AFA010 checked by 0x180787E00 (manifest "gs"); the C has a buffer local' "$D"/src/*.c && ok "src: /GS comment (buffer local)" || fail "gs comment"
grep -q '^/\* /EHa: opens with' "$D"/src/*.c && ok "src: /EHa comment" || fail "eha comment"
grep -q '^obj/src/[a-z0-9_]*.obj: FILE_FLAGS = .*/EHs' "$D/Makefile" && ok "Makefile: /EHs (what the EH tables say) for files with such functions" || fail "Makefile /EHs"
grep -q '^obj/src/a_bitstr.obj: FILE_LANG = \$(MSVC_LANG_C)$' "$D/Makefile" && grep -q '^obj/src/a_bitstr.obj: FILE_TAG = openssl-1.1.1c$' "$D/Makefile" && ok "Makefile: c region (FILE_LANG, FILE_TAG)" || fail "Makefile lang/tag"
grep -q '"callee_sites":\[\["0x18011F250","0x180473DC0","r11"\]' "$M" && ok "0x11F240 call site 0x18011F250 keeps r11" || fail "0x11F240 call site"
grep -q 'stack probe: `mov eax, 0x30; call __chkstk; sub rsp, rax`' "$D"/src/*.c && ok "probe comment in the source" || fail "probe comment"
grep -q '^obj/src/a_bitstr.obj: FILE_FLAGS = /Ot /Gs0$' "$D/Makefile" && ok "Makefile: per-file region flags" || fail "Makefile flags"
# annotations (docs/EMIT.md "Annotations in the msvc sources") and the deliberate-prototype fields
grep -q '^/\* RM:probe 0x30 \*/$' "$D"/src/*.c && grep -q '^RM_PROBE(0x30)$' "$D"/src/*.c && ok "src: RM:probe comment + RM_PROBE macro line" || fail "RM:probe"
grep -q '^/\* RM:eha \*/$' "$D"/src/*.c && grep -q '^RM_EHA$' "$D"/src/*.c && ok "src: RM:eha comment + RM_EHA" || fail "RM:eha"
grep -q '^/\* RM:gs 0x180AFA010 0x180787E00 \*/$' "$D"/src/*.c && grep -q '^RM_GS(0x180AFA010, 0x180787E00)$' "$D"/src/*.c && ok "src: RM:gs comment + RM_GS" || fail "RM:gs"
grep -q '#define RM_PROBE(n)' "$D/prelude.h" && ok "prelude.h defines the RM_PROBE / RM_EHA / RM_GS macros" || fail "RM_PROBE macro"
check 0x1000 ret_void true
check 0x7E4500 ret_void false
python3 -I - "$M" <<'PY' && ok "manifest: ret_void_reason on every void function, params_narrowed entries well-formed" || fail "manifest deliberate-change fields"
import json, sys
n = 0
for l in open(sys.argv[1]):
    r = json.loads(l)
    if r.get("ret_void") is True: assert r["ret_void_reason"] in ("unread_by_callers", "no_result_written"), r["rva"]; n += 1
    if "ret_narrowed" in r: assert r["ret_narrowed"] == "int" and r["ret_narrowed_reason"] == "eax_only_callers", r["rva"]
    for p in r.get("params_narrowed", []): assert p["reason"] == "body_reads_low_bits" and 0 < p["width"] < 8, r["rva"]
assert n > 0
PY

# 2-3. compile with MSVC, C++ and C11, every file and globals.c (make, the tree's own Makefile)
build() {   # <tree> <label>
    local lang
    for lang in "/TP" "/TC /std:c11"; do
        if make -C "$1" -k -j8 MSVC_CL="$CL" MSVC_LANG="$lang" > "$1/make.log" 2>&1; then ok "$2: cl $lang builds every file"
        else grep -E 'error C[0-9]+' "$1/make.log" | head -5; fail "$2: cl $lang"; fi
        if [ "$lang" = "/TP" ] && command -v llvm-nm > /dev/null; then   # every definition keeps its C name
            local mangled; mangled="$(for o in "$1"/obj/src/*.obj; do llvm-nm --defined-only "$o" 2>/dev/null; done | awk '$2 == "T" && $3 ~ /^\?/ && $3 !~ /__rm_vp/' | wc -l)"   # __RM_PTR's conversion operators are template instances, not definitions"
            [ "$mangled" = 0 ] && ok "$2: no C++-mangled definitions" || fail "$2: $mangled C++-mangled definitions (a definition differs from its prototype)"
        fi
        mv "$1/obj" "$1/obj.$(echo "$lang" | tr -dc 'A-Za-z0-9')" 2>/dev/null
    done
}
if [ -x "$CL" ] || command -v "$CL" > /dev/null 2>&1; then
    build "$D" "no types"
    T="$ROOT/tests/usertypes"
    "$B" types haloreach.dll import "$T/haloreach_types.h" > /dev/null 2>&1 && "$B" types haloreach.dll apply "$T/apply.json" > /dev/null 2>&1 &&
        "$B" types haloreach.dll set-tls-block 0xC17B18 "struct s_tls *" > /dev/null 2>&1 || fail "user types import"
    D2="$W/tree_user"
    "$B" decompile-all haloreach.dll --out "$D2" --list "$W/fns.txt" --jobs 8 > /dev/null 2>&1 &&
        "$B" emit haloreach.dll --out "$D2" --target msvc > /dev/null 2>&1 || fail "user types: decompile-all / emit"
    grep -q 'struct s_tls' "$D2/types.h" 2>/dev/null && ok "user types in types.h" || fail "user types missing from types.h"
    # the user TLS rule: the block is a struct variable, `RM_TLS(idx)->f` is `rm_tls_<cell>.f`
    grep -q '^extern __declspec(thread) s_tls rm_tls_C17B18;' "$D2/externs.h" && ok "user TLS rule: struct variable declared" || fail "user TLS rule: extern"
    fntext "$D2" 0x18005092C | grep -q 'rm_tls_C17B18\.players' && ! fntext "$D2" 0x18005092C | grep -q 'RM_TLS(' && ok "user TLS rule: tls->players printed as rm_tls_C17B18.players" || fail "user TLS rule: text"
    build "$D2" "user types"
else
    echo "SKIP  MSVC compile: no cl wrapper at $CL (set RM_MSVC_CL)"
fi

# 4. (RM_TEST_TYPES=1: extracts the type facts of the whole module, minutes) --types text names the TLS block
#    `*(t_tls **)(gs + idx * 8)`: one struct variable, rm_tls_<cell>; --tls-index-global names the index
if [ -n "${RM_TEST_TYPES:-}" ] && { [ -x "$CL" ] || command -v "$CL" > /dev/null 2>&1; }; then
    W3="$W/typed_root"; mkdir -p "$W3/.reverseme/annotations"; cp "$W/.reverseme/dllpaths.txt" "$W3/.reverseme/"
    D3="$W/tree_typed"
    ( export REVERSEME_ROOT="$W3"
      "$B" decompile-all haloreach.dll --types --out "$D3" --list "$W/fns.txt" --jobs 8 > /dev/null 2>&1 &&
          "$B" emit haloreach.dll --types --out "$D3" --target msvc --tls-index-global 0xC17B18 > "$W/emit3.txt" 2>&1 ) || fail "typed: decompile-all / emit"
    grep -q '^extern __declspec(thread) t_tls rm_tls_C17B18;' "$D3/externs.h" && ok "typed: the TLS block is the struct variable rm_tls_C17B18" || fail "typed: TLS struct variable"
    grep -q '(&rm_tls_C17B18)' "$D3"/src/*.c && ok "typed: *(t_tls **)(gs + idx * 8) became (&rm_tls_C17B18)" || fail "typed: TLS text"
    ! grep -q '(t_tls \*\*)(__readgsqword(0x58) + (unsigned __int64)dword_180C17B18' "$D3"/src/*.c && ok "typed: no typed block read is left" || fail "typed: typed block read left"
    build "$D3" "typed"
else
    echo "SKIP  typed TLS block (RM_TEST_TYPES=1 to run: extracts the type facts)"
fi

# 5. a user's names for the compiler's own helpers do not make them original machine code (--bytes none keeps none)
W5="$W/named_root"; mkdir -p "$W5/.reverseme/annotations"; cp "$W/.reverseme/dllpaths.txt" "$W5/.reverseme/"
printf '0x787E00\n0x787F54\n0x788210\n0x788EA4\n0x788EAC\n' > "$W5/fns.txt"
( export REVERSEME_ROOT="$W5"
  "$B" label haloreach.dll 0x787E00 __security_check_cookie; "$B" label haloreach.dll 0x788EAC __scrt_fastfail
  "$B" label haloreach.dll 0x788210 __scrt_initialize_thread_safe_statics; "$B" label haloreach.dll 0x787F54 __scrt_dllmain_uninitialize_c
  "$B" decompile-all haloreach.dll --out "$W5/tree" --list "$W5/fns.txt" --jobs 4
  "$B" emit haloreach.dll --out "$W5/tree" --target msvc --bytes none ) > "$W5/log.txt" 2>&1
[ "$(grep -hc '__s' "$W5"/.reverseme/annotations/*.jsonl)" = 4 ] && ok "names: four helpers named" || fail "names: not stored: $(head -c 300 "$W5/log.txt")"
python3 -I -c 'import json,sys; b=json.load(open(sys.argv[1]))["blobs"]; b=[x for x in b if any(w.startswith("primitive:") for w in x["why"])]; print(*[(x["va"],x["why"]) for x in b]); sys.exit(bool(b))' "$W5/tree/bytes.json" > "$W5/kept.txt" \
    && ok "names: none of them is original machine code" || fail "names: kept as machine code: $(head -c 300 "$W5/kept.txt")"

echo "emit_msvc: $FAIL failure(s)  (work dir $W)"
[ "$FAIL" -eq 0 ]
