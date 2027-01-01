#!/usr/bin/env bash
#
# build.sh — Linux build for the ReverseMe reverse-engineering CLI.
#
# Compiles the in-scope translation units and links the executable to
#   build/reverseme
#
# Injector.cpp is Windows-only and is intentionally NOT built.
#
# NOTE: this script is expected to FAIL to fully build until the source
# porters (Phase 2/3) finish the Windows->Linux port. It is correct so that
# those phases can iterate against it. Per-TU PASS/FAIL is printed, plus a
# final link status.
#
# -include vs per-file includes: we deliberately do NOT force-include
# platform_compat.h on the command line. Each source/header pulls in whatever
# compat header it needs itself (per-file includes), which keeps the Windows
# build unaffected and makes each TU's dependencies explicit. The only thing
# we inject globally is -DRM_LINUX, which rm_config.h keys its feature flags
# off of.
set -e

# --- paths -------------------------------------------------------------------
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$ROOT/src"
BUILD="${RM_BUILD_DIR:-$ROOT/build}"
OBJ="$BUILD/obj"

# RM_TARGET=linux (default) | windows. windows = clang-cl + lld-link against an
# MSVC 14.29 + Windows SDK tree (RM_MSVC_DIR, default ~/tools/msvc; see
# docs/RELEASING.md), static CRT (/MT), output build/reverseme.exe.
# RM_RELEASE=1: redistributable build -- static libstdc++/libgcc (Linux), no
# debug info, stripped, and source paths remapped so no local path is embedded.
RM_TARGET="${RM_TARGET:-linux}"
RM_RELEASE="${RM_RELEASE:-}"

# capstone: RM_CAPSTONE_DIR (a dir with include/ + libcapstone.a or capstone.lib),
# else vendor/capstone in this checkout, else the main checkout's vendor/capstone
# when this is a git worktree (capstone is built once there and not versioned).
if [ -n "$RM_CAPSTONE_DIR" ]; then
  VENDOR_CS="$RM_CAPSTONE_DIR"
else
  VENDOR_CS="$ROOT/vendor/capstone"
  if [ ! -f "$VENDOR_CS/cs.c" ] && [ ! -f "$VENDOR_CS/libcapstone.a" ] && [ "$RM_TARGET" = linux ]; then
    COMMON="$(git -C "$ROOT" rev-parse --path-format=absolute --git-common-dir 2>/dev/null || true)"
    [ -n "$COMMON" ] && VENDOR_CS="$(dirname "$COMMON")/vendor/capstone"
  fi
  # a fresh clone has neither: fetch the pinned source
  if [ ! -f "$VENDOR_CS/cs.c" ] && [ ! -f "$VENDOR_CS/libcapstone.a" ]; then
    VENDOR_CS="$ROOT/vendor/capstone"
    bash "$ROOT/tools/get-capstone.sh" "$VENDOR_CS"
  fi
fi

# Local checkouts may have an x86-only archive. Use the release decoder set
# in a separate build directory, leaving explicit overrides and vendor files alone.
if [ -z "$RM_CAPSTONE_DIR" ] && [ -f "$VENDOR_CS/cs.c" ]; then
  CS_OUT="$BUILD/capstone-$RM_TARGET"
  CS_LIB="$CS_OUT/libcapstone.a"
  [ "$RM_TARGET" = windows ] && CS_LIB="$CS_OUT/capstone.lib"
  if [ ! -f "$CS_LIB" ] || [ "$ROOT/tools/build-capstone.sh" -nt "$CS_LIB" ] ||
     [ "$VENDOR_CS/cs.c" -nt "$CS_LIB" ] || [ -n "$RM_FULL" ]; then
    bash "$ROOT/tools/build-capstone.sh" "$VENDOR_CS" "$CS_OUT" "$RM_TARGET"
  fi
  VENDOR_CS="$CS_OUT"
fi

# --- version (baked into `reverseme --version`) ----------------------------------
RM_VERSION="$(tr -d ' \n\r' < "$ROOT/VERSION" 2>/dev/null || echo 0.0.0)"
# RM_GIT / RM_DATE may be preset (tools/package.sh does, for builds inside a container without git)
if [ -z "$RM_GIT" ]; then
  RM_GIT="$(git -C "$ROOT" rev-parse --short=10 HEAD 2>/dev/null || echo unknown)"
  if [ -n "$(git -C "$ROOT" status --porcelain --untracked-files=no 2>/dev/null)" ]; then RM_GIT="$RM_GIT-dirty"; fi
fi
[ -n "$RM_DATE" ] || RM_DATE="$(git -C "$ROOT" log -1 --format=%cd --date=format:%Y-%m-%d 2>/dev/null || date -u +%Y-%m-%d)"
mkdir -p "$BUILD/gen"
VER_H="$BUILD/gen/rm_version.h"
VER_NEW="$(printf '#pragma once\n#define RM_VERSION_STR "%s"\n#define RM_GIT_STR "%s"\n#define RM_DATE_STR "%s"\n#define RM_TARGET_STR "%s"\n' "$RM_VERSION" "$RM_GIT" "$RM_DATE" "$RM_TARGET")"
if [ ! -f "$VER_H" ] || [ "$(cat "$VER_H")" != "$VER_NEW" ]; then printf '%s\n' "$VER_NEW" > "$VER_H"; fi

# dc renderer stamp: a content hash of every src/dc source, folded into the decompile TEXT cache key
# (dc/Bridge.cpp EmitterBuildStamp) so ANY change to a dc TU invalidates cached pseudo-C -- not just a
# change to Bridge.cpp, which __DATE__/__TIME__ alone would require (the old trap: edit EmitExpr.cpp,
# rebuild, and `func` kept serving stale text). Content-based, so a no-op rebuild keeps the cache warm.
DC_STAMP_H="$BUILD/gen/rm_dc_stamp.h"
# The saved analysis of a binary (<sha16>.dcsum, .behave) is tied to it too, so the hash also covers what dc's analysis reads from
# outside src/dc: the function model, the PE reader and the type database.
DC_HASH="$( { for f in "$SRC"/dc/*.cpp "$SRC"/dc/*.h "$SRC"/NativeAnalyze.h "$SRC"/PeEditor.h "$SRC"/ReAnalysis.h "$SRC"/types/*.cpp "$SRC"/types/*.h; do cat "$f"; done; } | sha256sum | cut -c1-16)"
DC_STAMP_NEW="$(printf '#pragma once\n#define RM_DC_STAMP "%s"\n' "$DC_HASH")"
if [ ! -f "$DC_STAMP_H" ] || [ "$(cat "$DC_STAMP_H")" != "$DC_STAMP_NEW" ]; then printf '%s\n' "$DC_STAMP_NEW" > "$DC_STAMP_H"; fi

# --- generated help data (src/help/, `reverseme help --selfcheck`) -----------------
# rm_help_gen.h: every verb spelling the dispatcher accepts (from RunCli in src/Cli.cpp and
# main.cpp) and every environment variable the code reads, so the help registry is checked
# against the code itself. rm_docs.h: docs/release/*.md compiled in for `reverseme docs`.
# Both are rewritten only when their content changes (no needless rebuilds).
write_if_changed() {   # write_if_changed <file> <content>
  if [ ! -f "$1" ] || [ "$(cat "$1")" != "$2" ]; then printf '%s\n' "$2" > "$1"; fi
}
HELP_GEN_H="$BUILD/gen/rm_help_gen.h"
HELP_VERBS="$( { awk '/^int RunCli\(/{on=1} on' "$SRC/Cli.cpp" | grep -oE 'cmd == "[^"]+"' | sed -E 's/cmd == "(.*)"/\1/'
                 grep -oE 'strcmp\(argv\[1\], "[^"]+"\)' "$SRC/main.cpp" | sed -E 's/.*"(.*)".*/\1/'; } | LC_ALL=C sort -u )"
HELP_ENV="$(grep -rhE '(getenv|[Ee]nv[A-Za-z]*|dupenv|GetEnvironmentVariable[AW]?)[[:space:]]*\(|const char\* name : \{' "$SRC" --include='*.cpp' --include='*.h' \
             | grep -oE '"[A-Z][A-Z0-9_]{2,}"' | tr -d '"' | LC_ALL=C sort -u)"
HELP_GEN_NEW="$(printf '#pragma once\n// generated by build.sh -- do not edit\nstatic const char* const kDispatchVerbs[] = {\n'
  for v in $HELP_VERBS; do printf '  "%s",\n' "$v"; done
  printf '  nullptr };\nstatic const char* const kEnvReads[] = {\n'
  for v in $HELP_ENV; do printf '  "%s",\n' "$v"; done
  printf '  nullptr };\n')"
write_if_changed "$HELP_GEN_H" "$HELP_GEN_NEW"
DOCS_H="$BUILD/gen/rm_docs.h"
DOCS_NEW="$(printf '#pragma once\n// generated by build.sh from docs/release/*.md -- do not edit\n'
  printf 'struct EmbeddedDoc { const char* name; const char* title; const char* text; };\n'
  printf 'static const EmbeddedDoc kEmbeddedDocs[] = {\n'
  for f in "$ROOT"/docs/release/*.md "$ROOT"/docs/MCP.md "$ROOT"/docs/INSTRUMENT.md; do
    n="$(basename "$f" .md | tr 'A-Z' 'a-z')"
    t="$(head -1 "$f" | sed -e 's/^#* *//' -e 's/\\/\\\\/g' -e 's/"/\\"/g')"
    printf ' { "%s", "%s",\n' "$n" "$t"
    sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/^/  "/' -e 's/$/\\n"/' "$f"
    printf ' },\n'
  done
  printf '};\nstatic const size_t kEmbeddedDocsN = sizeof(kEmbeddedDocs) / sizeof(kEmbeddedDocs[0]);\n')"
write_if_changed "$DOCS_H" "$DOCS_NEW"

# rm_import_scripts.h: tools/import/* (the IDA / Ghidra exporters) compiled in, so `reverseme import-script`
# and `import --from ida|ghidra` work from a release package that has no tools/ directory.
IMPORT_H="$BUILD/gen/rm_import_scripts.h"
IMPORT_NEW="$(printf '#pragma once\n// generated by build.sh from tools/import/* -- do not edit\n'
  printf 'struct EmbeddedScript { const char* name; const char* text; };\n'
  printf 'static const EmbeddedScript kImportScripts[] = {\n'
  for f in "$ROOT"/tools/import/ida_export.py "$ROOT"/tools/import/ghidra_export.java; do
    printf ' { "%s",\n' "$(basename "$f")"
    sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/^/  "/' -e 's/$/\\n"/' "$f"
    printf ' },\n'
  done
  printf '};\nstatic const size_t kImportScriptsN = sizeof(kImportScripts) / sizeof(kImportScripts[0]);\n')"
write_if_changed "$IMPORT_H" "$IMPORT_NEW"

# The C preludes emit writes out, as strings (#embed would do it, but needs clang 19).
PRELUDE_H="$BUILD/gen/rm_preludes.h"
PRELUDE_NEW="$(printf '#pragma once\n// generated by build.sh from src/emit/rm_prelude*.h -- do not edit\n'
  for f in kPrelude:rm_prelude kPreludeSse:rm_prelude_sse kPreludeMsvc:rm_prelude_msvc kPreludeMsvcWrap:rm_prelude_msvc_wrap; do
    printf '[[maybe_unused]] static const char %s[] =\n' "${f%%:*}"
    sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/^/  "/' -e 's/$/\\n"/' "$SRC/emit/${f#*:}.h"
    printf ';\n'
  done)"
write_if_changed "$PRELUDE_H" "$PRELUDE_NEW"

CXX="${CXX:-clang++}"
CC="${CC:-clang}"
# RM_EXTRA_FLAGS: extra compiler+linker flags (word-split), e.g. the release container's
# --gcc-toolchain=/opt/rh/gcc-toolset-14/root/usr
read -r -a EXTRA <<< "${RM_EXTRA_FLAGS:-}"

# --- flags -------------------------------------------------------------------
INCLUDES=(
  "-I$SRC"
  "-I$VENDOR_CS/include"
  "-I$BUILD/gen"
  "-I$ROOT/third_party/sqlite"
  "-I$ROOT/third_party/quickjs"
  "-I$ROOT/third_party/asmjit"
  "-I$ROOT/third_party/asmtk/src"
  "-I$ROOT/third_party/yara/libyara/include"
)
# asmjit / asmtk (third_party, the live server's assembler): the x86 assembler alone
ASMJIT_DEFS=( -DASMJIT_STATIC -DASMJIT_NO_AARCH64 -DASMJIT_NO_COMPILER -DASMJIT_NO_JIT -DASMJIT_NO_UJIT )

# Release: remap every embedded source path (debug info, __FILE__ in asserts).
PREFIX_MAP=()
if [ -n "$RM_RELEASE" ]; then
  PREFIX_MAP=( "-ffile-prefix-map=$ROOT/=" "-ffile-prefix-map=$VENDOR_CS/=capstone/" "-ffile-prefix-map=$BUILD/=build/" )
fi
DBG=(-g)
[ -n "$RM_RELEASE" ] && DBG=(-g0)

CXXFLAGS=(
  -std=c++20 ${RM_OPT:--O2} "${DBG[@]}" -fno-omit-frame-pointer
  "${INCLUDES[@]}" "${PREFIX_MAP[@]}" "${EXTRA[@]}"
  -DRM_LINUX
  -DREVERSEME_HAVE_NATIVE
  "${ASMJIT_DEFS[@]}"
  -Wno-unknown-pragmas -Wno-unused
)

# sha256.c is plain C.
CFLAGS=(
  -std=c11 ${RM_OPT:--O2} "${DBG[@]}" -fno-omit-frame-pointer
  "${INCLUDES[@]}" "${PREFIX_MAP[@]}" "${EXTRA[@]}"
  -DRM_LINUX
  -Wno-unknown-pragmas -Wno-unused
)

# libcapstone.a is static; -lstdc++ links the C++ runtime (we drive the link
# via clang++ so it is pulled automatically too, but keep it explicit per spec).
# <filesystem> needs no extra lib on this toolchain (verified) so -lstdc++fs is
# omitted.
# No -lssl/-lcrypto: `classify` (the one verb that leaves the machine, an HTTPS
# POST to TypeSafe's System One endpoint, src/JevClient.h) loads OpenSSL with
# dlopen on first use (src/SslDyn.h), so the binary has no TLS link dependency
# and every other verb runs on a machine without OpenSSL. The Windows build
# uses WinHTTP instead.
LDFLAGS=(
  "$VENDOR_CS/libcapstone.a"
  -lpthread
  -ldl
  -lstdc++
)
if [ -n "$RM_RELEASE" ]; then
  LDFLAGS=( "$VENDOR_CS/libcapstone.a" -static-libstdc++ -static-libgcc -lpthread -ldl -s )
fi

# --- translation units -------------------------------------------------------
CXX_TUS=(
  "$SRC/main.cpp"
  "$SRC/Cli.cpp"
  "$SRC/LiveLinux.cpp"
  "$SRC/LiveClr.cpp"
  "$SRC/LiveDump.cpp"
  "$SRC/LiveSessionLinux.cpp"
  "$SRC/LiveSessionTest.cpp"
  "$SRC/instr/Target.cpp"
  "$SRC/instr/Target2.cpp"
  "$SRC/instr/Target3.cpp"
  "$SRC/instr/Proto.cpp"
  "$SRC/instr/Format.cpp"
  "$SRC/instr/Js.cpp"
  "$SRC/instr/JsNative.cpp"
  "$SRC/instr/JsNative2.cpp"
  "$SRC/instr/JsRm.cpp"
  "$SRC/instr/Prelude1.cpp"
  "$SRC/instr/Prelude2.cpp"
  "$SRC/instr/Prelude3.cpp"
  "$SRC/instr/Common.cpp"
  "$SRC/instr/Instr.cpp"
  "$SRC/instr/Trace.cpp"
  "$SRC/NativeDecompile.cpp"
  "$SRC/ReAnalysisImpl.cpp"
  "$SRC/Symbols.cpp"
  "$SRC/LibSig.cpp"
  # IR decompiler (src/dc, `--engine dc`)
  "$SRC/dc/Ir.cpp"
  "$SRC/dc/Lift.cpp"
  "$SRC/dc/GoAbi.cpp"
  "$SRC/dc/Dom.cpp"
  "$SRC/dc/Slots.cpp"
  "$SRC/dc/Thread.cpp"
  "$SRC/dc/EhObjects.cpp"
  "$SRC/dc/Detour.cpp"
  "$SRC/dc/TryCatch.cpp"
  "$SRC/dc/Ssa.cpp"
  "$SRC/dc/Simplify.cpp"
  "$SRC/dc/Opt.cpp"
  "$SRC/dc/Calls.cpp"
  "$SRC/dc/ImportProtos.cpp"
  "$SRC/dc/MangledProto.cpp"
  "$SRC/dc/PtrParams.cpp"
  "$SRC/dc/RetUse.cpp"
  "$SRC/dc/Inline.cpp"
  "$SRC/dc/Devirt.cpp"
  "$SRC/dc/ClassHier.cpp"
  "$SRC/cls/Walk.cpp"
  "$SRC/cls/InferRtti.cpp"
  "$SRC/cls/InferVirt.cpp"
  "$SRC/cls/InferDisc.cpp"
  "$SRC/cls/InferScan.cpp"
  "$SRC/cls/InferCtor.cpp"
  "$SRC/cls/InferMeth.cpp"
  "$SRC/cls/InferObj.cpp"
  "$SRC/cls/InferThis.cpp"
  "$SRC/cls/InferRefine.cpp"
  "$SRC/cls/Infer.cpp"
  "$SRC/cls/InferNames.cpp"
  "$SRC/cls/Layout.cpp"
  "$SRC/dc/VtFacts.cpp"
  "$SRC/dc/Cleanup.cpp"
  "$SRC/dc/NarrowExt.cpp"
  "$SRC/dc/OutSsa.cpp"
  "$SRC/dc/ZeroFold.cpp"
  "$SRC/dc/IrPrint.cpp"
  "$SRC/dc/Cfg.cpp"
  "$SRC/dc/SwitchTree.cpp"
  "$SRC/dc/StructAst.cpp"
  "$SRC/dc/StructRefine.cpp"
  "$SRC/dc/EmitVars.cpp"
  "$SRC/dc/EmitSig.cpp"
  "$SRC/dc/EmitExpr.cpp"
  "$SRC/dc/Emit.cpp"
  "$SRC/dc/EmitTypes.cpp"
  "$SRC"/dc/EmitUser*.cpp
  "$SRC/dc/Dc.cpp"
  "$SRC/dc/Bridge.cpp"
  "$SRC/dc/LineMapJson.cpp"
  "$SRC/dc/VarLoc.cpp"
  "$SRC/DisJson.cpp"
  "$SRC/dc/SemInterp.cpp"
  "$SRC/dc/SemEmu.cpp"
  "$SRC/dc/Sem.cpp"
  "$SRC/dc/Sweep.cpp"
  "$SRC/dc/SymSum.cpp"
  "$SRC/dc/SemCorpus.cpp"
  "$SRC/dc/SumCache.cpp"
  "$SRC/dc/WarmPlan.cpp"
  # Xbox 360 (PowerPC) support: decoder, analysis, verbs, dc front end (src/ppc, src/ppc/lift; docs/release/PPC.md)
  "$SRC"/ppc/*.cpp
  "$SRC"/ppc/lift/*.cpp
  # whole-binary decompile + emit + compile (src/emit, docs/EMIT.md)
  "$SRC/emit/EmitDecompile.cpp"
  "$SRC/emit/EmitLayout.cpp"
  "$SRC/emit/EmitModel.cpp"
  "$SRC/emit/EmitGroups.cpp"
  "$SRC/emit/EmitWrite.cpp"
  "$SRC/emit/EmitInlined.cpp"
  "$SRC/crash/CrashReport.cpp"
  "$SRC/autofix/Variants.cpp"
  "$SRC/autofix/Tree.cpp"
  "$SRC/autofix/Search.cpp"
  "$SRC/emit/EmitMsvc.cpp"
  "$SRC/emit/EmitManifest.cpp"
  "$SRC/emit/EmitData.cpp"
  "$SRC/emit/EmitResources.cpp"
  "$SRC/emit/PtrFeat.cpp"
  "$SRC/emit/EmitLink.cpp"
  "$SRC/emit/EmitCompile.cpp"
  "$SRC/emit/EmitRecompile.cpp"
  "$SRC/emit/EmitBehave.cpp"
  "$SRC/emit/EmitWork.cpp"
  "$SRC/emit/EmitVerify.cpp"
  "$SRC/emit/EmitProject.cpp"
  "$SRC/emit/EmitBytesSel.cpp"
  "$SRC/emit/EmitBytesEh.cpp"
  "$SRC/emit/EmitBytesScan.cpp"
  "$SRC/emit/EmitBytesWrite.cpp"
  "$SRC/emit/EmitBytesRun.cpp"
  "$SRC/emit/EmitBytesRecord.cpp"
  "$SRC/emit/EmitBytesPrim.cpp"
  # whole-program type DB (src/types, `types` verb)
  "$SRC/types/Extract.cpp"
  "$SRC/types/FactCache.cpp"
  "$SRC/types/Db.cpp"
  "$SRC/types/DbBuild.cpp"
  "$SRC/types/DbBuild2.cpp"
  "$SRC/types/DbHeader.cpp"
  "$SRC/types/DbCli.cpp"
  "$SRC/types/DbUser.cpp"
  "$SRC/types/SolveUnify.cpp"
  "$SRC/types/SolveFacts.cpp"
  "$SRC/types/SolveSeeds.cpp"
  "$SRC/types/Verb.cpp"
  "$SRC"/types/User*.cpp     # user-supplied types (`types <m> import|apply|set-*`, docs/TYPES.md)
  # self-documentation: help / howto / apropos / docs (src/help, HelpData.h)
  # `import`: neutral interchange format + IDA / Ghidra importer (src/import, docs/release/IMPORT.md)
  "$SRC"/import/*.cpp
  "$SRC"/help/*.cpp
  # Windows app-stack readers (src/winapp, docs/release/WINAPP.md)
  "$SRC"/winapp/*.cpp
  # Hermes bytecode (HBC) reader / disassembler / pseudo-decompiler (src/hermes, docs/release/HERMES.md)
  "$SRC"/hermes/*.cpp
  # Lua bytecode (.luac) reader / disassembler (src/lua, docs/release/LUA.md)
  "$SRC"/lua/*.cpp
  # WebAssembly (.wasm) module reader / disassembler (src/wasm, docs/release/WASM.md)
  "$SRC"/wasm/*.cpp
  # ELF reader + ARM/AArch64/MIPS disassembler (src/elf, docs/release/ELF.md)
  "$SRC"/ArmPe.cpp
  "$SRC"/elf/*.cpp
  # PDB (Microsoft MSF) reader: native type/symbol/line decode (src/pdb, docs/release/PDB.md)
  "$SRC"/pdb/*.cpp
  # Unity IL2CPP: global-metadata.dat and its tables in the program (docs/release/IL2CPP.md)
  "$SRC"/il2cpp/*.cpp
  # RPC / ALPC / COM-RPC interface recovery (src/rpc, docs/release/RPC.md)
  "$SRC"/rpc/*.cpp
  # ETW manifests / TraceLogging and kernel-driver analysis (src/etw, src/driver, src/pex; docs/release/ETW.md, DRIVER.md)
  "$SRC"/etw/*.cpp
  "$SRC"/pex/*.cpp
  "$SRC"/driver/*.cpp
  # `mcp`: the Model Context Protocol server (src/mcp, docs/MCP.md)
  "$SRC"/mcp/*.cpp
  # `live-server`: the engine behind reverseme-live (src/live, docs/plans/LIVE_APP.md)
  "$SRC"/live/*.cpp
  # Xbox 360 XEX2 loader + MSVC link-map importer (src/xex, docs/release/XEX.md)
  "$SRC"/xex/*.cpp
  # `sdk refbuild`: fetch / extract / compile / link / map a public-source reference build (src/sdk/RefBuild*.cpp)
  "$SRC"/sdk/*.cpp
  # `yara`: the libyara wrapper (the only TU that includes yara.h; native on Windows, see WIN_TUS)
  "$SRC"/yarascan/*.cpp
  # self-hosted team collaboration server (src/team, src/TeamVerb.h)
  "$SRC"/team/*.cpp
)
C_TUS=(
  "$SRC/sha256.c"
)
# SQLite (third_party/sqlite, the `db` / `sql` verbs): its own flags, and on Windows WITHOUT the
# force-included rm_win_posix.h (whose rename()/... macros would rewrite SQLite's own code).
SQLITE_DEFS=( -DSQLITE_DISABLE_LFS -DSQLITE_THREADSAFE=0 -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_DQS=0
              -DSQLITE_DEFAULT_MEMSTATUS=0 -DSQLITE_ENABLE_MATH_FUNCTIONS
              -DSQLITE_ENABLE_FTS5 )   # FTS5: `code search` / fn_fts (docs/release/SQL.md)
SQL_TUS=( "$ROOT/third_party/sqlite/sqlite3.c" )
SQLFLAGS=( -std=c11 ${RM_OPT:--O2} "${DBG[@]}" "${PREFIX_MAP[@]}" "${EXTRA[@]}" "${SQLITE_DEFS[@]}" -w )
# QuickJS-ng (third_party/quickjs, the `instrument` / `trace` script engine): gnu11 + _GNU_SOURCE
# (clock_gettime, alloca, localtime_r); on Windows, like SQLite, WITHOUT the force-included
# rm_win_posix.h. quickjs-libc is not built (no QJS_BUILD_LIBC): scripts get no OS access.
QJS_TUS=( "$ROOT/third_party/quickjs/quickjs-amalgam.c" )
# asmjit + asmtk (third_party, zlib): Intel-syntax text -> x86-64 bytes for reverseme-live's assembler (src/live/Asm.cpp)
mapfile -t ASM_TUS < <(find "$ROOT/third_party/asmjit/asmjit/core" "$ROOT/third_party/asmjit/asmjit/x86" "$ROOT/third_party/asmjit/asmjit/support" "$ROOT/third_party/asmtk/src/asmtk" -name '*.cpp' | sort)
ASMFLAGS=( -std=c++20 ${RM_OPT:--O2} "${DBG[@]}" "${PREFIX_MAP[@]}" "${EXTRA[@]}" -w "${ASMJIT_DEFS[@]}" "-I$ROOT/third_party/asmjit" "-I$ROOT/third_party/asmtk/src" )
QJSFLAGS=( -std=gnu11 -D_GNU_SOURCE ${RM_OPT:--O2} "${DBG[@]}" "${PREFIX_MAP[@]}" "${EXTRA[@]}" -w )
# libyara 4.5.8 (third_party/yara, BSD-3): the `yara` verb. No process scanning (USE_NO_PROC); hashes come from
# third_party/yara/rm_crypto.c (HAVE_RM_CRYPTO), so pe.imphash() / hash.* work without OpenSSL. Not built: the
# authenticode parser (pe.signatures; needs OpenSSL), cuckoo (jansson), magic (libmagic). See README.reverseme.md.
YR="$ROOT/third_party/yara"
YARA_TUS=( $(cd "$YR" && ls libyara/*.c libyara/tlshc/*.c | sed "s|^|$YR/|")
           "$YR"/libyara/proc/none.c "$YR"/libyara/modules/tests/tests.c "$YR"/libyara/modules/pe/pe.c "$YR"/libyara/modules/pe/pe_utils.c
           "$YR"/libyara/modules/elf/elf.c "$YR"/libyara/modules/math/math.c "$YR"/libyara/modules/time/time.c
           "$YR"/libyara/modules/console/console.c "$YR"/libyara/modules/string/string.c "$YR"/libyara/modules/dotnet/dotnet.c
           "$YR"/libyara/modules/hash/hash.c "$YR"/libyara/modules/macho/macho.c "$YR"/libyara/modules/dex/dex.c "$YR"/rm_crypto.c )
YARA_DEFS=( -DBUCKETS_128=1 -DCHECKSUM_1B=1 -DUSE_NO_PROC -DHAVE_RM_CRYPTO -DHASH_MODULE -DDOTNET_MODULE -DMACHO_MODULE -DDEX_MODULE "-I$YR/libyara/include" "-I$YR/libyara" )
YARAFLAGS=( -std=gnu99 -D_GNU_SOURCE ${RM_OPT:--O2} "${DBG[@]}" "${PREFIX_MAP[@]}" "${EXTRA[@]}" "${YARA_DEFS[@]}" -w )

# --- Windows (clang-cl) overrides ---------------------------------------------
# Same portable sources. POSIX comes from src/compat/win (rm_win_posix.h is
# force-included; the shim dir supplies unistd.h/dirent.h/...); the two
# compat/win/*.cpp TUs are the only ones that include <windows.h> and are
# compiled without the force-include. LiveLinux.cpp (ptrace) is left out.
EXE="$BUILD/reverseme"
if [ "$RM_TARGET" = windows ]; then
  MSVC="${RM_MSVC_DIR:-$HOME/tools/msvc}"
  # lld-link looks libraries up case-sensitively on Linux and the SDK spells them
  # kernel32.Lib / Uuid.Lib / ...: link through a lower-cased symlink farm.
  WINLIBS="$BUILD/winlibs"
  if [ ! -d "$WINLIBS" ]; then
    mkdir -p "$WINLIBS"
    for d in "$MSVC/14.29/lib/x64" "$MSVC/sdk/Lib/ucrt/x64" "$MSVC/sdk/Lib/um/x64"; do
      for f in "$d"/*; do ln -sfn "$f" "$WINLIBS/$(basename "$f" | tr 'A-Z' 'a-z')"; done
    done
  fi
  # ...and the SDK headers include each other with inconsistent case (Windows.h
  # vs windows.h): a case-insensitive VFS overlay for the two compat/win TUs.
  OVERLAY="$BUILD/winsdk-overlay.yaml"
  if [ ! -f "$OVERLAY" ]; then
    python3 - "$MSVC" "$OVERLAY" <<'PYEOF'
import json, os, sys
msvc, out = sys.argv[1], sys.argv[2]
def tree(d):
    c = []
    for n in sorted(os.listdir(d)):
        p = os.path.join(d, n)
        if os.path.isdir(p): c.append({"name": n, "type": "directory", "contents": tree(p)})
        else: c.append({"name": n, "type": "file", "external-contents": p})
    return c
roots = [{"name": os.path.join(msvc, "sdk/Include", s), "type": "directory", "contents": tree(os.path.join(msvc, "sdk/Include", s))}
         for s in ("um", "shared", "ucrt")]
json.dump({"version": 0, "case-sensitive": "false", "roots": roots}, open(out, "w"))
PYEOF
  fi
  CXX="${RM_CLANG_CL:-clang-cl}"; CC="$CXX"
  WINSYS=( --target=x86_64-pc-windows-msvc -fms-compatibility-version=19.29
           -imsvc "$MSVC/14.29/include" -imsvc "$MSVC/sdk/Include/ucrt"
           -imsvc "$MSVC/sdk/Include/um" -imsvc "$MSVC/sdk/Include/shared" )
  WINMAP=( "/clang:-ffile-prefix-map=$ROOT/=" "/clang:-ffile-prefix-map=$VENDOR_CS/=capstone/"
           "/clang:-ffile-prefix-map=$BUILD/=build/" "/clang:-ffile-prefix-map=$MSVC/=msvc/" /Brepro )
  WINCOMMON=( "${WINSYS[@]}" /nologo /MT /O2 /Oy- /EHsc /GS- /bigobj "${WINMAP[@]}"
              "-I$SRC/compat/win" "-I$SRC" "-I$VENDOR_CS/include" "-I$BUILD/gen" "-I$ROOT/third_party/sqlite"
              "-I$ROOT/third_party/quickjs" "-I$ROOT/third_party/asmjit" "-I$ROOT/third_party/asmtk/src" "-I$ROOT/third_party/yara/libyara/include" "${ASMJIT_DEFS[@]}" -DREVERSEME_HAVE_NATIVE -D_CRT_SECURE_NO_WARNINGS -D_CRT_NONSTDC_NO_DEPRECATE -DNOMINMAX
              -Wno-unknown-pragmas -Wno-unused -Wno-microsoft -Wno-keyword-macro
              -Wno-deprecated-declarations -Wno-ignored-attributes )
  CXXFLAGS=( /std:c++20 "${WINCOMMON[@]}" "/FI$SRC/compat/win/rm_win_posix.h" )
  CFLAGS=( /TC "${WINCOMMON[@]}" "/FI$SRC/compat/win/rm_win_posix.h" )
  WINNATIVEFLAGS=( /std:c++20 "${WINCOMMON[@]}" "/clang:-ivfsoverlay" "/clang:$OVERLAY" )
  # sqlite3.c: no force-include and no compat/win shim dir; it includes <windows.h> itself
  SQLFLAGS=( /TC "${WINSYS[@]}" /nologo /MT /O2 /GS- "${WINMAP[@]}" "/clang:-ivfsoverlay" "/clang:$OVERLAY"
             "${SQLITE_DEFS[@]}" -D_CRT_SECURE_NO_WARNINGS /w )
  QJSFLAGS=( /TC "${WINSYS[@]}" /nologo /MT /O2 /GS- "${WINMAP[@]}" "/clang:-ivfsoverlay" "/clang:$OVERLAY"
             -D_CRT_SECURE_NO_WARNINGS /w )
  YARAFLAGS=( /TC "${WINSYS[@]}" /nologo /MT /O2 /GS- "${WINMAP[@]}" "/clang:-ivfsoverlay" "/clang:$OVERLAY"
              "${YARA_DEFS[@]}" -D_CRT_SECURE_NO_WARNINGS -DNOMINMAX /w )
  ASMFLAGS=( /std:c++20 "${WINSYS[@]}" /nologo /MT /O2 /EHsc /GS- "${WINMAP[@]}" "/clang:-ivfsoverlay" "/clang:$OVERLAY"
             "${ASMJIT_DEFS[@]}" "-I$ROOT/third_party/asmjit" "-I$ROOT/third_party/asmtk/src" -D_CRT_SECURE_NO_WARNINGS -DNOMINMAX /w )
  # LiveLinux.cpp is Linux-only; the two MCP OS-layer TUs include <windows.h>/<winsock2.h> and
  # are built with WINNATIVEFLAGS (no rm_win_posix.h force-include) below.
  LINUX_ONLY=( "$SRC/LiveLinux.cpp" "$SRC/LiveClr.cpp" "$SRC/LiveDump.cpp" "$SRC/LiveSessionLinux.cpp" "$SRC/LiveSessionTest.cpp" "$SRC/mcp/McpProc.cpp" "$SRC/mcp/McpNet.cpp" "$SRC/yarascan/YaraLib.cpp" )
  T=(); for tu in "${CXX_TUS[@]}"; do case " ${LINUX_ONLY[*]} " in *" $tu "*) ;; *) T+=("$tu");; esac; done
  CXX_TUS=("${T[@]}")
  WIN_TUS=( "$SRC/compat/win/win_posix.cpp" "$SRC/compat/win/win_process.cpp" "$SRC/win/LiveWin.cpp" "$SRC/win/OsWin.cpp" "$SRC/win/DebugWin.cpp" "$SRC/win/SampleWin.cpp"
            "$SRC/mcp/McpProc.cpp" "$SRC/mcp/McpNet.cpp" "$SRC/yarascan/YaraLib.cpp" )
  EXE="$BUILD/reverseme.exe"
  OBJ="$BUILD/obj-win"
fi

# Build the injected live agent (reverseme_agent.dll) from win/ReverseMeDll. It
# links MinHook (thirdparty) + the x64 call trampoline (llvm-ml64) and is placed
# next to reverseme.exe; `reverseme attach` loads it from there. Static CRT (/MT).
build_agent_dll() {
  local M="$MSVC" DLLDIR="$ROOT/win/ReverseMeDll" OUT="$BUILD/agent-obj"
  local MH="$DLLDIR/thirdparty/minhook"
  mkdir -p "$OUT"
  echo
  echo "=== Agent DLL (reverseme_agent.dll) ==="
  local comm=( --target=x86_64-pc-windows-msvc -fms-compatibility-version=19.29 /nologo /MT /O2 /Oy- /GS- /Brepro
               -imsvc "$M/14.29/include" -imsvc "$M/sdk/Include/ucrt" -imsvc "$M/sdk/Include/um" -imsvc "$M/sdk/Include/shared"
               "/clang:-ivfsoverlay" "/clang:$OVERLAY"
               "/clang:-ffile-prefix-map=$ROOT/=" "/clang:-ffile-prefix-map=$M/=msvc/"
               -D_CRT_SECURE_NO_WARNINGS -DNOMINMAX
               -Wno-unused -Wno-microsoft -Wno-deprecated-declarations -Wno-ignored-attributes
               "-I$DLLDIR" "-I$MH/include" )
  local cxx=( dllmain.cpp PipeServer.cpp Breakpoint.cpp MemPeek.cpp Util.cpp JsonLite.cpp
              Payload.cpp CallCache.cpp HookManager.cpp HookLogger.cpp GhidraBridge.cpp SimJoin.cpp )
  local cc=( src/buffer.c src/hook.c src/trampoline.c src/hde/hde64.c )
  local asm=( x64_call.asm HookThunks.asm )
  local objs=() f o
  for f in "${cxx[@]}"; do o="$OUT/$(basename "$f").o"; objs+=("$o")
    "${RM_CLANG_CL:-clang-cl}" /std:c++20 /EHsc "${comm[@]}" -c "$DLLDIR/$f" -o "$o" || { echo "DLL CXX FAIL $f"; exit 1; }; done
  for f in "${cc[@]}"; do o="$OUT/$(basename "$f").o"; objs+=("$o")
    "${RM_CLANG_CL:-clang-cl}" /TC "${comm[@]}" -c "$MH/$f" -o "$o" || { echo "DLL CC FAIL $f"; exit 1; }; done
  for f in "${asm[@]}"; do o="$OUT/$(basename "$f").obj"; objs+=("$o")
    "${RM_ML64:-llvm-ml64}" -c "-Fo$o" "$DLLDIR/$f" || { echo "DLL ASM FAIL $f"; exit 1; }; done
  if "${RM_LLD_LINK:-lld-link}" /nologo /DLL /machine:x64 /Brepro /pdbaltpath:none \
       "/out:$BUILD/reverseme_agent.dll" "${objs[@]}" "/libpath:$WINLIBS" \
       libcmt.lib libcpmt.lib libucrt.lib libvcruntime.lib kernel32.lib advapi32.lib user32.lib \
       shell32.lib shlwapi.lib clang_rt.builtins-x86_64.lib; then
    echo "LINK  PASS  -> $BUILD/reverseme_agent.dll"
  else
    echo "DLL LINK FAIL"; exit 1
  fi
}

mkdir -p "$OBJ"

OBJECTS=()
FAILED_TUS=()

# Incremental + parallel: a TU is rebuilt when its object is older than the
# source or than the newest header (headers are shared widely, so any header
# change rebuilds everything — coarse but correct). RM_FULL=1 forces a rebuild.
# src/dc headers invalidate src/dc objects and every other TU that includes one (DC_TUS below).
NEWEST_HDR="$(find "$SRC" "$ROOT/build.sh" -type f \( -name '*.h' -o -name 'build.sh' \) -not -path "$SRC/dc/*" -not -path "$SRC/cls/*" -not -path "$SRC/emit/*" -not -path "$SRC/help/*" -not -path "$SRC/sql/*" -not -path "$SRC/sdk/*" -not -path "$SRC/winapp/*" -not -path "$SRC/hermes/*" -not -path "$SRC/rpc/*" -not -path "$SRC/etw/*" -not -path "$SRC/pex/*" -not -path "$SRC/driver/*" -not -path "$SRC/mcp/*" -not -path "$SRC/ppc/*" -printf '%T@\n' 2>/dev/null; find "$SRC/dc" -name Bridge.h -printf '%T@\n' 2>/dev/null)"
NEWEST_HDR="$(echo "$NEWEST_HDR" | sort -n | tail -1)"
NEWEST_EMIT_HDR="$(find "$SRC/emit" "$SRC/dc" "$SRC/types" "$ROOT/build.sh" -type f \( -name '*.h' -o -name 'build.sh' \) -printf '%T@\n' 2>/dev/null | sort -n | tail -1)"
NEWEST_PPC_HDR="$(find "$SRC/ppc" "$ROOT/build.sh" -type f \( -name '*.h' -o -name '*.inc' -o -name 'build.sh' \) -printf '%T@\n' 2>/dev/null | sort -n | tail -1)"
NEWEST_DC_HDR="$(find "$SRC/dc" "$SRC/types" "$ROOT/build.sh" -type f \( -name '*.h' -o -name 'build.sh' \) -printf '%T@\n' 2>/dev/null | sort -n | tail -1)"
# TUs outside src/dc, src/emit, src/types that see a dc header -- directly or through a header of theirs that includes one
# (src/CallArgs.h, ppc/lift/PpcLift.h, ...). They embed dc structs (Function, Term, ParamInfo): a dc header change must
# rebuild them too, or they keep the old layout (a stale object after Term grew crashed `func` in ~Term).
# Headers that include a dc header, transitively (PpcLiftExpr.cpp -> PpcLifter.h -> PpcLift.h -> dc/Ir.h: one level was not
# enough, and 15 stale PPC lifter objects built Stmts with the old layout -> abort in ~Stmt), then every TU that includes one.
DC_HDR_USERS=""
_dcpat='dc/[A-Za-z0-9_]+\.h'
for _i in 1 2 3 4 5 6 7 8; do
  _n="$(grep -rlE "#include \"([^\"]*/)?(${_dcpat}${DC_HDR_USERS:+|$DC_HDR_USERS})\"" "$SRC" 2>/dev/null | grep -E '\.(h|hpp|inc)$' | grep -vE "^$SRC/(dc|types)/" | xargs -r -n1 basename | sort -u | paste -sd'|')"
  [ "$_n" = "$DC_HDR_USERS" ] && break
  DC_HDR_USERS="$_n"
done
DC_TUS="$(grep -rlE "#include \"([^\"]*/)?(${_dcpat}${DC_HDR_USERS:+|$DC_HDR_USERS})\"" "$SRC" 2>/dev/null | grep -E '\.(cpp|cc|c)$' | grep -vE "^$SRC/(dc|emit|types)/" | sort -u)"
uses_dc() { case $'\n'"$DC_TUS"$'\n' in *$'\n'"$1"$'\n'*) return 0;; esac; return 1; }
needs_build() {
  local src="$1" obj="$2"
  [ -n "$RM_FULL" ] && return 0
  [ -f "$obj" ] || return 0
  local ot st
  ot="$(stat -c %Y "$obj")"; st="$(stat -c %Y "$src")"
  [ "$st" -gt "$ot" ] && return 0
  # vendored C (SQLite): depends only on itself and build.sh, never on src/ headers
  case "$src" in "$ROOT"/third_party/*) [ "$ROOT/build.sh" -nt "$obj" ] && return 0; return 1;; esac
  local hdr="${NEWEST_HDR:-0}"
  case "$src" in "$SRC"/ppc/*) awk -v a="${NEWEST_PPC_HDR:-0}" -v b="$hdr" 'BEGIN{exit !(a>b)}' && hdr="${NEWEST_PPC_HDR:-0}";; esac
  case "$src" in "$SRC"/Cli.cpp) [ "$SRC/ppc/PpcCli.h" -nt "$obj" ] && return 0;; esac
  case "$src" in "$SRC"/dc/*) hdr="${NEWEST_DC_HDR:-0}";; "$SRC"/emit/*) hdr="${NEWEST_EMIT_HDR:-0}";;
    "$SRC"/types/*) awk -v a="${NEWEST_DC_HDR:-0}" -v b="$hdr" 'BEGIN{exit !(a>b)}' && hdr="${NEWEST_DC_HDR:-0}";; esac
  uses_dc "$src" && awk -v a="${NEWEST_DC_HDR:-0}" -v b="$hdr" 'BEGIN{exit !(a>b)}' && hdr="${NEWEST_DC_HDR:-0}"
  # Cli.cpp includes emit/EmitAll.h (the only emit header outside src/emit)
  case "$src" in "$SRC"/Cli.cpp) [ "$SRC/emit/EmitAll.h" -nt "$obj" ] && return 0; [ "$SRC/winapp/Run.h" -nt "$obj" ] && return 0; [ "$SRC/hermes/Run.h" -nt "$obj" ] && return 0; [ "$SRC/rpc/Run.h" -nt "$obj" ] && return 0; for g in "$SRC/etw/Run.h" "$SRC/driver/Run.h"; do [ "$g" -nt "$obj" ] && return 0; done;; esac
  # src/winapp: its own headers (plus sql/Schema.h for the standalone database, the version); not the rest of src/
  case "$src" in "$SRC"/winapp/*) for g in "$SRC"/winapp/*.h "$SRC"/rpc/*.h "$SRC/sql/Schema.h" "$SRC/sql/WinappSchema.h" "$SRC/sql/Sqlite.h" "$SRC/rm_json.h" "$VER_H"; do [ "$g" -nt "$obj" ] && return 0; done; return 1;; esac
  # src/hermes: its own headers plus the winapp JSON writer and the SQLite wrapper (db --hermes)
  case "$src" in "$SRC"/hermes/*) for g in "$SRC"/hermes/*.h "$SRC"/hermes/*.inc "$SRC"/winapp/Wa.h "$SRC"/winapp/WaJson.h "$SRC/sql/Sqlite.h" "$SRC/sql/HermesSchema.h" "$SRC/rm_json.h" "$VER_H"; do [ "$g" -nt "$obj" ] && return 0; done; return 1;; esac
  # src/rpc: its own headers, winapp's (PE reader) and the names/annotation headers
  case "$src" in "$SRC"/rpc/*) for g in "$SRC"/rpc/*.h "$SRC"/winapp/*.h "$SRC/Names.h" "$SRC/Annotations.h" "$SRC/rm_json.h" "$VER_H"; do [ "$g" -nt "$obj" ] && return 0; done; return 1;; esac

  case "$src" in "$SRC"/winapp/*) for g in "$SRC"/winapp/*.h "$SRC"/rpc/*.h "$SRC/sql/Schema.h" "$SRC/sql/WinappSchema.h" "$SRC/sql/Sqlite.h" "$SRC/rm_json.h" "$VER_H"; do [ "$g" -nt "$obj" ] && return 0; done; return 1;; esac
  # src/etw, src/pex, src/driver: their own headers plus the few shared ones they include
  # src/sql (db / sql verbs): included by Cli.cpp only; help/* reads sql/Schema.h
  case "$src" in "$SRC"/Cli.cpp|"$SRC"/cls/*) for g in "$SRC"/cls/*.h; do [ "$g" -nt "$obj" ] && return 0; done;; esac
  case "$src" in "$SRC"/Cli.cpp) for g in "$SRC"/sql/*.h "$SRC"/sdk/*.h "$SRC"/rpc/*.h; do [ "$g" -nt "$obj" ] && return 0; done;; esac
  # src/sdk/*.cpp (refbuild, match): their own headers plus the zip reader it borrows from src/winapp
  case "$src" in "$SRC"/sdk/*.cpp) for g in "$SRC"/sdk/RefBuild*.h "$SRC"/sdk/ByteRegex.h "$SRC"/sdk/CoffMatch.h "$SRC/rm_json.h" "$SRC"/winapp/AppxZip.h "$SRC"/winapp/Wa.h "$SRC"/compat/win/rm_win_extra.h; do [ "$g" -nt "$obj" ] && return 0; done;; esac
  case "$src" in "$SRC"/help/*) [ "$SRC/sql/Schema.h" -nt "$obj" ] && return 0;; esac
  # these include help/Help.h (the rest of src/help only rebuilds src/help)
  case "$src" in "$SRC"/Cli.cpp|"$SRC"/main.cpp|"$SRC"/Symbols.cpp|"$SRC"/types/Verb.cpp|"$SRC"/types/DbCli.cpp) [ "$SRC/help/Help.h" -nt "$obj" ] && return 0;; esac
  # help TUs embed generated data (dispatch list, env reads, docs) and the version
  case "$src" in "$SRC"/help/*) for g in "$HELP_GEN_H" "$DOCS_H" "$VER_H" "$SRC/help/HelpData.h" "$SRC/help/Help.h"; do [ "$g" -nt "$obj" ] && return 0; done;; esac
  # src/mcp: its own headers, the JSON and help headers it uses, the version; Cli.cpp sees mcp/Mcp.h
  case "$src" in "$SRC"/mcp/*) for g in "$SRC"/mcp/*.h "$SRC/rm_json.h" "$SRC/help/Help.h" "$SRC/help/HelpData.h" "$SRC/StoreAnchor.h" "$VER_H"; do [ "$g" -nt "$obj" ] && return 0; done; return 1;; esac
  case "$src" in "$SRC"/Cli.cpp) [ "$SRC/mcp/Mcp.h" -nt "$obj" ] && return 0;; esac
  case "$src" in *emit/EmitLayout.cpp|*emit/EmitMsvc.cpp) [ "$PRELUDE_H" -nt "$obj" ] && return 0 ;; esac
  # Cli.cpp embeds the exporter scripts (build/gen/rm_import_scripts.h)
  case "$src" in "$SRC"/Cli.cpp) [ "$IMPORT_H" -nt "$obj" ] && return 0;; esac
  # main.cpp prints the version: rebuild when build/gen/rm_version.h changed
  case "$src" in "$SRC"/main.cpp) [ "$VER_H" -nt "$obj" ] && return 0;; esac
  # dc/Bridge.cpp bakes the dc renderer stamp into the text-cache key; recompile when any dc TU changed
  case "$src" in "$SRC"/dc/Bridge.cpp) [ "$DC_STAMP_H" -nt "$obj" ] && return 0;; esac
  awk -v h="$hdr" -v o="$ot" 'BEGIN{exit !(h>o)}' && return 0
  return 1
}

# libyara has hash.c, pe.c, elf.c, re.c ...: its objects are named yara_<path>.o so they never collide with ours
yara_obj() { local rel="${1#"$ROOT"/third_party/yara/}"; rel="${rel//\//_}"; echo "yara_${rel}.o"; }
compile_one() {
  # $1 = compiler, $2 = source file, then remaining = flags array name via nameref
  local compiler="$1"; shift
  local src="$1"; shift
  local -n _flags="$1"
  local base obj
  base="$(basename "$src")"
  obj="$OBJ/${base}.o"
  case "$src" in "$ROOT"/third_party/asmjit/*|"$ROOT"/third_party/asmtk/*) obj="$OBJ/asm_$(basename "$(dirname "$src")")_${base}.o";; esac
  case "$src" in "$ROOT"/third_party/yara/*) obj="$OBJ/$(yara_obj "$src")";; esac
  case "$src" in "$SRC"/dc/*) obj="$OBJ/dc_${base}.o";; "$SRC"/cls/*) obj="$OBJ/cls_${base}.o";; "$SRC"/types/*) obj="$OBJ/types_${base}.o";; "$SRC"/help/*) obj="$OBJ/help_${base}.o";; "$SRC"/mcp/*) obj="$OBJ/mcp_${base}.o";; "$SRC"/winapp/*) obj="$OBJ/winapp_${base}.o";; "$SRC"/hermes/*) obj="$OBJ/hermes_${base}.o";; "$SRC"/lua/*) obj="$OBJ/lua_${base}.o";; "$SRC"/wasm/*) obj="$OBJ/wasm_${base}.o";; "$SRC"/elf/*) obj="$OBJ/elf_${base}.o";; "$SRC"/pdb/*) obj="$OBJ/pdb_${base}.o";; "$SRC"/rpc/*) obj="$OBJ/rpc_${base}.o";; "$SRC"/etw/*) obj="$OBJ/etw_${base}.o";; "$SRC"/pex/*) obj="$OBJ/pex_${base}.o";; "$SRC"/driver/*) obj="$OBJ/driver_${base}.o";; "$SRC"/xex/*) obj="$OBJ/xex_${base}.o";; esac
  if [ ! -f "$src" ]; then
    echo "FAIL  $base  (source missing: $src)"; return 1
  fi
  if ! needs_build "$src" "$obj"; then
    echo "SKIP  $base  (up to date)"; return 0
  fi
  if "$compiler" "${_flags[@]}" -c "$src" -o "$obj.tmp" && mv -f "$obj.tmp" "$obj"; then
    echo "PASS  $base  -> $obj"
  else
    echo "FAIL  $base  (compile error)"; return 1
  fi
}

echo "=== Compiling translation units (parallel) ==="
PIDS=(); NAMES=()
# cap the number of compiles in flight (a full build used to start every TU at once and exhaust memory)
RM_BUILD_JOBS="${RM_BUILD_JOBS:-$(nproc 2>/dev/null || echo 8)}"; [ "$RM_BUILD_JOBS" -gt 12 ] && RM_BUILD_JOBS=12
throttle() { while [ "$(jobs -rp | wc -l)" -ge "$RM_BUILD_JOBS" ]; do sleep 0.2; done; }
for tu in "${CXX_TUS[@]}"; do
  throttle; compile_one "$CXX" "$tu" CXXFLAGS & PIDS+=($!); case "$tu" in "$SRC"/dc/*) NAMES+=("dc_$(basename "$tu")");; "$SRC"/cls/*) NAMES+=("cls_$(basename "$tu")");; "$SRC"/types/*) NAMES+=("types_$(basename "$tu")");; "$SRC"/help/*) NAMES+=("help_$(basename "$tu")");; "$SRC"/mcp/*) NAMES+=("mcp_$(basename "$tu")");; "$SRC"/winapp/*) NAMES+=("winapp_$(basename "$tu")");; "$SRC"/hermes/*) NAMES+=("hermes_$(basename "$tu")");; "$SRC"/lua/*) NAMES+=("lua_$(basename "$tu")");; "$SRC"/wasm/*) NAMES+=("wasm_$(basename "$tu")");; "$SRC"/elf/*) NAMES+=("elf_$(basename "$tu")");; "$SRC"/pdb/*) NAMES+=("pdb_$(basename "$tu")");; "$SRC"/rpc/*) NAMES+=("rpc_$(basename "$tu")");; "$SRC"/etw/*) NAMES+=("etw_$(basename "$tu")");; "$SRC"/pex/*) NAMES+=("pex_$(basename "$tu")");; "$SRC"/driver/*) NAMES+=("driver_$(basename "$tu")");; "$SRC"/xex/*) NAMES+=("xex_$(basename "$tu")");; *) NAMES+=("$(basename "$tu")");; esac
done
for tu in "${C_TUS[@]}"; do
  throttle; compile_one "$CC" "$tu" CFLAGS & PIDS+=($!); NAMES+=("$(basename "$tu")")
done
for tu in "${SQL_TUS[@]}"; do
  throttle; compile_one "$CC" "$tu" SQLFLAGS & PIDS+=($!); NAMES+=("$(basename "$tu")")
done
for tu in "${QJS_TUS[@]}"; do
  throttle; compile_one "$CC" "$tu" QJSFLAGS & PIDS+=($!); NAMES+=("$(basename "$tu")")
done
for tu in "${YARA_TUS[@]}"; do
  throttle; compile_one "$CC" "$tu" YARAFLAGS & PIDS+=($!); NAMES+=("$(yara_obj "$tu" | sed 's/\.o$//')")
done
for tu in "${ASM_TUS[@]}"; do
  throttle; compile_one "$CXX" "$tu" ASMFLAGS & PIDS+=($!); NAMES+=("asm_$(basename "$(dirname "$tu")")_$(basename "$tu")")
done
for tu in "${WIN_TUS[@]}"; do
  throttle; compile_one "$CXX" "$tu" WINNATIVEFLAGS & PIDS+=($!); case "$tu" in "$SRC"/mcp/*) NAMES+=("mcp_$(basename "$tu")");; *) NAMES+=("$(basename "$tu")");; esac
done
for i in "${!PIDS[@]}"; do
  if wait "${PIDS[$i]}"; then OBJECTS+=("$OBJ/${NAMES[$i]}.o"); else FAILED_TUS+=("${NAMES[$i]}"); fi
done

echo
echo "=== Compile summary ==="
echo "  compiled: ${#OBJECTS[@]} object(s)"
echo "  failed  : ${#FAILED_TUS[@]} TU(s)  ${FAILED_TUS[*]}"

# --- link --------------------------------------------------------------------
echo
echo "=== Link ==="
if [ "${#FAILED_TUS[@]}" -ne 0 ]; then
  echo "LINK  SKIPPED  (one or more TUs failed to compile; nothing to link yet)"
  exit 1
fi

if [ "$RM_TARGET" = windows ]; then
  # /STACK: 64 MiB reserve. std::thread takes its stack size from this header
  # value on Windows, and the decompiler's recursion was sized for Linux's 8 MiB
  # default (Windows' own default is 1 MiB).
  if "${RM_LLD_LINK:-lld-link}" /nologo /subsystem:console /machine:x64 /STACK:67108864 /Brepro /pdbaltpath:none \
       "/out:$EXE" "${OBJECTS[@]}" "$VENDOR_CS/capstone.lib" "/libpath:$WINLIBS" \
       libcmt.lib libcpmt.lib libucrt.lib libvcruntime.lib kernel32.lib advapi32.lib psapi.lib winhttp.lib \
       ws2_32.lib clang_rt.builtins-x86_64.lib; then
    echo "LINK  PASS  -> $EXE"
  else
    echo "LINK  FAIL"
    exit 1
  fi
  build_agent_dll
  exit 0
fi

# Linked under another name and moved into place: a copy that is running keeps its own file. Older builds made
# `rm` with `reverseme` as a link to it, which is easily confused with the system's rm: that one is cleared away.
if "$CXX" -g -fno-omit-frame-pointer "${EXTRA[@]}" "${OBJECTS[@]}" "${LDFLAGS[@]}" -o "$EXE.new"; then
  old=""; [ "$(readlink "$EXE" 2>/dev/null)" = rm ] && old="$BUILD/rm"
  mv -f "$EXE.new" "$EXE"
  [ -z "$old" ] || rm -f "$old"
  echo "LINK  PASS  -> $EXE"
else
  echo "LINK  FAIL"
  exit 1
fi
