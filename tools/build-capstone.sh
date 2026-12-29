#!/usr/bin/env bash
# tools/build-capstone.sh <capstone-src> <out-dir> <linux|windows>
#
# Builds the capstone subset ReverseMe uses (x86 + PowerPC) as a static library:
#   <out-dir>/include/capstone/*.h  +  <out-dir>/libcapstone.a   (linux, clang/gcc)
#                                   +  <out-dir>/capstone.lib    (windows, clang-cl /MT)
# Same compile definitions as capstone's own Makefile for those two archs
# (CAPSTONE_HAS_X86, CAPSTONE_HAS_POWERPC, CAPSTONE_USE_SYS_DYN_MEM, ATT printer on).
# Windows needs RM_MSVC_DIR (default ~/tools/msvc), as build.sh does.
set -euo pipefail
SRC="$(cd "$1" && pwd)"; OUT="$2"; TARGET="$3"
mkdir -p "$OUT/obj" "$OUT/include"
OUT="$(cd "$OUT" && pwd)"
cp -r "$SRC/include/capstone" "$OUT/include/"
FILES=( cs.c Mapping.c MCInst.c MCInstPrinter.c MCInstrDesc.c MCRegisterInfo.c SStream.c utils.c
        arch/X86/X86DisassemblerDecoder.c arch/X86/X86Disassembler.c arch/X86/X86InstPrinterCommon.c
        arch/X86/X86IntelInstPrinter.c arch/X86/X86ATTInstPrinter.c arch/X86/X86Mapping.c arch/X86/X86Module.c
        arch/PowerPC/PPCDisassembler.c arch/PowerPC/PPCInstPrinter.c arch/PowerPC/PPCMapping.c arch/PowerPC/PPCModule.c
        arch/AArch64/AArch64BaseInfo.c arch/AArch64/AArch64Disassembler.c arch/AArch64/AArch64DisassemblerExtension.c
        arch/AArch64/AArch64InstPrinter.c arch/AArch64/AArch64Mapping.c arch/AArch64/AArch64Module.c
        arch/ARM/ARMBaseInfo.c arch/ARM/ARMDisassembler.c arch/ARM/ARMDisassemblerExtension.c
        arch/ARM/ARMInstPrinter.c arch/ARM/ARMMapping.c arch/ARM/ARMModule.c
        arch/Mips/MipsDisassembler.c arch/Mips/MipsInstPrinter.c arch/Mips/MipsMapping.c arch/Mips/MipsModule.c )
DEFS=( -DCAPSTONE_HAS_X86 -DCAPSTONE_HAS_POWERPC -DCAPSTONE_HAS_AARCH64 -DCAPSTONE_HAS_ARM -DCAPSTONE_HAS_MIPS -DCAPSTONE_USE_SYS_DYN_MEM )
OBJS=()
pids=()
for f in "${FILES[@]}"; do
  o="$OUT/obj/$(echo "$f" | tr '/' '_').o"; OBJS+=("$o")
  if [ "$TARGET" = windows ]; then
    M="${RM_MSVC_DIR:-$HOME/tools/msvc}"
    "${RM_CLANG_CL:-clang-cl}" --target=x86_64-pc-windows-msvc -fms-compatibility-version=19.29 /nologo /c /O2 /MT /Brepro \
      -imsvc "$M/14.29/include" -imsvc "$M/sdk/Include/ucrt" -imsvc "$M/sdk/Include/um" -imsvc "$M/sdk/Include/shared" \
      "/clang:-ffile-prefix-map=$SRC/=capstone/" -D_CRT_SECURE_NO_WARNINGS -w "${DEFS[@]}" -I"$SRC/include" -I"$SRC" \
      "$SRC/$f" -o "$o" &
  else
    "${CC:-cc}" -std=gnu99 -O3 -fPIC -w "-ffile-prefix-map=$SRC/=capstone/" "${DEFS[@]}" -I"$SRC/include" -I"$SRC" \
      -c "$SRC/$f" -o "$o" &
  fi
  pids+=($!)
done
for p in "${pids[@]}"; do wait "$p"; done
if [ "$TARGET" = windows ]; then
  "${RM_LLVM_LIB:-llvm-lib}" /nologo "/out:$OUT/capstone.lib" "${OBJS[@]}"
  echo "capstone (windows) -> $OUT/capstone.lib"
else
  "${AR:-ar}" rcs "$OUT/libcapstone.a" "${OBJS[@]}"
  echo "capstone (linux) -> $OUT/libcapstone.a"
fi
