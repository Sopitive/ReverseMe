# ELF binaries (`elf`)

Linux programs, Android native libraries (`lib*.so` inside an APK) and embedded firmware are **ELF** files, often
for ARM or MIPS. `reverseme elf` reads them and disassembles their code. It needs no toolchain.

```
reverseme elf <file> [--dis <symbol|address>] [--funcs [--match TEXT]] [--sections] [--symbols] [--imports] [--strings]
```

| Option | Effect |
|---|---|
| (none) | overview: class, endianness, type, machine, entry, counts, interpreter / soname / needed libraries |
| `--funcs` | function symbols: address, size, name; `--match TEXT` keeps names containing TEXT (any case) |
| `--dis S` | disassemble one function by symbol name or address; the symbol's size bounds it (else 256 bytes) |
| `--sections` | the section table with X/W/A flags |
| `--symbols` | every function and object symbol |
| `--imports` | interpreter, soname and `DT_NEEDED` libraries |
| `--strings` | printable runs (≥ 5 characters) across the file |

Exit codes: 0 ok, 1 usage or unknown symbol, 2 unreadable / not ELF / no disassembler for that machine.

## What it handles

* ELF32 and ELF64, little- and big-endian; executables, shared objects, relocatable objects.
* Symbols from `.symtab` and `.dynsym`; the dynamic section for the interpreter, soname and needed libraries.
* Disassembly through Capstone for **x86, x86-64, ARM (ARM and Thumb: an ARM symbol with the low bit set is
  Thumb), AArch64, MIPS and PowerPC**. Branch and call targets that land on a symbol print its name.

## What it does not do (yet)

`elf` is a reader and disassembler. The decompiler, xrefs, `sql`, the names store and `pool` work on Windows PE
and Xbox 360 images, not on ELF. A stripped binary has no function symbols, so `--funcs` is empty and `--dis`
needs an address.

## Examples

```
reverseme elf libgame.so                        # what it is and which libraries it needs
reverseme elf libgame.so --funcs --match jni    # JNI entry points of an Android native library
reverseme elf libgame.so --dis Java_com_example_Game_update
reverseme elf firmware.elf --dis 0x8000         # a stripped image: by address
```
