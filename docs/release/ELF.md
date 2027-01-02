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

## Stripped programs

A stripped binary has no function symbols, so `--funcs` is empty and `--dis` needs an address.

## Decompiling

The decompiler, xrefs and the call graph work on linked ELF files for **x86-64, ARM and AArch64**: give their path to `func`,
`funcs`, `xref` and the other analysis commands.

For x86-64 (Linux's own calling convention):

* Functions come from the unwind data, so stripped programs work too. Calls through the PLT go to the function they mean.
* The machine code does not say in which order integers and floating-point arguments were declared. They print integers first.
* Arguments and results are worked out from the code; a function nobody calls may show a result it does not have, or miss one.
* A function that returns two registers ends in `__results(a, b)`, and `__result(2)` is the second result of the call before it. C has no such thing: to compile such a function, write that part yourself.
* `emulate` and `rebuild` do not take Linux programs: they run functions with Windows' calling convention.
* 32-bit x86 and relocatable files (`.o`) are only read and disassembled.

## Examples

```
reverseme elf libgame.so                        # what it is and which libraries it needs
reverseme elf libgame.so --funcs --match jni    # JNI entry points of an Android native library
reverseme elf libgame.so --dis Java_com_example_Game_update
reverseme elf firmware.elf --dis 0x8000         # a stripped image: by address
```
