# Go binaries (`go`)

Go programs are hard to read in a disassembler without names: one binary holds thousands of functions from the
runtime and every imported package. Every Go binary carries the table the runtime uses for stack traces
(`runtime.pclntab`), and that table survives `-ldflags="-s -w"`, which strips the ELF / PE symbol tables.
`reverseme go` reads it and gets every function name back.

```
reverseme go <file|module>                         # Go version, main module, function count, largest packages
reverseme go <file|module> --funcs [--match TEXT]  # every function: address and Go name
reverseme go <file|module> --lines [--match TEXT]  # ... with source file and lines
reverseme go <file|module> --types [--match TEXT]  # the types: fields, offsets, tags, methods with signature and address
reverseme go <file|module> --itabs [--match TEXT]  # which type is used as which interface, and the function behind each method
reverseme go <file|module> --abi [--match TEXT]    # PE, Go 1.17+: the registers each function takes and returns
reverseme go <file|module> --c > go.h              # the structs as C, for `reverseme types <module> import go.h`
reverseme go <file|module> --json [--funcs | --types | --itabs | --abi]
reverseme go <file|module> --apply [--dry-run]     # PE: store the names for func, callers, sql, ...
```

After `--apply` the rest of ReverseMe uses the Go names: `func tool.exe main.main`, `callers tool.exe
net/http.(*Client).Do`, `sql`, `pool push`.

## What it reads

* **pclntab**, every layout since Go 1.2 (1.2-1.15, 1.16-1.17, 1.18-1.19, 1.20+), in Windows PE, ELF (Linux,
  Android) and Mach-O files, 32- or 64-bit. It is found by its header and checked by walking the whole function table:
  entries sorted, each function record repeating its entry, every name readable. No section name is needed.
* **The text base** for Go 1.18+ entry offsets. Recent linkers leave the header's copy at 0, and an externally
  linked binary (cgo, most distribution builds) puts C startup code ahead of the Go code. So the base is read
  from the runtime's module record (`runtime.moduledata.text`) and checked against its first function address.
* **The build info** (Go 1.18+): the Go version and the main module path.

Names are kept as Go spells them: `pkg.Func`, `pkg.(*T).Method`, `pkg.Func.func1` (closures), generic
instantiations with `[...]`, and `·` where the compiler uses it. The decompiler shows them as C identifiers.

## `--apply`

Writes one store record per function (`by=go:pclntab`, confidence high: these are the binary's own symbols).
It replaces guesses, signature names, pool names and autotag names. Names you gave, or that an import from IDA,
Ghidra or a PDB gave, are kept. ELF files are not keyed by the store, so `--apply` is PE only.

## Measured

| Binary | Format | Go | Functions | Sampled starts with Go's stack check / other plausible start / other |
|---|---|---|---|---|
| fzf 0.56.3 (Windows release) | PE | 1.20.13 | 3,772 | 989 / 261 / 8 of 1,258 |
| fzf (Linux distribution build) | ELF PIE | 1.27 | 4,943 | 957 / 262 / 17 of 1,236 |
| gh | ELF PIE, external linker | 1.27 | 40,852 | 772 / 235 / 15 of 1,022 |
| podman | ELF PIE, external linker | 1.27 | 46,892 | 809 / 201 / 10 of 1,020 |

Leaf functions have no stack check, which accounts for the second column. The last column is mostly
hand-written assembly.

## Types, interfaces and source lines

The runtime keeps a description of every type a program converts, reflects on or allocates. `--types` prints the named ones as
Go declarations:

```
// 0x491BE0, 120 bytes
type main.Square struct {
    /* +0x0     */ main.Base
    /* +0x20    */ Side float64
    /* +0x30    */ Look map[string][]main.Color
}
func (*main.Square) Name(string, ...int) (string, error)  // 0x47D840
```

They hang off the module record (`runtime.moduledata`), whose layout changed several times; each known one is tried and the
one whose lists hold up is used: Go 1.16 to 1.26 list the types, 1.27 lays them out one after another. "Not linked in"
means the linker dropped a method nothing calls. Types the program never needs at run time are not in the file.

`--itabs` answers what a call through an interface can reach. `--lines` gives each function's file and first-last line;
code inlined from the same file counts, from other files not.

`tests/go_types.sh` builds a program for Linux (64- and 32-bit, position-independent), Windows and macOS and compares every
field, offset, tag and method with what Go's own `reflect` prints; the C header is compiled and its sizes and offsets are
asserted. It passes with Go 1.17, 1.21 and 1.27. Go 1.16 is read by its definition and was not tested.

## Reading the pseudocode

Go passes arguments and results in registers of its own (RAX, RBX, RCX, RDI, RSI, R8 to R11, X0 to X14) and keeps nothing across a
call. The decompiler recognises a Go program for 64-bit Windows (Go 1.17 and later) and follows those rules by itself:

```c
__int64 __fastcall main_Square_Name(main_Square *a1, __int64 a2, __int64 a3, __int64 a4, __int64 a5, __int64 a6)
{
  ...
  if ( a5 != 0 )                                       // len(n)
  {
      ptr = a1->Base.tags.ptr;
      v2 = runtime_concatstring2(0, a2, a3, *(_QWORD *)ptr, *((_QWORD *)ptr + 1));
      return __results(v2, __result(2), 0, 0);         // prefix + s.tags[0], nil
  }
  v3 = runtime_newobject(&type_errors_errorString);
  *(_QWORD *)(v3 + 8) = 4;
  *(_QWORD *)v3 = "none";
  return __results(0, 0, &itab_perrors_errorString_as_error, v3);
}
```

| In the text | Meaning |
|---|---|
| `__results(a, b, ...)` | the function returns several registers: a string is two (pointer, length), a slice three, an `error` two |
| `__result(2)` | the second register the call before it returned (the first is the call's value) |
| `__stack_result(0x10, ...)` | what an assembly routine left at that place of its argument area |
| `__goroutine()`, `__closure()` | the current goroutine (R14); the captured variables of a closure (RDX) |
| `"text", 4` | a string constant: Go strings have no terminator, the length follows |

The check that grows the stack at the start of a function and the garbage collector's notes before a pointer is stored are
left out: every function has them and they are not part of the source.

A Go program does not say what a function takes. `--abi` lists what the code shows: the compiler saves every register
argument before it grows the stack, and the table for stack traces gives their sizes; results are what callers read and what
holds a value at every return. An argument a small function never reads cannot be seen. `tests/go_abi.sh` compares the
list with the debug information of programs built with Go 1.17, 1.21 and 1.27: arguments are right for 97 of 100
functions or more, results for 97 of 100 (1.21 and 1.27; the debug information of 1.17 has no unnamed results).

## Not yet

The decompiler opens Windows builds; Linux and macOS programs have names, types and lines, but no pseudocode. A string or
a slice is still two or three separate values in the text, not one Go type. `--apply` stores function names only.
