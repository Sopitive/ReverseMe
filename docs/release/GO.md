# Go binaries (`go`)

Go programs are hard to read in a disassembler without names: one binary holds thousands of functions from the
runtime and every imported package. Every Go binary carries the table the runtime uses for stack traces
(`runtime.pclntab`), and that table survives `-ldflags="-s -w"`, which strips the ELF / PE symbol tables.
`reverseme go` reads it and gets every function name back.

```
reverseme go <file|module>                         # Go version, main module, function count, largest packages
reverseme go <file|module> --funcs [--match TEXT]  # every function: address and Go name
reverseme go <file|module> --json [--funcs]
reverseme go <file|module> --apply [--dry-run]     # PE: store the names for func, callers, sql, ...
```

After `--apply` the rest of ReverseMe uses the Go names: `func tool.exe main.main`, `callers tool.exe
net/http.(*Client).Do`, `sql`, `pool push`.

## What it reads

* **pclntab**, every layout since Go 1.2 (1.2-1.15, 1.16-1.17, 1.18-1.19, 1.20+), in Windows PE and ELF (Linux,
  Android) files, 32- or 64-bit. It is found by its header and checked by walking the whole function table:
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

## Not yet

The decompiler does not know Go's register calling convention (arguments in RAX, RBX, RCX, RDI, RSI, R8-R11,
the goroutine in R14), so parameters and the stack-growth check read as plain x64. Go types (`runtime._type`),
interface tables and source file / line tables are not read yet.
