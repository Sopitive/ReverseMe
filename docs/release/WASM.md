# WebAssembly modules (`wasm`)

Web games, Unity **WebGL** builds, Blazor apps and ported titles ship **WebAssembly**. `reverseme wasm`
reads a `.wasm` module and shows its shape and code — natively, with no WABT or other toolchain (REA shells
out to WABT for this; here it's built in).

```
reverseme wasm <file.wasm> [--dis <idx|name>] [--funcs [--match RE]] [--imports] [--exports] [--strings]
```

| Option | Effect |
|---|---|
| (none) | module overview: sections, counts, imports, exports |
| `--dis F` | disassemble one function (by index, export name, or name-section name) |
| `--funcs` | list every function (index, name, signature); `--match RE` filters by name |
| `--imports` / `--exports` | just the import / export list |
| `--strings` | printable runs (≥ 5 chars) across the file — a fast first look at the data |

Exit codes: 0 ok, 1 usage, 2 unreadable / not a wasm module / unsupported version.

## What it reads

The module sections — **types, imports, functions, tables, memories, globals, exports, start, elements,
code, data**, and the **`name` custom section** (module and function names). The overview prints the section
table, the counts, and the import/export lists with function signatures:

```
imports:
  env.log  func  (i32) -> void
exports:
  tree_sitter_c                func 2  () -> i32
```

`--dis` disassembles a function body into the standard text opcodes with operands resolved:

```
// func 2 <fib>  (i32) -> i32
  locals: 2x i32
     7: block
     9:   local.get 0
     B:   i32.const 2
     D:   i32.lt_s
     E:   br_if 0
    14:   loop
            ...
    24:     call 2 <fib>
```

Call targets print as `<name>` — from the name section, or, when a module is stripped, the export or import
name it maps to. `block` / `loop` / `if` nest with indentation; `br_table` lists its label vector; loads and
stores show their alignment and offset; constants are decoded.

## Coverage

The **core** opcode set plus the **`0xFC`** bulk-memory / saturating-truncation ops are decoded. A **`0xFD`**
SIMD or **`0xFE`** atomic instruction is named and stops that function's listing (these are rare in compiled
C / Rust; full SIMD/atomic decode is a later addition). Only version 1 modules. Read-only and offline:
nothing is executed, and nothing is written next to the module.

## Related

- `hermes` — Hermes (React Native JavaScript) bytecode.
- `lua` — compiled Lua bytecode.
- `cil` — .NET / C++-CLI method IL.
