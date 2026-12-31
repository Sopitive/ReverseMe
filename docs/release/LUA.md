# Compiled Lua bytecode (`lua`)

Games embed Lua for scripting more than any other language, and they usually ship it **pre-compiled** —
a dumped Lua chunk (`.luac`, or whatever `luac` / `string.dump` produced), not source. `reverseme lua`
reads that chunk and disassembles it: every function, its constants, and its bytecode with operands
resolved.

```
reverseme lua <file.luac> [--func LABEL] [--strings]
```

| Option | Effect |
|---|---|
| (none) | disassemble every function |
| `--func LABEL` | only one function, by its label: `main`, `main.0`, `main.1`, `main.0.2`, … (the `CLOSURE` labels) |
| `--strings` | list the string constants across all functions instead of disassembling |

Exit codes: 0 ok, 1 usage, 2 unreadable / unsupported / malformed chunk.

## What it reads

The dumped-chunk header (signature `\x1bLua`, version, endianness, and the int / size_t / number widths),
then the top function prototype and, recursively, every nested one. For each function it prints a header —

```
main <@addon.lua:0,0> (32 instructions)
0+ params, 12 slots, 0 upvalues, 8 locals, 10 constants, 2 functions
```

— then one line per instruction:

```
PC  [line]  OPCODE   A B C   ; comment
```

The comment resolves what the operands mean: the constant a `LOADK` loads, the name a `GETGLOBAL` /
`SETGLOBAL` / `GETUPVAL` touches, the key of a table access, and the destination of every jump
(`JMP`, `FORPREP`, `FORLOOP`, `TEST`). `RK` operands print the way `luac` does — a constant index `k`
shows as `-k-1`.

The listing is deliberately that of the official `luac -l`, so
you can trust it and cross-check it with a stock Lua toolchain. The one difference is `CLOSURE`: it points
at a readable sub-function label (`; function main.0`) instead of a raw memory pointer, so you can jump
straight to that function with `--func main.0`.

`--strings` is the fast first look at a script: the string constants are the URLs, keys, field names and
messages, so they tell you what a script talks to before you read a single opcode.

## Versions

| Chunk | Read | Listing checked against |
|---|---|---|
| Lua 5.1, 5.2, 5.3 | 32- / 64-bit widths, either byte order, `float` or `double` numbers | `luac -l` of that version |
| Lua 5.4, 5.5 | same; line numbers from the delta + absolute tables | `luac -l` of that version |
| LuaJIT 2.0, 2.1 (`\x1bLJ`) | constants, table templates, FFI integers, jumps marked `=>` | `luajit -bl` (2.1) |

`tests/lua.sh` compiles a set of scripts with every compiler it finds, with and without debug information, and compares
each instruction line. Two deliberate differences: a nested function is a label, not a pointer, and the constants of `MOD`
are shown for 5.1 and 5.2 too (their own `luac` forgets them). LuaJIT 2.0 and big-endian chunks are read by the format's
definition; no such compiler was at hand to compare with.

A game that changed Lua's opcode numbers or header is refused, or shows unknown opcodes. Luau is a different format and is
not read. Everything is plain file reading; nothing is executed, and nothing is written.

## Related

- `hermes` — Hermes (React Native JavaScript) bytecode bundles.
- `cil` — .NET / C++-CLI (Mono, IL2CPP-adjacent) method IL.
