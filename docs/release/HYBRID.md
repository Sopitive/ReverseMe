# Incremental module takeover: `hybrid`

Rebuilding a whole module and seeing what fails is the wrong first step on anything but a small one.
`hybrid` instead takes over a module one or a few functions at a time, on a copy: compile a function's
source (decompiled, hand-edited, or both) and write it over the original function's own byte span. The rest
of the module stays exactly as it was. Run it again later with more functions to take over more; the
original is never touched unless you say so explicitly.

```
reverseme hybrid <module> <function>[,<function>...] --src <file.c>
                 [--out <path>] [--syms <tsv>] [--map <file>] [--apply] [--json]
```

- `<function>` is one or more names `func`/`names` already knows for this module.
- `--src <file.c>` is a C file defining at least those functions; other functions in it are ignored.
- `--out <path>` is where the patched copy is written. Default: the module's own name with `.hybrid`
  before its extension, beside the original. The original is never overwritten without `--apply`.
- `--syms <tsv>` (an `emit` tree's `syms.tsv`) resolves a global variable the source reads or writes, and a
  DLL import it calls, to their real addresses in the module -- a function produced the normal way
  (`decompile-all` + `emit`) already has one. `--map <file>` (an `lld-link /MAP`) is a fallback for the
  globals only, when there is no `emit` tree at all.

## What it does with each function

Tried in this order, automatically:

1. **In place** -- the recompiled function (plus any of its own trailing padding) fits where the original
   lived. Same entry address, no jump at all.
2. **Continuation** -- it doesn't fit, but its first basic block(s) do. That head stays at the original
   address and falls through into a jump to the rest, which lives in newly appended executable space.
3. **Hook** -- not even the first basic block fits. The entry becomes a 5-byte jump straight to the whole
   recompiled function there instead.

A function can also be refused outright: too small for even a 5-byte jump, needs its own exception handler,
has more than one piece, or something elsewhere jumps into its middle. A refusal is reported with the
reason, and that function is left untouched.

Before writing anything, every named function -- not just the ones that changed -- is checked: a byte-diff
against the original (only the spans this run owns may differ), the rebuilt exception table must stay
sorted, and every rebuilt piece of unwind data must decode cleanly. Any of that failing refuses to write the
output at all, rather than write a broken copy.

## Output

The text report lists each function's outcome and, on success, where the patched copy was written. `--json`
gives one line: `{"module":...,"out":<path or null>,"functions":[{"name":...,"status":...,"strategy":...,
"bytes":[...],"reason":[...]|null}, ...]}`; `out` is `null` whenever nothing was written.

## Projects: many functions, grouped into classes, kept across runs

The one-shot form above takes a function list fresh every call. A project keeps it instead, and enforces one
rule throughout: **a function must belong to a class, and the class must already exist.** There is no way to
add a loose function. A class is just a name you choose -- a real C++ class/struct if the function is a
method and you know it, any grouping otherwise (a subsystem, a file the original source probably had) --
and it's one shared, hand-editable source file, so several functions end up in one file the way real source
would have them.

```
reverseme hybrid project init      <project-dir> <module> [--dll <path>]
reverseme hybrid project class-add <project-dir> <name> [--desc TEXT]
reverseme hybrid project add       <project-dir> <class> <function> [<function> ...]
reverseme hybrid project status    <project-dir> [--json]
reverseme hybrid project build     <project-dir> --out <path> [--apply] [--json]
```

`build` compiles every class and patches all of them into one output together. A function in one class
calling a function in a different class -- or one not in the project at all -- resolves to its real address
regardless of which file compiled it. The project also keeps a real `emit` tree (`<project-dir>/decomp/`)
over every function ever added, regenerated each time one is: the path to a full decompile project is to
keep adding until it covers most of the module, then decompile the whole thing and move on to a full
rebuild, with each class's source as that tree's per-function overrides.

## Current limits

- No per-function original/lifted/edited/verified/failed history beyond which class a function is in, and
  no `edit`/`revert`/`promote` for a project.
- Free space inside the original module (a dead stretch of padding, a removed function's old bytes) is not
  reused yet -- overflow always goes to freshly appended space.
- A 64-bit absolute pointer needing a new base relocation is refused rather than silently miscompiled.
- The refusal for something elsewhere jumping into a function's middle only fires when a census was built
  for the whole module first (`emit --bytes none --bytes-eh all --link`). Without one, check by hand before
  trusting a function picked from a real module: `reverseme callers <module> <addr>` should show only real
  `call` sites, and `reverseme ripxref <module> <addr>` should show no reference to any OTHER address inside
  the function's span.
- A function whose decompiled source calls `__indirect_jump` (a computed tail-jump switch the original
  compiler built as a jump table) is NOT safe to take over: that macro compiles to a real function-pointer
  call, not a true tail jump, which changes what happens when the jump target tries to return. Nothing here
  detects this -- it builds and passes every check anyway. Treat it as unsafe regardless of what the tool
  reports.

## Example

```
reverseme hybrid mylib.dll ht_edit --src fixed.c --out mylib.hybrid.dll
reverseme hybrid mylib.dll fn_a,fn_b,fn_c --src lifted.c --syms emit_out/syms.tsv --json

reverseme hybrid project init myproj mylib.dll
reverseme hybrid project class-add myproj UI --desc "render frame / HUD"
reverseme hybrid project add myproj UI PushFrame,DrawCursor
reverseme hybrid project build myproj --out mylib.hybrid.dll
```
