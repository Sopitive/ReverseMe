# The type database and user-supplied types (`types`)

`reverseme types <module> ...` infers struct types for a whole binary offline: one C struct per
inferred layout, a prototype for every function (which parameters are pointers to which struct),
and the types of globals. You can add the structs you know (`import`) and say where they apply
(`apply`, `set-*`); they win over the inferred ones. The decompiler prints them (`p->player_index`
instead of `*(_DWORD *)(p + 0x1CC)`), and `emit` writes them into `types.h`.

## 1. Commands

| Command | What it does |
|---|---|
| `types <m> stats` | Counts (types, fields, typed parameters, rejected merges), times. The first run extracts the per-function facts (minutes on a large binary) and caches them; later runs take seconds |
| `types <m> list [--max N \| --all]` | Types, most fields first |
| `types <m> show <type\|fn\|global>` | One type's layout with its evidence, or a function's prototype and the types of its pointer parameters |
| `types <m> header [--out types.h]` | Every type as C (compiles with `clang -target x86_64-pc-windows-msvc -fms-extensions`) |
| `types <m> sigs [--out f]` | One prototype per function |
| `types <m> dump [--out db.jsonl]` | Machine-readable: one JSON line per type, then one per signature |
| `types <m> facts <fn>...` | The raw per-function facts the solver consumes |
| `types <m> import <file.h\|file.json>` | Your own structs for this build (section 3) |
| `types <m> apply <file.json\|file.csv>` | Apply many user types to arguments, returns, globals, locals |
| `types <m> set-arg <fn> <aN> "<T>"` / `set-ret <fn> "<T>"` | One argument / the return |
| `types <m> set-global <g> "<T>"` / `set-local <fn> <vN> "<T>"` | A global (struct or pointer) / a local as `func` names it |
| `types <m> set-tls-block <index-cell> "struct s_tls *"` | The module's thread-local block (section 4) |
| `types <m> unset ...` / `applied [--json]` / `user-header [--json]` | Remove / list what is applied / print the user types as C or JSON |
| `types <m> check [fn...] [--undeclared]` | Accesses that conflict with the user layouts |

Options: `--jobs N` (fact extraction workers), `--rebuild` (ignore the fact cache),
`--any-build-facts` (accept a fact cache written by another build of the tool), `-v`.

`func`, `decompile-all`, `emit` and `compare` take `--types` to print the inferred types. Without
`--types` they still print your user types; `--no-user-types` turns those off, with or without
`--types`. The inferred types are named `t_<function>_a<N>` (parameter N of a function),
`t_<function>_ret`, `t_g_<address>` (a global), or after the RTTI class / tag struct they were
anchored to. Their members are `field_<hex offset>`.

## 2. How the inference works, and its limits

Every function is analysed bottom-up and reduced to facts: `[term + off]` is read or written with a
size and kind, argument N of a call is `term + delta`, a vtable address is stored here. A Steensgaard
style unification (union-find with offsets) merges terms that are the same object; a merge is
refused when RTTI classes disagree, when a float meets a pointer, when a seeded field is
contradicted, or when too many widths clash. RTTI vtables and exact tag-struct layouts seed names
and sizes. A set of anti-collapse rules keeps unrelated objects apart (a callee that only passes a
pointer on is `void *`; a member passed as an argument embeds the callee's layout in the container
instead of being merged).

* One type per parameter or return: a function that really takes different structs unifies its
  callers' types.
* No subtyping: a base class layout is copied into each derived type.
* Large singletons (sessions, global state) look like giants. Types with 0 or 1 field are usually
  classes seen only through their vtable.
* `void *` is deliberate when a parameter is generic or has no evidence.

## 3. User-supplied types

Write the structs you know and import them. They are stored per build (keyed by the binary's SHA-256,
like names) in the annotation store: `<store>/usertypes/<sha16>.types.json` (the structs) and
`<sha16>.applied.json` (what is applied where). `REVERSEME_ANNOT_DIR` / `REVERSEME_ROOT` redirect the
store.

```
reverseme types mylib.dll import my_types.h          # the structs
reverseme types mylib.dll apply my_apply.json        # where they apply
reverseme types mylib.dll set-arg 0x1381C a1 "struct s_data_iterator *"
reverseme func mylib.dll 0x1381C                     # prints a1->array, a1->max_count ...
```

**The C subset** `import` reads: `#pragma pack(push, 1)` (outside pack(1) the MSVC natural alignment
applies and implicit padding is reported), explicit gaps `uint8_t _pad_<hex>[N]` (members named `_pad*`,
`__pad*`, `pad_*`, `padding*` become gaps and are never printed), stdint / MSVC / Hex-Rays scalars,
pointers (`struct s_x *`, `void *`, `T **`; function pointers as `void *`), arrays of one or two
dimensions (sizes may be `#define NAME <number>` or `N * M`), nested structs and arrays of them,
anonymous unions and structs, `typedef`s of scalars and structs, `struct s_base base;` as the first
member (a derived type), forward declarations. Skipped with a note: `#include`, other `#define`s,
comments, prototypes, `extern` variables. Bitfields are kept as unnamed storage.

**Checked on import:** every `_Static_assert` / `static_assert` of `sizeof(T) == N` or
`offsetof(T, a.b) == N`, and `*_ASSERT_SIZE(T, N)` / `*_ASSERT_OFFSET(T, f, N)`. A mismatch refuses
the import (`--force` stores anyway). The JSON form (`import x.json`, what `user-header --json` prints)
lists `structs` with `name`, `size`, `union`, `base` and `fields` of `{name, off, type, dims}` or
`{off, anon: {union, size, fields}}`, plus `typedefs`, `aliases`, `asserts`. `user-header` prints C that
imports back to the same layout.

**`apply`** takes JSON
`{"args":[{"fn":"0x1381C","arg":"a1","type":"struct s_x *"}], "rets":[...], "globals":[{"rva":...,"type":...}],
"locals":[{"fn":...,"var":"v3","type":...}], "tls":{"index":"0xC17B18","type":"struct s_tls *"}}`
or a flat array of records with a `kind`, or a CSV with a header row (columns `kind`, `fn` / `function` /
`rva`, `arg`, `var`, `type`). Arguments are `a1`, `arg1` or 1-based numbers. Rejected records are listed
(exit 1).

**Pinned.** The solver never sees user types: they are appended after the solve, so nothing can merge,
rename or resize them. An inferred type with the same name is renamed `<name>_inferred`.

**Printing.** The field set is closed:

* an access that is exactly a member (width and int/float kind) prints as it: `p->a.b[3].x`,
  `g.window_bounds.y0` for a struct global, `*p` / `p[i]` for a scalar pointer;
* one inside a member, or of another width or kind, is a cast of that member: `*(_QWORD *)&v2->x`;
* one in padding or past the end stays raw through the typed pointer: `*(_DWORD *)((char *)a1 + 0x2B4)`;
* the member's own C type is its signedness: a cast appears only where the other one is needed.

A variable index `base + i * sizeof(T)` prints as `base[i]` / `&base[i]`; `p + n * sizeof(T)` as
`p + n`. `types <m> check` lists the accesses in the module that conflict with your layouts (a
width clash, a read past the end) so you can correct a struct.

**Signatures and local names (readable output).** When the prototypes come from an `import` (IDA / Ghidra database), `func`
prints them as the database spells them: `void __fastcall C::m(c_bitstream *packet, int n, const void *p)` with the C++ name as
written, `const`, the calling convention and the parameter names (used in the body). A declared `void` return drops the
`return v;` and the result variables nothing reads. A `void *` parameter prints raw accesses as `*((_DWORD *)p + 2)` and
`(char *)p + 13`; a member updated in place prints `p->m += 4` / `++p->m`; a struct pointer given to an integer parameter
prints `(__int64)p`. Locals are named like Hex-Rays names them: a variable loaded from a member takes the member's name
(`accumulator_bit_count = packet->m_bitstream_data.accumulator_bit_count;`), the returned one is `result`, a local that meets a
declared scalar (a callee's parameter, a member) takes its signedness; the first variable that earns a name keeps it and later
ones stay `vN`. This applies to functions with a declared prototype or a user-typed pointer; `--no-name-locals` keeps `vN`
everywhere. `emit` / `decompile-all` (compilable output) keep C identifiers and dc's own names: `C__m`, `a1`, `v1`.

**`--propagate-types`** (`func`, `decompile-all`, `emit`): types flow down as well. The printer is run over the functions
you typed and everything their typed pointers reach; a callee argument that every typed caller passes as the same user
struct pointer (and nobody typed) gets that type, in the callee's signature and in the callers. The derived table is stored
beside the user types (`<sha16>.flow.json`, stamped with a checksum of the types and applied files, so a stale file is
recomputed) and costs one pass over the typed functions the first time. Conflicting callers leave the argument alone.

## 4. The thread-local block

Engines often keep per-thread state in one block read as
`*(_QWORD *)(__readgsqword(0x58) + tls_index * 8)`, where `tls_index` is a plain global. The inferred
database types that block as `t_tls` (a struct pointer in `--types` output). If you know the layout,
`set-tls-block <index-cell> "struct s_tls *"` makes it print as `tls` (`tls->players->data[a1]`), and
`types.h` defines `RM_TLS(idx)` for compilable output. `emit --target msvc` turns both forms into
`extern __declspec(thread)` variables (`reverseme docs emit`, "Thread-local variables").

## 5. Environment

| Variable | Effect |
|---|---|
| `REVERSEME_TYPES_ANY_BUILD_FACTS=1` | like `--any-build-facts`: accept facts written by another build of the tool |
| `REVERSEME_ANNOT_DIR`, `REVERSEME_ROOT` | where the user types are stored |

`reverseme help types` has the full command reference and `reverseme howto user-types` a worked
recipe.

Your structs, enums and typedefs already live in an IDA database or a Ghidra program? `reverseme import <module>
--from ida|ghidra|file` maps them into this store (absolute offsets, enums as integer typedefs, bitfields as
storage integers, function pointers as `void *`) and applies the prototypes: `docs/IMPORT.md`,
`reverseme howto move-from-ida-ghidra`.
