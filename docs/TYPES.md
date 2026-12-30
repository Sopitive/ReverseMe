# ReverseMe — the whole-program type database (`types`)

`reverseme types <module> …` infers struct types for a whole binary: one C struct per
inferred layout, a prototype for every function (which params are struct pointers, to
what), and the types of globals. It runs offline on the PE. Sources live in `src/types/`.

Everything here was measured on 2026-10-09 against `reach_tag_test.exe` (74,029
functions) and `haloreach.dll` (27,449 functions).

## 1. Commands

| Command | What it does |
|---|---|
| `types <m> stats` | Counts (types, fields, params typed, rejected merges), times, peak RSS. |
| `types <m> list [--max N \| --all]` | Types, most fields first. |
| `types <m> show <type\|fn>` | One type's layout with its evidence, or a function's prototype plus the types of its pointer params. |
| `types <m> header [--out types.h]` | Every type as C. Compiles with `clang -target x86_64-pc-windows-msvc -fms-extensions`. |
| `types <m> sigs [--out f]` | One prototype per function. |
| `types <m> dump [--out db.jsonl]` | Machine-readable DB: one JSON line per type (`k:"t"`, fields as `[off,size,kind,flags,pointee,count]`), then one per signature (`k:"s"`, values as `[kind,size,pointee,delta]`). |
| `types <m> facts <fn>…` | The raw per-function facts the solver consumes (no cache, no solve). |
| `types <m> extract` | Only build or load the fact cache. |
| `types <m> import <file.h\|file.json>` | Your own structs for this build (section 8). |
| `types <m> apply <file.json\|file.csv>` | Apply many user types to args, returns, globals, locals. |
| `types <m> set-arg <fn> <aN> "<T>"` / `set-ret <fn> "<T>"` | One argument / the return. |
| `types <m> set-global <g> "<T>"` / `set-local <fn> <vN> "<T>"` | A global (struct or pointer) / a local as `func` names it. |
| `types <m> set-tls-block <index-cell> "struct s_tls *"` | The module TLS block prints as `tls`. |
| `types <m> unset …` / `applied [--json]` / `user-header [--json]` | Remove / list applied types / the user types as C or JSON. |
| `types <m> check [fn…] [--undeclared]` | Accesses that conflict with the user layouts. |

Options: `--jobs N` (fact extraction workers; keep it at 12 or less on this machine),
`--rebuild` (ignore the fact cache), `--any-build-facts` (accept a fact cache written by
another build of the tool: use it when only the solver changed), `-v`.

Consumers: `func|decompile-all|emit|compare <m> … --types` print C with these types
(DECOMPILER.md "Struct types from the type DB", EMIT.md "Results with `--types`"). They load the DB
through `Db::Load`, which honours `REVERSEME_TYPES_ANY_BUILD_FACTS=1` like `--any-build-facts` (safe
while only the printer or the solver changed; dc's IR must be the one the facts came from).

Debug environment variables:
- `REVERSEME_TYPES_NORULES=<mask>` turns anti-collapse rules off (section 4), for A/B runs.
- `REVERSEME_TYPES_TRACE=<RTTI class>` prints merges that push that class past 32 KB.
  `REVERSEME_TYPES_TRACE='*'` prints merges that push any node past 32 KB.

## 2. How it works

1. **Facts** (`Extract.cpp`, `FactCache.cpp`): dc analyses every function bottom-up (callees
   first, forked workers) and its final SSA IR is reduced to facts. A *term* is an abstract
   pointer (a param, a call's return, `&global`, a value loaded from `[term+off]`, a frame
   slot, an array element). Facts say: `[term+off]` is read or written with a size and
   kind, arg *i* of a call is `term+delta`, a loaded value equals another term, a vtable
   address is stored, the function returns a term. Facts are cached on disk per binary
   (`<cache>/<sha16>.tyfacts`): reach_tag_test.exe takes 300 s cold, then 0.2 s.
2. **Solve** (`SolveUnify.cpp`, `SolveFacts.cpp`, `SolveSeeds.cpp`): Steensgaard-style
   unification with offsets (union-find; a node is a struct type variable with a field map).
   Every merge is checked first. Two nodes are not merged when RTTI classes or tag structs
   disagree, when a float meets a pointer, when a seeded field is contradicted, or when
   too many widths clash. The rejection is recorded. Seeds: RTTI vtables label objects
   (a store of a vtable address, and `this` of virtual methods), and tagdefs give exact
   tag struct layouts (tag-group getters return the group's struct).
3. **Build** (`DbBuild.cpp`, `DbBuild2.cpp`): one type for each root node that something
   refers to, plus names, signatures, globals and stats.

## 3. Accuracy against IDA (reach_tag_test.exe)

**Ground truth.** The user's `.i64` has almost no struct types: 219 structs, mostly Win32
and CRT, and 272 functions with a struct-pointer param. So the ground truth is Hex-Rays'
own per-function view of 20,000 randomly sampled non-library functions (15,363 of them
match a DB signature). For each one the export records:
- each param's declared type (pointer or not, float or not);
- every access Hex-Rays prints relative to a param (`*(_DWORD *)(a1 + 16)`, `a1[3]`,
  `a1->x`), with its offset, width, float flag and pointer flag.

How to rerun: copy the `.i64` (never use the original), then run
`tools/types_ida_export.py <copy> ida.jsonl 20000 7` under the idalib venv (about 7 minutes,
50 functions/s), then `types <m> dump --out db.jsonl`, then
`python3 tools/types_score.py db.jsonl ida.jsonl`.

**Metrics**
- *ptr precision/recall*: our pointer params against params that IDA declares as pointers
  or dereferences. Most of the "false positives" are `__int64` params that the function
  only passes on: Hex-Rays can't see that they are pointers, and we can.
- *field recall*: IDA accesses through a param that we place on a field of that param's
  type at the same offset. *width* and *float* check that those fields have the same width
  and floatness.
- *shared-type pairs*: two sampled params that we give the same type, compared at each
  offset that both access. *exact* means same width and kind. *strong conflict* means a
  pointer against a float or a narrower access.
- *giant-typed params*: params whose type has more than 256 fields or is bigger than
  64 KB. *mean fields*: average field count of a typed param's type. Both measure collapse.
- *tag foreign*: fields of exactly seeded tag structs that lie outside every seeded field.
  Tagdefs layouts are exact, so this is a precision measure.

**Before vs after** (before = commit 904437f, which is all rules off; after = defaults):

| metric | before | after |
|---|---|---|
| types | 190,530 | 52,058 |
| fields | 352,354 | 372,619 |
| types with 0 or 1 field | 82.8% | 29.3% |
| RTTI-labelled types (one class split into several) | 6,097 | 2,733 |
| rejected merges | 83,661 | 61,171 |
| param count agrees with IDA | 92.9% | 92.9% |
| pointer precision / recall | 73.8% / 96.3% | 76.5% / 95.2% |
| field recall / width / float | 91.5% / 95.2% / 98.6% | 98.6% / 95.8% / 98.7% |
| shared-type pairs: exact / strong conflict | 91.7% / 0.17% | 91.5% / 0.21% |
| giant-typed params | 13.0% | 4.3% |
| mean fields of a param's type | 204 | 18 |
| tag structs: foreign fields | 6.6% | 1.3% |
| solve time / peak RSS | 2.4 s / 410 MB | 1.6 s / 411 MB |

Two things to keep in mind when reading this table. Field recall went up because a type
now keeps the layout of the struct it really is, so it no longer loses fields to
mismatched merges. The total field count went up because embedding (rule 1) copies a
member's layout into each container instead of aliasing the two. The number of types
that are big in absolute terms (more than 256 fields or more than 64 KB) went from 583 to
1,006. These are mostly real large singletons and containers. Params now rarely point at
them.

## 4. Anti-collapse rules

Each rule has a bit in `REVERSEME_TYPES_NORULES`. Each row below turns ONE rule off and
leaves the rest on, so it shows what that rule is worth. The first row is all rules on.

| bit | rule | types | single% | field recall | giant params | mean fields | tag foreign | rejected |
|---|---|---|---|---|---|---|---|---|
| — | all on | 52,058 | 29.3 | 98.6 | 4.3% | 18 | 1.3% | 61,171 |
| 1 | **EMBED**: an argument that points inside a caller struct (`&obj->member`, `&arr[i]`) copies the callee's layout into the container at that offset. It is not unified. Before this rule, every struct holding a `s_tag_block` collapsed through `tag_block_get_element`. | 43,876 | 32.5 | 93.0 | 13.7% | 155 | 0.9% | 60,565 |
| 2 | **GENERIC**: a param of a function with 8 or more call sites that never reads a fixed non-zero field (it only passes the pointer on, or walks it bytewise) is `void *`. Callers are not bound to it. This covers memcpy-, free- and debug-wrapper-style functions. | 51,637 | 28.8 | 98.6 | 4.9% | 23 | 1.3% | 75,608 |
| 4 | **EXTENT**: a big object (over 16 KB and over 8 times the param's extent) passed as its first member is embedded at +0, not unified. | 51,874 | 29.2 | 98.7 | 5.0% | 22 | 1.3% | 59,454 |
| 8 | **SCALAR/PRUNE**: types are emitted only for roots that something names (a signature, a seed, a global with 2 or more fields, or a pointer field of a kept type). A root whose only evidence is one scalar at +0 becomes `int *` / `float *` / `char *`. | 215,483 | 78.3 | 98.6 | 3.8% | 16 | 1.3% | 61,191 |
| 16 | **VTABLE**: an RTTI vtable global merges only with nodes that look like slot tables (8-byte, non-float fields). The `…_vftable_` giants are gone (4,297 to 8 fields). | 52,041 | 29.3 | 98.6 | 4.3% | 20 | 1.3% | 61,072 |
| 32 | **GLOBALS**: `&g + off` that crosses into the next global some function references belongs to that global. | 51,778 | 29.4 | 98.6 | 4.3% | 18 | 1.3% | 61,094 |
| 64 | **FRESHRET**: allocator returns get a new node per call site. These are returns that are a byte-indexed buffer slot, an import's result, or another allocator's result. `object_create` no longer returns `t_hs_stack_allocate_ret *`. | 51,075 | 29.5 | 98.6 | 4.5% | 19 | 1.2% | 67,447 |
| 128 | **RETEV**: a call's value binds to the callee's shared return node only when that node has evidence. Status-code `rax` no longer joins every caller's phis. | 51,710 | 29.4 | 98.5 | 4.9% | 19 | 1.3% | 69,415 |
| 256 | **SEEDBOUND**: nothing may land outside a seeded `sizeof` (tagdefs). | 53,257 | 28.6 | 98.6 | 4.3% | 18 | 8.9% | 61,032 |
| 512 | **CLASSES**: a derived object passed to a base-class method embeds the base layout, and the two stay separate types. Roots with the same RTTI class or tag struct at +0 are unified when compatible. Inlined ctor chains keep the most derived vtable. | 56,535 | 32.6 | 98.6 | 4.1% | 17 | 1.3% | 61,993 |
| 1024 | ALLOCSIZE (off by default): class sizes come from `p = alloc(N)` sites in a first solve and are used as seeded sizes in a second solve. Only 9 classes get a size on reach_tag_test.exe, and the solve takes twice as long. | — | — | — | — | — | — | — |

(The one-rule-off rows were measured with ALLOCSIZE on. Turning it off moves no metric by
more than 0.1.)

## 5. haloreach.dll

`types haloreach.dll stats --jobs 12`: 27,449 functions, fact extraction 18.9 s (cold,
12 workers), solve 0.5 s, peak RSS 245 MB. 22,592 types (6 seeded: the release DLL has
little RTTI and no tagdefs) and 170,202 fields. 42.2% of params are struct pointers and
25,871 merges were rejected. With all rules off the same run gives 79,883 types and 33,537
rejected merges. `types.h` is 10 MB and compiles with clang.

## 6. Hook API for dc and emit (`src/types/Db.h`)

dc consumes this through `src/dc/EmitTypes.cpp` (`--types`). Beyond the calls below it uses
`declFieldAt(t, off)` / `declSize(t)` (what `types.h` actually declares: a field that overlaps an
earlier one is only a comment there, so dc may name only declared fields), `fieldCType(f)` /
`fieldName(f)` (one element's C type and the member name), and `tlsType()` (the module TLS block,
named `t_tls`, typed from `*(_QWORD *)(__readgsqword(0x58) + tls_index * 8)`).

```cpp
#include "types/Db.h"
types::Inputs in = …;                         // types/CliHook.h fills it (module, names, RTTI, tagdefs)
std::string err;
auto db = types::Db::Load(in, err, /*jobs*/12);   // cached facts + solve (~2 s on reach_tag_test.exe)

// prototypes
const types::Signature* s = db->signature(fnRva);          // nullptr: dc did not analyse fn
for (auto& p : s->params) db->cType(p);                    // "c_cui_widget *", "int *", "void *", "float", "__int64"
int t = db->paramPointee(fnRva, 0, &delta);                // struct type id of param 1 (-1: none); delta = interior offset
// fields: what is at [param + off]?
const types::Field* f = db->fieldAt(t, delta + off);       // innermost field covering the byte, or nullptr
if (f && f->off == delta + off) db->cFieldDecl(*f);        // "float field_10", "struct t_y *field_18", seeded names
// a field holding a pointer: f->kind & K_PTR, f->pointee (type id, -1 = scalar/void), f->pointeeDelta,
//   f->ptKind/ptSize when it points at a scalar
// globals whose address is used as a struct: db->global(rva)->type
// names: db->cName(t) is a C identifier, unique per DB; db->header() is the whole types.h
```

Rules for consumers:
- **Type ids** are dense indices and are stable only within one DB build (same binary,
  facts and seeds). Persist **names**, not ids. Names come from RTTI classes, tag structs,
  function names (`t_<fn>_a<N>`, `t_<fn>_ret`) and global names. They change when those
  names change.
- **Interior pointers.** `ValType::delta` and `Field::pointeeDelta` say that the pointer
  points `delta` bytes into its type. dc should print `(T *)((char *)p - delta)`, or index
  fields at `delta + off`.
- **`void *` is deliberate** when `pointee == -1 && tKind == 0`. The param is generic or has
  no evidence. Don't invent a struct for it.
- **Fields with `F_CONFLICT`** carry two kinds of evidence (`note` says which). Print the
  dominant width and leave the cast to the use site.
- **Two-phase.** The facts are extracted by dc *without* the DB, so dc never needs the DB
  to produce facts. A dc pass that consumes the DB runs after `Db::Load`, and dc's
  summaries are not invalidated by it.
- **Cache.** `Db::Load` reuses `<cache>/<sha16>.tyfacts` only when the tool build is the
  same. Any rebuild of the binary re-extracts the facts (300 s on reach_tag_test.exe), and
  `--any-build-facts` (`ExtractOptions::anyBuild`) skips that while only the solver changes.
  A dc change that alters the IR must not be used with `anyBuild`.

## 7. Known limits

- **What shows in dc's output** (`--types`). Wrapper functions that return a callee's pointer
  unchanged often get no return type (`return (__int64)sub_180788974(…)`), some 8-byte
  params used as indexes are typed as struct pointers (`(__int64)a2 * 0x1AC`), and fields read
  with another width or kind than the DB's dominant one keep the cast form. These are most of
  the `(__int64)` / `(char *)` casts counted in EMIT.md. Not addressed in `dctypes`: the
  `c_cui_widget` over-merge below (a solver change, scored with `tools/types_score.py`).

- **Context-insensitive.** One type per param or return. A function that really takes
  different structs (unions, `void *` that the function still dereferences) unifies its
  callers. The GENERIC rule catches only the case where the function never reads a field.
- **No subtyping.** Base and derived classes are separate types, and the base layout is
  copied into the derived type (CLASSES). Two siblings that both reach one base-method
  `this` keep that `this` as the base type.
- **Large real singletons look like giants.** Network sessions, cache-file builders and
  game-engine globals span hundreds of KB. 4.3% of typed params still point at a type with
  more than 256 fields or bigger than 64 KB. `c_cui_widget` (0x817F5, 993 fields) is still
  over-merged. Its far fields arrive through unlabelled nodes that join the class later.
- **RTTI classes have no sizeof.** Only tag structs have exact sizes. ALLOCSIZE finds 9
  class sizes from `alloc(N)` sites. A size from data-array strides would bound many more.
- **Ground truth is local.** Hex-Rays only sees one function at a time, so the IDA
  metrics can't judge merges between functions directly. The tag-struct metric is the
  only exact whole-program check. RTTI classes can't be scored: the `.i64` has no class
  structs.
- **29% of types have 0 or 1 field.** Most are RTTI classes seen only through their
  vtable, or params read at one non-zero offset.
- **Tagdefs coverage.** 4 group structs are `tag-partial`: their layout stops at the
  first field the tagdefs reader can't size. Foreign fields are only counted for exact
  structs.

## 8. User-supplied types (`import`, `apply`, `set-*`, `check`)

Types from an IDA database / Ghidra program arrive through `reverseme import` (`src/import/`, docs/release/IMPORT.md): `TypeBuild.cpp` maps the
database's C type strings (`TypeMap*.cpp`), builds the `reverseme-usertypes-1` JSON, parses it with `ParseUserTypesJson` and merges it with
the stored set by name (`TypeMerge2.cpp`); `ApplyProtos.cpp` fills `UApplied` the way `set-arg|set-ret|set-global` do.

The inferred DB names fields `field_1CC`. When you know the real structs, write them down and
import them; `func`, `decompile-all` and `emit` then print your names. Code: `src/types/User*.cpp`
(model, C-subset parser, JSON, store, verbs, `check`), `src/types/DbUser.cpp` (the overlay),
`src/dc/EmitUser*.cpp` (the printer). Recipe: `reverseme howto user-types`.

**Store.** One set per build, keyed by the binary's sha256 like the names (NAMES.md §1):
`<annotation store>/usertypes/<sha16>.types.json` (the structs, origin `user`) and
`<sha16>.applied.json` (what is applied where). Both carry the full sha256 and are refused for
another build. `import` replaces that build's types and nothing else; applied entries that no
longer name an imported type are kept and reported as stale. `REVERSEME_ANNOT_DIR` /
`REVERSEME_ROOT` redirect it like the rest of the store (use them for tests).

**The C subset** (`import x.h`): `#pragma pack(push, 1)` (outside pack(1) the MSVC natural
alignment applies and implicit padding is reported), explicit gaps `uint8_t _pad_<hex>[N]` (any
member named `_pad*`, `__pad*`, `pad_*`, `padding*`; they become gaps and are never printed),
stdint / MSVC / Hex-Rays scalars (`int32_t`, `unsigned long long`, `DWORD`, `_QWORD`, `bool`,
`float`, `double`), pointers (`struct s_x *`, `void *`, `T **`, function pointers as `void *`),
1-2D arrays (sizes may be `#define NAME <number>` or `N * M`), nested structs and arrays of
them, anonymous unions/structs (members reached without a name), `typedef`s of scalars and
structs, `struct s_base base;` as the first member (a derived type), forward declarations.
Skipped with a note: `#include`, other `#define`s, comments, prototypes, `extern` variables,
other macro calls. Bitfields are kept as unnamed storage (a gap). Checked: every
`_Static_assert` / `static_assert` of `sizeof(T) == N` or `offsetof(T, a.b) == N` and every
`*_ASSERT_SIZE(T, N)` / `*_ASSERT_OFFSET(T, f, N)`; a mismatch refuses the import
(`--force` stores anyway). The JSON form (`import x.json`, also what `user-header --json`
prints) lists `structs` with `name`, `size`, `union`, `base` and `fields` of `{name, off, type,
dims}` or `{off, anon: {union, size, fields}}`, plus `typedefs`, `aliases` and `asserts`.
`user-header` prints C that imports back to the same layout (gaps as `_pad_<hex>`).

**Applying.** `set-arg <fn> a2 "struct s_x *"`, `set-ret`, `set-global <rva|VA|dword_X> "<T>"` (a
struct value or a pointer global), `set-local <fn> v3 "<T>"` (the name `func` prints),
`set-tls-block <index-cell> "struct s_tls *"` (scalar and pointer-to-scalar types need no import first; a local or
argument renamed with `localname` may be given by its new name), `unset <fn> [aN|ret|vN|all]` / `unset global
<g>` / `unset tls` / `unset all`. `apply` takes many at once: JSON `{"args":[{"fn":"0x1381C",
"arg":"a1","type":"struct s_data_iterator *"}], "rets":[…], "globals":[{"rva":…,"type":…}],
"locals":[{"fn":…,"var":"v3","type":…}], "tls":{"index":"0xC17B18","type":"struct s_tls *"}}`
or a flat array of records with a `kind`; CSV with a header row (columns `kind`, `fn` /
`function` / `rva`, `arg`, `var`, `type`; `kind` may be omitted when `arg` or `var` says it).
Arguments are `a1`, `arg1` or 1-based numbers. Rejected records are listed (exit 1).

**Pinned.** The solver never sees user types: they are appended to the DB after the solve
(`Db::attachUser`, origin `user`), so nothing can merge, rename or resize them. An inferred type
with the same name is renamed `<name>_inferred`. `list` / `show` / `dump` / `header` include them
(`show` prints the members as written, anonymous aggregates inline; `show <fn>` adds `user: aN
is T` lines). `header` prints the user section first, then `// ---- inferred types`.

**Printing** (`func`, `decompile-all`, `emit`; no `--types` needed, `--no-user-types` turns it
off; with `--types` they win over the inferred types). The field set is closed:
- an access that is exactly a member (width and int/float kind) prints as it: `p->a.b[3].x`,
  `g.window_bounds.y0` for a struct global, `*p` / `p[i]` for a scalar pointer;
- one inside a member, or of another width or kind, is a cast of that member:
  `*(_QWORD *)&v2->x`, `*(_WORD *)((char *)&p->flags + 2)`;
- one in padding or past the end stays raw, through the still-typed pointer:
  `*(_DWORD *)((char *)a1 + 0x2B4)`;
- the member's own C type is its signedness: a cast is added only where dc needs the other one
  (a widening, a compare, a shift or division), never where only the bits matter.
Variable indexes: `base + i*sizeof(T)` (with `i*24` written as `(i + i*2) * 8` too) prints as
`base[i]` / `&base[i]`, `p + k + i*stride` over an array member as `p->arr[i]`, and `p + n*sizeof(T)`
as `p + n` (`++p` for a step of one).

**Propagation.** Typed params, returns, pointer members, globals and the TLS block type every
pointer they reach in the printer: `v1 = a1->array` makes `v1` an `s_data_array *`, a local
passed to a typed parameter or returned from a typed function takes that type, and a local
stored into a typed pointer member takes the member's type. A user type wins over the cast count
unless a definition of the variable is integer arithmetic or an untyped call/load next to a
typed one (one register reused for two things).

**TLS block.** `set-tls-block 0xC17B18 "struct s_tls *"` makes
`*(_QWORD *)(__readgsqword(0x58) + tls_index * 8)` print as `tls` (only when the index read is
that cell), so `tls->players->data[a1].unit_handle` resolves. Compilable output (`emit`) prints
`RM_TLS(dword_180C17B18)`; `types.h` defines the macro.

**`check`** walks the fact cache: a term is typed from typed params, typed globals, the TLS
block, typed callee returns, typed callee params it is passed to, and through typed pointer
members and arrays. Each access on a typed term is classified: `width` (at a member's start,
another width), `misaligned` (inside a member), `past-end`, `kind` (int vs float), and with
`--undeclared` the accesses in padding. Exit 1 when there are conflicts.

**emit** writes the user section into `types.h` (plus the `RM_TLS` macro), uses user types in
every prototype (`protoFor` too), and declares each typed global as
`union rm_u_<name> { <raw bytes>; <user type> v; }` with `#define <name> (<name>_u.v)`, so the
initial bytes stay in `globals.c` and the typed view is what dc printed.

**Example** (haloreach.dll with `tests/usertypes/haloreach_types.h`, 20 structs; `apply.json`,
`apply.csv` and the TLS rule; function names from the store):
```c
__int64 __fastcall GetNextEntry(__int64 a1)                          // before
  v1 = *(_QWORD *)a1;
  v2 = sub_180013950(v1, *(_DWORD *)(a1 + 0xC) + 1);
    v4 = *(_QWORD *)(v1 + 0x20) * (int)v2 + *(_QWORD *)(v1 + 0x50);
void *__fastcall data_iterator_next(s_data_iterator *a1)             // user types
  v1 = a1->array;
  v2 = data_array_next_index(v1, a1->absolute_index + 1);
    v4 = v1->data + v1->element_size * (int)v2;

  *(_DWORD *)(a1 + 0x30) = *(_DWORD *)(*(_QWORD *)(__readgsqword(0x58) + (unsigned __int64)dword_180C17B18 * 8) + 0x28);
  a1->owner_thread_index = tls->thread_index;                       // memory_region_try_lock

  v1 = *(_DWORD *)(*(_QWORD *)(*(_QWORD *)(*(_QWORD *)(*(_QWORD *)(__readgsqword(0x58) + …) + 0x10) + 0x50) + ((unsigned __int16)a1 + (unsigned __int16)a1 * 2) * 8 + 0x10) + 0x1CC);
  v1 = tls->object_headers->data[(unsigned __int16)a1].object->parent_object;   // 0x53B88
```
The acceptance texts are `tests/usertypes/expected/*.c`; `tests/usertypes.sh` checks them.

**Measured** (2026-10-11, haloreach.dll, whole-binary `decompile-all`, 23 applied types + TLS):
6,751 of 33,550 functions print differently; raw `*(T *)` dereferences 541,629 -> 521,528;
`->` member accesses 63 -> 11,166 plus 57 `g.member` on a struct global; 6,574 TLS block reads
print as `tls` / `RM_TLS(...)`; 6,861 locals get a user pointer type. `emit --compile` with them:
33,550 / 33,550 functions compile. `types haloreach.dll check` reads 30,787 accesses on
user-typed pointers in 7,029 functions in 0.5 s (warm fact cache): 416 width, 83 misaligned,
7,961 past the end (the test `s_tls` declares only 0x50 bytes), 255 int/float kind, 9,027 in
padding. Without user types every verb prints what it printed before (342-function corpus with
and without `--types`, the IR, a 117-function haloreach.dll sample, `types header/show/list`, and
the whole-binary `decompile-all` + `emit` tree).

**Imported prototypes.** `import --from ida|ghidra` also stores the declared signature (`UApplied::protos`: names, the
database's type spelling with `const`, calling convention, `void`). `func` prints it (`src/dc/EmitSig.cpp`): signature,
parameter names, `void` returns (`UserVoidFix`: backward liveness drops the result of a call nobody reads; `FoldTailReturn`
turns `if (c) return; REST` into `if (!c) { REST }`), member updates `+=` / `++`, `*((T *)p + n)` through a user `void *`,
and the Hex-Rays local names. Compilable output (`emit`, `decompile-all`, `--compilable`) ignores all of that except the typing.

**Limits.** User types never feed the solver: an inferred type the user struct corresponds to
stays a separate type in functions nothing typed reaches. Types flow inside a function and one call
up (a typed callee parameter types the caller's argument variable, and an untyped parameter handed to one takes its
type in readable output); nothing types a callee from its callers unless `--propagate-types` is given (a derived table,
`<sha16>.flow.json`, computed by running the printer over the typed functions and what their pointers reach). Interior pointers (`&p->objects[0].position` used to reach the rest of
the object) keep the member's type, so the neighbouring fields print raw. Frame structs (a
`s_data_iterator` on the stack) are not typed. Scalar types on parameters and returns change
only the prototype text, and only when their width and float-ness match dc's.
