# ReverseMe — usage guide (Linux)

ReverseMe is a native static + live reverse-engineering CLI for Windows x64 PE binaries
(haloreach.dll, reach_tag_test.exe, halo4.dll, groundhog.dll, MCC, UE games…). It works
offline against the PE on disk. It doesn't need IDA, Ghidra, a bridge or an attach step.

Every example below was run on 2026-10-09 against the real binaries. The timings are wall
clock on this machine with a warm cache. Output is trimmed (`…`) but never edited.

The binary documents itself: `reverseme` (overview), `reverseme help [verb|topic]`,
`reverseme howto [task]`, `reverseme apropos <words>`, `reverseme docs`; the same text is in
[COMMANDS.md](COMMANDS.md).

Other docs: [NAMES.md](NAMES.md) (function names: where they live, import/export) ·
[TYPES.md](TYPES.md) (whole-program type database: `types <module> stats|show|header|sigs|dump`, accuracy vs IDA, the `types::Db` API for dc/emit) ·
[LIVE.md](LIVE.md) (attach/read/bp/hook/call on a running Wine/Proton process) ·
[VERB_PARITY.md](VERB_PARITY.md) (Windows vs Linux, verb by verb) ·
[SIGS.md](SIGS.md) (library signatures: name statically linked CRT/STL functions, FLIRT-like) ·
[release/SDK.md](release/SDK.md) (`sdk`: find every statically linked library in a binary (Havok, FMOD, OpenSSL, the C runtime, unknown ones), name what the library data allows, carry names over from another binary, lift it out as decompiled files, and list the game code that is left to rebuild) ·
[release/CLASSES.md](release/CLASSES.md) (`class` / `classes --members`: which function belongs to which class and in what role (ctor, virtual slot, method), found from RTTI, constructors, calls and names, corrected by you with `class assign`; `func` shows `// class c_foo (ctor)`; `class infer --eval` measures the inference) ·
[release/WINAPP.md](release/WINAPP.md) (`inventory` / `reg` / `winmd` / `com` / `appx` / `token` and `db --winapp`: follow a Windows service, WinRT class or COM server from an OFFLINE Windows install to the DLL that implements it) ·
[SQL.md](SQL.md) (`db` / `sql`: the whole analysis as a read-only SQLite database, one query instead of many verbs; `ledger_v`, the per-function rebuild ledger) ·
[release/XEX.md](release/XEX.md) (Xbox 360 `.xex` executables: `xex info|extract|imports|exports`, every verb on a `.xex`, and `names import-map` for the linker `.map`: names, object files, decorated names) ·
[RESOURCES.md](RESOURCES.md) (`resources`: PE version info, manifest, string tables, icons, Rich header) ·
[FULL_DECOMP_PLAN.md](FULL_DECOMP_PLAN.md) · [EMIT.md](EMIT.md) (whole-binary decompile → compiling C) · DECOMPILER.md / DECOMP_SCORECARD.md (decompiler
output, compare against IDA/Ghidra — being written).

---

## 1. Setup in 60 seconds

| What | Where |
|---|---|
| Binary | `~/repos/reverseme/build/rm`. **Always invoke it as `build/reverseme`** (a symlink to `rm`): a command line starting `build/rm` is treated as a delete by the permission rules. |
| Build | `cd ~/repos/reverseme && bash build.sh` (about 2 min). `RM_BUILD_DIR=<dir>` builds elsewhere, e.g. for a git worktree. |
| Store | `~/repos/reverseme/.reverseme/` holds `annotations/` (names, tags), `cache/` (analysis index), `profile` and `dllpaths.txt` (where modules live). |
| Logs | Each run prints `[ReverseMe] store: <path>  (why)` and `[ReverseMe] names: <module> sha … store=N project=N export=N` on **stderr**, so stdout and `--json` stay clean. **If you see `sub_`/`FUN_` where you expect names, read those two lines first.** |

**You can run it from any directory.** The store is found by walking up from the binary to
the nearest `.reverseme/` that holds annotations. `REVERSEME_ROOT=<dir>` overrides this.
That override is needed when you run a binary built inside a git worktree outside the repo.

**Modules are named, not pathed.** `func haloreach.dll …` finds the file through:
1. `.reverseme/profile` (`dll=<abs path>` lines);
2. `.reverseme/dllpaths.txt` (basename → path; it **remembers every `--dll` you pass**);
3. the built-in search roots.

Known today:

```
reach_tag_test.exe   ~/repos/reverseme/bins/reach_tag_test.exe   (IDA db: same dir, .i64)
haloreach.dll        /path/to/SteamLibrary/steamapps/common/Halo The Master Chief Collection/haloreach/haloreach.dll
halo3.dll halo4.dll groundhog.dll   same MCC dir, <game>/<game>.dll
MCC-Win64-Shipping.exe              …/Halo The Master Chief Collection/MCC/Binaries/Win64/
HaloCampaignEvolved.exe (UE 5.5)    /path/to/CE_binary_baseline/build_24439566/
tool.exe (HCEEK)                    /path/to/SteamLibrary/steamapps/common/HCEEK/
halo4_tag_test.exe                  /path/to/games/Program Files (x86)/Steam/steamapps/common/H4EK/
```

`--dll <path>` analyses any other file and adds it to `dllpaths.txt`. Note that this also
**replaces** the remembered path for that basename, so pointing it at an old build changes
what `haloreach.dll` means for later runs. Only a `--dll` you type records: `builddiff
--a/--b`, `diffreach --dll-a/--dll-b`, on-demand index builds and the sub-commands `ask`
runs use one-shot paths, and next-step hints never contain `--dll`.

### Addressing: every verb accepts the same forms

| Form | Example | Meaning |
|---|---|---|
| `module+rva` | `haloreach.dll+0x45814` | relative to the image base |
| `module rva` | `haloreach.dll 0x45814` | the same thing as two arguments |
| `module va` | `haloreach.dll 0x180045814` | a value ≥ the image base is a VA |
| `module name` | `haloreach.dll Player_SetUnit` | any name the [name provider](NAMES.md) knows (case-insensitive; a miss suggests close matches) |
| auto names | `sub_180045814`, `FUN_180045814`, `g_180A28D40` | the forms the tool prints, pasted back |
| `name+off` | `Player_SetUnit+0x1C` | an offset into a named function |
| file offset | `addr haloreach.dll file:0x44C14` | `addr` only |

`addr` converts between all of them:

```
$ reverseme addr haloreach.dll 0x180045814                                  [0.07s]
  RVA 0x45814   VA 0x180045814   file offset 0x44C14
  section .text (va 0x1000, vsize 0x91CD0C, rawsize 0x91CE00, ptr 0x400, R-X)   rva->file -0xC00
```

### Global flags

- `--out <file>` / `-o` writes stdout to a file. Use it for big decompiles instead of shell
  redirection. A verb that declares its own `--out` keeps it: `calltree` / `symbols tree`
  (direction: callees) and `decompile-all` / `emit` (output directory). `--out-file <file>`
  is the redirect on every verb, including those.
- `--json` gives one machine-readable document. It works on reach, diffreach, guards,
  whyreached, callsites, xref, cases, ripxref, bytesearch, fieldwrite/fieldread/fieldio, dataxref,
  vtable, addr, sections, explain, digest, symbols, classify, exports, funcs, names
  and the ue* verbs.
- `--dll <path>`: see above.

---

## 2. "I want to …" (task recipes)

### …read a function
```
$ reverseme func reach_tag_test.exe object_create                           [0.2s]
__int64 __fastcall object_create(__int16 a1, int a2, char a3)
{
  __int64 v1;

  v1 = sub_1403D1F20(a1, a2, a3);
  if ( v1 == 0 )
    return v1;
  sub_140527AE0(*(_WORD *)v1);
  return sub_1403D31C0(a2, 0);
}
```
Output is Hex-Rays style: a typed prototype, structured `if`/`while`/`switch`, call
arguments inside the call, names from the name provider (NAMES.md), strings inlined.
Two engines exist (details in [DECOMPILER.md](DECOMPILER.md)):

| Engine | Selected by | Score vs IDA | Use it for |
|---|---|---|---|
| **dc** (IR: SSA, callee summaries, structuring) | default | 91.3 | reading code |
| legacy (text pipeline over annotated disassembly) | `--engine legacy`, or any of `--raw --annotate --from/--to --around --full --bytes` | 82.2 | instruction-level views, evidence comments |

| Flag | Engine | Effect |
|---|---|---|
| `--verify` | dc | lift audit: every decoded instruction sits in exactly one block; exits nonzero otherwise |
| `--ir` | dc | print the SSA IR instead of C |
| `--engine legacy` | — | the old engine |
| `--raw` | legacy | annotated disassembly instead of pseudo-C |
| `--annotate` | legacy | keep the per-line evidence comments (`/* args: rcx=… */`, `ret@`, arity notes) |
| `--from a --to b`, `--around a [--ctx N]`, `--full`, `--bytes N` | legacy | print / decode a range |
| `--verify --engine legacy` | legacy | `--raw` plus the legacy tiling audit |

dc never silently drops code: a block it fails to place prints as
`// [dc] ... (decompiler bug)`, an unsupported instruction as `__asm { ... }`. Fields
still print as `*(T *)(a1 + 0x10)` (no struct naming yet) and pointers as `__int64`.

### …get a context bundle for a function (best first call for an agent)
```
$ reverseme explain haloreach.dll Player_SetUnit --budget 3000              [1.07s]
SUMMARY   Function Player_SetUnit at haloreach.dll+0x45814 (698 bytes). Calls 13 function(s) (+1 indirect/import).
CALLS     Unit_NotifyVehicleChange, Object_NotifyOwnerUIFlags, Unit_UpdateMountState, …
CALLED BY (9) …   + strings, struct fields, glossary, next steps
```
`digest` gives the compact per-function facts: calls, the fields read and written by
offset, globals, immediates and branches. It also works on a set of functions or a whole
call tree:
```
$ reverseme digest haloreach.dll Player_SetUnit                             [0.83s]
## Player_SetUnit  (haloreach.dll+0x45814)  [698b]
   calls: sub_1800437A4, Unit_CheckReviveEligibility, …, Unit_UpdateMountState, ApplyHealthFraction, … +4
   FIELDS  obj8 … +0x1CC d rw x2 <- 0xFFFFFFFF   +0x1D0 d w <- obj0 …
$ reverseme digest haloreach.dll+0x45814 --callees --depth 2 --budget 8000  (a whole subtree)
$ reverseme digest … --select fields,calls        (one kind of fact only)
$ reverseme digest … --group-by field             (who reads/writes each offset across the set)
```

### …find who calls / what it calls / how A reaches B
```
$ reverseme callers haloreach.dll Player_SetUnit                            [0.42s]
// callers of haloreach.dll+0x45814  Player_SetUnit  698 b  11 caller(s)  [11 direct + 0 indirect edge(s) from the index; --direct for direct only]
  haloreach.dll+0x440A4    Player_ApplyLoadoutState     1190 b   4 caller(s)
  haloreach.dll+0x4A9C8    Player_Respawn               2923 b   3 caller(s) …
$ reverseme callees  haloreach.dll Player_SetUnit                           [0.17s]   ([hub] = ≥200 callers, e.g. memset)
$ reverseme calltree haloreach.dll Player_SetUnit --depth 2 [--in|--out] [--hubs]   [0.18s]
$ reverseme callpath reach_tag_test.exe 0xAD530 0xD4B280                    [1.1s]
// callpath: 3 hop(s) from main_loop_body_main_part to sub_140D4B280
     +0xAD530 main_loop_body_main_part -> +0x228B40 sub_140228B40 -> +0x2286C0 cheat_drop_object -> …
$ reverseme xref haloreach.dll Player_SetUnit                               [0.2s]   (every call SITE, with the containing fn)
  0x18004437C  in  Player_ApplyLoadoutState (entry: 0x1800440A4)   [call]  …   // 13 direct call/jmp site(s)
```
`callers` lists functions, while `xref` lists sites: here 11 functions make 13 calls. Direct
edges are `call` plus tail-`jmp`. **Indirect edges** are listed after them, labelled by kind:
```
$ reverseme callers reach_tag_test.exe 0xBDDBE0                            [0.5s]
// callers of reach_tag_test.exe+0xBDDBE0   sub_140BDDBE0   104 b   0 caller(s)  [0 direct + 2 indirect edge(s) from the index; --direct for direct only]
  (none)
// indirect (2): vtable slots, virtual calls, fn-ptr tables, address-taken
  reach_tag_test.exe+0x1982848    vtable c_http_post_stream::vf5                 [data: vtable]
  reach_tag_test.exe+0xBDE250   c_http_post_stream::unit_test   829 b   0 caller(s)   [vcall slot 0x28 via c_http_post_stream]  @0x140BDE476
$ reverseme xref reach_tag_test.exe 0xBDDBE0
  0x141982870  data  reach_tag_test.exe+0x1982870   [vtable c_http_post_stream::vf5]
  0x140BDE476  in  c_http_post_stream::unit_test (entry: 0x140BDE250)   [vcall slot 0x28 via c_http_post_stream]
// 0 direct call/jmp site(s), 2 indirect. …
```

| Label | Meaning |
|---|---|
| `vtable C::vfN` | slot N of C's RTTI vtable holds the function (a data edge; no calling function) |
| `vcall slot 0xK via C` | `call [reg+K]` whose vtable is known in the calling function: stored to the object there (`lea rax, C::vftable; mov [rsp+X], rax … mov rax,[rsp+X]; call [rax+K]`) or loaded straight from a lea'd vtable. Exact |
| `vcall slot 0xK candidate: C::vfN (this-typed)` | `call [[this]+K]` in a method of class B (a function only in subobject-0 vtables of B's lineage): one edge per distinct target among B and every class derived from it. Only sets of ≤16 targets are recorded |
| (from `devirt <m> --index`) | the decompiler's resolutions are merged into the same labels: `vcall slot 0xK via C` for exact sites, `candidate` for a sole implementation or a small set (class-family results are closed-world); they come from <cache>/<sha16>.dcdv, so run `devirt <module> --index` once (rerun after a rebuild of the tool) |
| `fnptr table 0x… [i]` | the function references (lea/mov/call [rip+X]) a table of 8-byte function pointers: its start → every entry (≤256), a cell → that entry |
| `address taken` | `lea reg, fn` / `mov reg, imm64` of a function start |

`callees` shows the same kinds outgoing; `calltree` walks the call-like kinds (vcall, candidate,
table) as labelled children; `callpath` answers over direct edges first and, only when there is no
direct path, retries with the indirect call edges and labels the hops that use them. `--direct`
gives the old direct-only output on all of them (and on `xref`); `--json` adds an `"indirect"`
array. The edges are computed when the index is built (`index` prints the counts; about 1 s extra
on reach_tag_test.exe). Not covered: calls through pointers with no static evidence (heap fields,
arguments, run-time registration); use `reach` for those.

### …find functions by what they DO (not by name)
```
$ reverseme digest reach_tag_test.exe --where calls:datum_get --where writes:0x1CC --list     [0.6s]
// digest --where calls:datum_get writes:0x1CC   [calls datum_get -> +0x83E20]   [writes == 460 = 0x1CC]:  15 of 102290 function(s) match
```
`calls:` and `global:` take a name or an address. A value is a **number only with a `0x`
prefix**; anything else is resolved as a name first (the header echoes `name -> +0xRVA`), so
names that start with a–f (`datum_get`, `dword_145B8E298`) work. A name that is also valid hex
(`face`) resolves as the name, with a note on stderr.
The traits are:

| Trait | Matches functions that… |
|---|---|
| `calls:<fn>` | call that function |
| `touches:0xOFF` / `reads:` / `writes:` | access that field offset (`[rsp+X]` never counts; `[rbp+X]` counts unless the function's UNWIND_INFO makes rbp its frame pointer, the same rule `fieldwrite` uses) |
| `imm:N` | use that immediate value |
| `vcall:+0xNN` | make a virtual call through that slot |
| `global:<rva\|name>` | reference that global |
| `string:~pat` / `string:/re/` | reference a matching string, **including strings reached through a data record** (assert records `{expr, file, line}` show as `[rec] expr \| file`) |
| `name:~pat` / `name:/re/` | have a matching name (`~` = literal substring, `/re/` = case-insensitive regex) |
| `tag:X` | carry that tag |
| `size:>N` | are bigger than N bytes |
| `indirect:>N` | make more than N indirect calls |

Repeat `--where` to AND traits together, and prefix one with `!` to negate it. Lookups use
the persistent index (`.reverseme/cache/<sha16>.idx`). That index **rebuilds automatically
(~0.2–0.6 s) the first time a newly built `reverseme` touches a module**, and the progress
line on stderr is expected.

Searching the pseudo-C of every function is slow (139 s for haloreach.dll at the default 8
jobs). Pass `--jobs 28` and scope it with `--name` when you can:
```
$ reverseme dgrep haloreach.dll "|= 0x20" --jobs 28 [--regex] [--name Player_] [--max N] [--context K]
$ reverseme callchain haloreach.dll Player_Respawn --grep "0x1CC" [--depth 6]   (only that function's callee tree)
```

### …find strings and the code that uses them
```
$ reverseme findstr reach_tag_test.exe player_mapping                        [0.6s]
// findstr reach_tag_test.exe ~ "player_mapping": 49 string(s), 8 code reference(s), 90 indirect via data record(s)
  0x14161D240  "player_mapping_get_input_user(player_index)==NONE"   [ascii reach_tag_test.exe+0x161D240]
      <~ 0x1401A4BD9  in  sub_1401A4B40   [lea; indirect: via record reach_tag_test.exe+0x161D228]
      <~ 0x1401A4DC4  in  player_reset   [lea; indirect: via record reach_tag_test.exe+0x161D5E8]
$ reverseme strings haloreach.dll game_engine                               [0.12s]   (strings only, ASCII+UTF-16, with section)
```
`<-` lines are instructions that reference the string. `<~` lines are **indirect**: the code
`lea`s a record in `.rdata` (an assert `{expr, file, line}`, a format or registration row) whose
field points at the string, or a table that points at such a record (`via table … -> record …`).
`--direct` skips the indirect search. `explain` and `digest` list these strings as `[rec] …`.

### …who reads or writes a struct field / a global
```
$ reverseme fieldio  haloreach.dll 0x1CC --in Player_SetUnit   [2.0s]  (writers+readers inside one fn)
haloreach.dll+0x458A9   in Player_SetUnit+0x95     [rw]   or dword ptr [rdi + 0x1cc], 0xffffffff …
$ reverseme fieldwrite haloreach.dll 0x1CC [--val N] [--size 4] [--base-reg rdi]
$ reverseme fieldread  haloreach.dll 0x1CC     (+ what happens to the value: branch / call arg / store / return)
$ reverseme ripxref haloreach.dll 0xA28D40 --max 5                          [0.45s]
haloreach.dll+0x81EE9   lea   in sub_180081E78+0x71      lea rsi, [rip + 0x9a6e50]
haloreach.dll+0x82874   base? in sub_18008283C+0x38      mov rsi, qword ptr [r14 + rax*8 + 0xa28d40]
$ reverseme xrefdata haloreach.dll <global>    (code sites + pointers to it in data tables)
$ reverseme funcwrites haloreach.dll Player_SetUnit                         [0.15s]   (every store in one fn, with resolved values)
  +0x0105  mov dword ptr [rsi + rbp + 0x8c], eax  ; eax = 0x47800000 …
```
Without `--in` or `--range`, a field scan decodes the whole binary: 21 s on haloreach.dll,
and small offsets match everywhere. With `--in` only that function is decoded (0.46 s).
`--materialised` also catches offsets that arrive in a register (`mov eax,0x30; mov [rdi+rax],…`).
`fieldwrite` tags stack writes `[frame local]` (`"frame_local": true` in `--json`).

Big answers are capped by default, with a footer saying how many were not printed
(`// ... N more …`): `fieldwrite` 300 sites, `fieldio`/`fieldread` 100 hits, `ripxref` 200,
`xref` 200 call sites (`--max 0` = all), `callers`/`callees` 200, `callsites` 40. Pass
`--limit N` or `--all` (`--json` always carries everything).

`xrefdata`, `findstr` and `xref` report each site at the **start of its instruction** (a site is
re-anchored on a decode of its function: `lea rcx` at `0x1401A4BD9`, not `lea ecx` one byte in).
`dataxref` prints the code that loads each referencing slot, or the record holding it, exactly;
`--near [--window N]` adds the old ±0x800 "dispatcher" neighbourhood list.

### …answer "why didn't it run / why did nothing happen"
```
$ reverseme reach haloreach.dll Player_SetUnit                              [0.99s]
VERDICT: REACHABLE-DIRECT (confidence: high)    exit 0 direct / 2 indirect / 3 address-taken only / 4 no static refs
$ reverseme guards haloreach.dll Player_SetUnit                             [0.95s]
call site 0x4437C in Player_ApplyLoadoutState+0x2D8 requires:
  0x180044248 ecx >= 0x2                     (cmp ecx, r13d / jge TAKEN)   raw: 41 3B CD | 7D 0D
  0x1800442D8 [rcx+0x11] != 0x4              (cmp byte ptr [rcx + 0x11], 4 / je NOT taken) …
$ reverseme whyreached haloreach.dll 0x4AB05   (MUST/MAY predicates for ONE instruction)
$ reverseme callsites haloreach.dll Player_SetUnit [--arg 2=1]              [0.95s]
  arg 1 (rcx) stack [rsp+0x38] <- not a constant … (it says WHY instead of guessing)
$ reverseme callsites reach_tag_test.exe 0xEE120 --histogram               [3.5s]   (value counts per argument)
// tracing 2 argument(s) from the callee's own code (--args N to override)
arg 1: 189 distinct value(s)
       411 x  0x77656170  'weap' …
   (arguments traced = the callee's arity; 40 sites printed by default, --limit N / --all;
    each "why not a constant" explanation is printed once)
$ reverseme cases haloreach.dll <fn>           (switch: case value -> arm -> calls; exit 3 = no jump table)
```

### …read raw bytes, sections, vtables, imports, exports
```
$ reverseme readstatic haloreach.dll+0xA28D40 32                            [0.16s]
0x180A28D40  00 8D A2 80 01 00 00 00  C0 8C A2 80 01 00 00 00  |................|
qwords: +0x00 0x180A28D00 -> .rdata …     (and `floats: +0x00 2  +0x04 300` for dwords that read as floats)
$ reverseme sections   haloreach.dll           (va/vsize/raw/ptr, the rva->file delta, R/W/X)
$ reverseme bytesearch haloreach.dll "48 8B 05 ?? ?? ?? ?? 48 85 C0"        [0.07s]   (?? byte, 4? nibble wildcards; 0x<qword> form for pointers)
// 128 hit(s) …   rva 0xD746 va 0x18000D746 (code) …
$ reverseme vtable  haloreach.dll <rva> [count]   (stops at the first non-code pointer; names each slot)
$ reverseme vcalls  reach_tag_test.exe 0xBDE250    (each indirect call site of one function, resolved where possible)
$ reverseme devirt  reach_tag_test.exe --summary     (every virtual call of the module: exact / sole / candidates / unknown and why; `help devirt`)
  0x140BDE476  call qword ptr [rax + 0x28]  = vcall slot 0x28 via c_http_post_stream -> sub_140BDDBE0   [vtable stored in this function]
$ reverseme rtti    haloreach.dll <vtableVA>   (MSVC RTTI: class name + hierarchy behind a vtable)
$ reverseme classes reach_tag_test.exe http                                 [0.2s]   (every RTTI class; --all / --json)
  class c_http_post_stream          vt reach_tag_test.exe+0x1982848    6 slot(s) : c_http_stream
$ reverseme class reach_tag_test.exe c_http_post_stream                     [0.4s]   (or a vtable address)
class c_http_post_stream : c_http_stream
  vtable 0x141982848 (reach_tag_test.exe+0x1982848)  subobject +0x0  6 slot(s)   base vtable: c_http_stream
    [  5] +0x28  0x140BDDBE0  sub_140BDDBE0      override   (c_http_post_stream::vf5)
   (ancestors with subobject offsets, derived classes, one vtable per polymorphic subobject;
    slots marked inherited / override / new against the base's vtable)
$ reverseme imports haloreach.dll [--xrefs|--sites]   ·   exports haloreach.dll   ·   iatxref haloreach.dll <pat>
$ reverseme resources haloreach.dll version   (also list|tree|manifest|strings|icons|rich|extract; the Rich header names the MSVC toolset)
$ reverseme entry   haloreach.dll 0x45830                                   [0.16s]
// Function : Player_SetUnit   Entry : 0x180045814   … <- +0x1C into it
$ reverseme funcs   haloreach.dll Player_ --max 5       (function list + names; --all, --json)
$ reverseme tls / tlsslot / ptrchain …          (thread-local storage + static pointer chains)
```
The header of `funcs <pattern>` prints the module's total function count, not the number
of matches. The trailer (`… N more`) has the real count.

### …Halo-specific structure and symbols
```
$ reverseme tagdefs reach_tag_test.exe scnr                                 [0.4s]
struct scenario_struct_definition  // 2136 bytes  sizeof(struct scenario)
  +0x000  char enum  type -> scenario_type_enum (6)   +0x002 word flags …
   (every tag group's field layout with byte offsets; --all --json; only for TOOL builds)
$ reverseme registrations haloreach.dll [--apply]   (HaloScript/console name->handler tables = names for a stripped build)
$ reverseme builddiff haloreach.dll --a <old.dll> --b <new.dll> [--port]   (match functions across builds, carry names)
$ reverseme symbols find reach <pattern>          (offline Halo symbol corpora in /path/to/HaloSourceCorpora)
```

### …names: see them, add them, import/export them
The full story is in [NAMES.md](NAMES.md). In short:
```
$ reverseme names haloreach.dll stats
names in effect: 3354   (store 3354: by proj 2553, by registrations 801; exports 3)
  shared stubs  3 address(es) carrying 669 registered names -> shown as shared_stub_<VA>, each name still resolves
$ reverseme names reach_tag_test.exe list --guesses        (low-confidence names, shown everywhere as name?)
$ reverseme names reach_tag_test.exe audit                 (names vs the assert text that tests their result)
$ reverseme names haloreach.dll list Player_
$ reverseme label haloreach.dll 0x45830 MyName          (names the CONTAINING function)
$ reverseme tag   haloreach.dll 0x45814 respawn --note "…" --confidence high --evidence "…"
$ reverseme find  haloreach.dll --tag respawn      ·   show haloreach.dll Player_SetUnit
$ reverseme names haloreach.dll import --from ida <file.i64> | --from ghidra <proj> <prog> | --from proj <mcc.proj> | --from file <csv>
$ reverseme names haloreach.dll export --format ida-py|ghidra-java|json|csv   (apply our names inside IDA/Ghidra)
```
### …name statically linked library functions (CRT/STL), like FLIRT
```
$ reverseme sigs stats                                                      [0.1s]
  msvc14.29-msvcrt   901 sig(s) …   reach-crt   162 sig(s) …   // 9 set(s), 6641 signature(s)
$ reverseme sigs haloreach.dll match --list                                 [1.1s]
//   63 named; … 828 ambiguous (several names still fit), 195 too weak …
  +0x788210   __scrt_initialize_thread_safe_statics   reach-crt   len 349   conf 16
$ reverseme sigs haloreach.dll match --apply [--dry-run]     (by=sig:<set>; never over an existing name)
$ reverseme sigs make --lib <set> <x.lib>... | sigs make <module> --from-names --lib <set>
```
Ambiguous or short matches are left unnamed on purpose. Details, sets and precision: [SIGS.md](SIGS.md).

### …find the code the compiler inlined
```
$ reverseme inlines halo3.dll 0x75508                                      [2s the first time]
  sub_180075508 +0x75561..0x75597  inlines sub_180016EF8 (13 of 14 insns, 3 skipped; rcx<-rbx | rax->rcx)
$ reverseme inlines halo3.dll --of 0x16EF8        (who else inlined that helper)   ·   reverseme db halo3.dll --inlines
```
A region that repeats a small function of the module (same field accesses and calls, registers renamed) is an inlined copy of it.
`func` marks the confident ones with `// inlined: ...`. Heuristic (about 80% for the confident ones on a PDB ground truth, less on game
code); `reverseme help inlines`, `howto find-inlined-code`.

A "shared stub" is one handler that hundreds of HaloScript or console names point at. For
example, `load_binary_game_engine` resolves to `shared_stub_180198F2C`. That is the right
function: many commands share it.

### …compare against IDA / Ghidra (or read their output through ReverseMe)
```
$ reverseme compare reach_tag_test.exe+0x678780 --side-by-side        (ours | Hex-Rays | Ghidra, + per-metric score)
$ reverseme compare reach_tag_test.exe+0x678780 --show ida            (just IDA's pseudocode, from the cache)
$ reverseme compare reach_tag_test.exe object_create                  (names, VAs and sub_<VA> work too)
$ reverseme compare reach_tag_test.exe --corpus --no-fetch            [~12s]  (score the 342-fn benchmark)
composite vs IDA: dc 91.3 · legacy 82.2 (was 55.4) · Ghidra (the ceiling) 89.0
$ reverseme compare … --worst 20 | --per-fn | --json | --engine legacy|dc|both|ida|ghidra
```
Reference pseudocode comes from `$REVERSEME_REF_DIR`, then `.reverseme/ref/`, then `.refcache/`.
On a cache miss it runs `tools/ref_ida.sh` (idalib on a copy of the `.i64`) or
`tools/ref_ghidra.sh` (headless; the analysed project is in `.reverseme/ghidra/`). Pass
`--no-fetch` to stay offline. Metrics, baseline and ranked gaps are in
[DECOMP_SCORECARD.md](DECOMP_SCORECARD.md).

```
$ reverseme compare reach_tag_test.exe --corpus --no-fetch --jobs 16     (legacy with --engine legacy: about 4 s)
$ reverseme compare reach_tag_test.exe+0x678780 --side-by-side           (one function next to IDA / Ghidra)
$ reverseme compare reach_tag_test.exe --corpus --no-fetch --arity-check (parameter / return-kind recovery vs the refs)
```
`--engine` defaults to dc. `--jobs N` decompiles legacy in N forked workers; `--annotate` scores
the legacy annotated text instead.

### …decompile a whole binary into C that compiles
```
$ reverseme decompile-all haloreach.dll --out /tmp/claude-1000/emit/hr          [32 s cold, 33,568 fns]
$ reverseme emit haloreach.dll --out /tmp/claude-1000/emit/hr --fix --jobs 16    [~4 min; 99.8% of functions compile]
```
Add `--types` to both (and to `func`, `compare`) to print with the whole-program type DB: struct-pointer
parameters, typed locals, `p->field_1CC` instead of `*(_DWORD *)(p + 0x1CC)`, and `types.h` next to
`externs.h` (still 100% compiling; [DECOMPILER.md](DECOMPILER.md), [TYPES.md](TYPES.md)):
```
$ reverseme func haloreach.dll Player_SetUnit --types
$ reverseme decompile-all haloreach.dll --out /tmp/claude-1000/emit/hr --types
```
`decompile-all` writes `fn/<RVA>.c` + `status.jsonl` (`--sample K`, `--range a-b`, `--list f`, `--resume`,
`--timeout S`); `emit` turns that into `prelude.h`, `externs.h`, `globals.c`, `src/<file>.c`, `groups.json`
and, with `--compile`/`--fix`, `compile.jsonl`. Here `--out` is a directory, not a stdout redirect.
Details, numbers and the printer-issue list: [EMIT.md](EMIT.md).

### …crash dumps
```
$ reverseme crash <file.dmp> [--modules <dir>]   (fault, faulting insn, probable cause, regs, unwound stack as module+offset)
$ reverseme crash --list                          (Proton prefixes' CrashDumps, ~/.wine, REVERSEME_CRASH_DIRS)
$ reverseme dumpread <file.dmp> …
$ reverseme symbolize victory.exe 0xC79FF7        (PE+PDB addr2line: inline frames + file:line; no addr = annotate stdin)
$ reverseme symstore add release/victory.exe      (keep this build's exe+pdb; crash/symbolize/profile find old builds there)
```
Every frame is named from the module's PDB (function+offset, file:line, each inlined callee on its own
line) when the PDB's GUID matches the module; a PDB of another build is never applied, and `symbols:` says
which PDB was used or why none was. When the file at the recorded path has been rebuilt, `crash` says the
dump's build is gone; `symstore add` after every build keeps it findable. Background and the comparison
with other tools: [PROFILER-LANDSCAPE.md](PROFILER-LANDSCAPE.md).

### …Unreal Engine binaries
```
$ reverseme ueclasses HaloCampaignEvolved.exe --filter Weapon --props   ·  ueclass <Name>  ·  uestructs/uestruct/ueenums/ueenum
$ reverseme ueglobals HaloCampaignEvolved.exe     // 4 of 4 anchor(s) pinned (GNames, GUObjectArray, GEngine, GWorld)
```

### …a LIVE process (Wine/Proton)
Read [LIVE.md](LIVE.md) first. You must attach yourself; ReverseMe never attaches on its
own.
```
$ reverseme attach MCC-Win64-Shipping.exe ; status ; read haloreach.dll+0xA28D40 32 ; deref/chain/vtable …
$ reverseme hook haloreach.dll+0x45814 ; watch          (logs rcx/rdx/r8/r9 per call)
$ reverseme bp haloreach.dll+0x45814 hw|sw|write|access [size] [auto] [cond] ; resume ; bpclear
$ reverseme callnow <mod+off> ; calljson <file.json> ; detach   (detach restores every patched byte)
```

### …find where frame time goes in a running game (profiler)
`profile --engine perf` never stops a thread (in-kernel sampling plus a `/proc` poll of blocked
threads), so it is safe on a game with a watchdog. No attach. See [PROFILE.md](PROFILE.md).
```
$ reverseme profile game_scarlett_master.exe --engine perf --hz 250 --dur 15 --frame-fn auto --out run-A
    -> stdout: a compact report (~2500 tokens, --budget N): frames (p50/p90/p99, hitches, worst
       frames, slow-frame signature), threads (busy/runq exact, top work + waits), wait chains
       (mutex owners + inferred wakers), hot wait objects with their holder, wineserver round trips
    -> run-A/: threads.txt waits.txt frames.txt top.txt flame.svg samples.jsonl (+ --trace trace.json)
$ reverseme profile report run-A --budget 1200     # re-run the analyses on a stored capture
$ reverseme profile diff run-A run-B               # per site / thread / wait / frame-time deltas
$ reverseme profile diff A1,A2 B1,B2 --gate        # + noise check (within- and between-run); exit 1 on a significant regression
```
Names resolve with no flags: the title's image (VIctory's `victory-image-<hash>.dll`) is matched
to `game_scarlett_master.exe` by content, `victory.exe` gets its GUID-matched PDB, and Wine's Unix
side / the GPU driver are named from ELF symbols.

---

## 3. Many queries: `script` and `repl`

Each process parses and indexes the PE again, about 0.1–1 s per call. For more than a few
queries, batch them:
```
$ cat t.rms
module haloreach.dll
entry 0x45830
addr 0x45814
callers Player_SetUnit
$ reverseme script t.rms [--json] [--stop-on-error]
$ entry haloreach.dll 0x45830
// Function : Player_SetUnit …   // [166 ms]
$ addr haloreach.dll 0x45814 …   // [38 ms]
```
Script lines use the CLI syntax minus the module. Directives are `module`, `dll` and
`$x = value`, `!` passes a line through verbatim, and `-` reads the script from stdin.
`repl [--json]` uses the same grammar but keeps the analysis warm between lines and flushes
each result. Use it when the next question depends on the last answer.

ReverseMe is **parallel-safe**: the cache is read-only memory-mapped, so many agents can run
`reverseme` processes concurrently without contention. That is the reason to prefer it over
IDA's 4-worker cap for fan-out work.

---

## 4. Gotchas found while writing this

- **The progress lines on stderr are normal.** "index was written by a different
  ReverseMe.exe build -- building it now" appears once per module after every rebuild of
  the tool.
- **`digest --where calls:` and `global:`** accept names as of 2026-10-09, including names
  that start with a–f (fixed later the same day: `datum_get` used to parse as `0xDA`).
- **Functions without `.pdata` are found** (2026-10-09): direct call and tail-jmp targets,
  `lea` of code, 8-byte code pointers in data, exports and a validated gap sweep. On
  reach_tag_test.exe that is 102,288 functions (IDA: 98,038; recall 99.9%), so small leaves such
  as the 8-byte getter `sub_1401D0BB0` own their references. The list is cached in
  `.reverseme/cache/fns_*.bin`; `REVERSEME_PDATA_ONLY=1` turns discovery off.
- **A trailing `?` on a name** (`foo_PROP?`) marks a low-confidence guess. See NAMES.md.
- **A blind `vtable <rva>` stops at slot 0** when the address isn't a table, and it says
  so. Find real tables with `rtti` or `bytesearch 0x<vtableVA>`.
- **Usage errors exit 2** and print the verb's synopsis plus "see `reverseme help <verb>`"
  (2026-10-11); `reverseme help <verb>` / `<verb> --help` is the full reference.
- **A name used on two RVAs is ambiguous.** For example, `cinematic_object_create` exists
  at 0x1FEEA0 and at 0x66BA70 in reach_tag_test. Resolution reports this; pass the address
  instead.
- **`classify`** (tagging), **`ask`** (a question about many functions, ranked) and **`locate`** use the
  classifier model chosen with `reverseme classifier`: Jev (`$TYPESAFE_API_KEY`), Claude with your
  own key, or any OpenAI-compatible endpoint, including a local model. `ask --dry-run` prices a run without a key.
