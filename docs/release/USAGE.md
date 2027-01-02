# ReverseMe — usage guide

ReverseMe is a static reverse-engineering CLI for Windows x64 PE binaries (`.exe`, `.dll`).
It reads the file on disk and answers questions about it: which functions exist, what one of
them does (as decompiled C), who calls it, which data it touches, how it can be reached, which
switch cases it has. It needs no IDA, Ghidra, debugger or running process. The Linux build can
also attach to a running Wine/Proton process (see [LIVE.md](LIVE.md)).

Everything you need is also printed by the program itself: `reverseme` (an overview),
`reverseme help` (every verb by category), `reverseme help <verb>` (one verb in full, with how
to read its output), `reverseme help topics` (concepts), `reverseme howto` (step-by-step
recipes), `reverseme apropos <words>` (search) and `reverseme docs` (these guides). This guide
covers setup and the everyday verbs.
[PLATFORMS.md](PLATFORMS.md) says what differs between the Linux and Windows builds.

---

## 1. Setup

Unpack the archive anywhere and run the executable from that folder, or put the folder on
`PATH`. Keep `sigs/` next to the executable (that is where `sigs` looks for signature sets).

```
reverseme --version
reverseme help
```

### Telling it where your binary is

Verbs take a **module name** (`mylib.dll`), not a path. The file is found through, in order:

1. `.reverseme/profile` — lines of the form `dll=<absolute path>`;
2. `.reverseme/dllpaths.txt` — every path you ever passed with `--dll` (basename → path);
3. the folders in `REVERSEME_DLL_ROOTS` (`:`-separated on Linux, `;` on Windows), each searched
   up to two directories deep.

So the first time, either pass the path once:

```
reverseme funcs mylib.dll --dll /path/to/mylib.dll
reverseme func  mylib.dll 0x1A30            # later runs find it by name
```

or point `REVERSEME_DLL_ROOTS` at the folder that holds it. Passing `--dll` again with a
different file **replaces** what that basename means for later runs.

### The store

ReverseMe keeps its state in a `.reverseme/` folder: `annotations/` (function names and tags
you add, one file per binary keyed by its SHA-256), `cache/` (the analysis index), `profile`
and `dllpaths.txt`. It uses, in order: `$REVERSEME_ROOT/.reverseme`, a `.reverseme` in the
current directory, the nearest one above the executable, else a new one next to the
executable. Every run prints the store it chose on stderr:

```
[ReverseMe] store: /work/re/.reverseme/annotations  (store in the current directory)
```

If names you added seem to be missing, read that line first — you are probably looking at a
different store. Per-user caches (decompile cache, summary cache) live in
`$XDG_CACHE_HOME/ReverseMe` (else `~/.cache/ReverseMe`) on Linux and
`%LOCALAPPDATA%\ReverseMe` on Windows.

---

## 2. Addressing

Every verb that takes a function or address accepts the same forms:

| Form | Example | Meaning |
|---|---|---|
| `module+rva` | `mylib.dll+0x1A30` | relative to the image base |
| `module rva` | `mylib.dll 0x1A30` | the same, as two arguments |
| `module va` | `mylib.dll 0x180001A30` | a value at or above the image base is a VA |
| `module name` | `mylib.dll memchr` | an export, or any name in the store (case-insensitive) |
| auto names | `sub_180001A30`, `FUN_180001A30` | the forms the tool prints, pasted back |
| `name+off` | `memchr+0x1C` | an offset into a named function |

`addr` converts between them, including file offsets:

```
$ reverseme addr vcruntime140.dll 0x1800012F0
// addr vcruntime140.dll  input 0x1800012F0 interpreted as VA (>= image base)
  RVA          0x12F0
  VA           0x1800012F0
  file offset  0x6F0
  section      .text  (va 0x1000, vsize 0xF892, rawsize 0xFA00, ptr 0x400, R-X)
```

### Global flags

- `--out <file>` (`-o`) writes stdout to a file, and stamps a FAILED marker into the file if the
  command fails, so a partial result can never be mistaken for a complete one. (For
  `decompile-all` and `emit`, `--out` names the output directory instead.)
- `--json` gives one machine-readable document on most analysis verbs (`help` lists them).
- `--dll <path>` analyses that file under the given module name (and remembers it).

---

## 3. Everyday verbs

### Inventory

| Verb | What it prints |
|---|---|
| `funcs <module> [pattern]` | every function (from `.pdata`, discovery and names), with size |
| `exports <module>` / `imports <module>` | the export and import tables |
| `sections <module>` | the section table |
| `strings <module> [pattern]` / `findstr <module> <text>` | strings, and the functions that use them |
| `strings <module> --hidden` | text that is not stored plainly: built on the stack, decoded in a loop, or by a shared decoder |
| `tls <module>` | the TLS directory and callbacks |

### Reading code

| Verb | What it does |
|---|---|
| `func <module> <fn>` | decompile one function to C (aliases `decomp`, `decompile`) |
| `func … --engine legacy` | the older pattern-based decompiler, for comparison |
| `cases <module> <fn>` | recover a function's switch tables: case values → targets |
| `explain <module> <fn>` | a short structured summary: calls, strings, constants, globals |
| `digest <module> <fn>…` | compact per-function facts for a set of functions (`--json` for tools) |
| `readstatic <module> <va> <n>` | read bytes / pointers from the file image |

### Cross-references

| Verb | What it does |
|---|---|
| `callers` / `callees` / `calltree` / `callpath` | the call graph around a function |
| `xref <module> <fn>` / `ripxref <module> <fn>` | direct references to a function or address |
| `dataxref` / `xrefdata <module> <va>` | code that reads or writes a global |
| `bytesearch <module> <value>` | every place an 8-byte value (e.g. a vtable pointer) is stored |
| `iatxref <module> <import>` | every call through an import |
| `fieldread` / `fieldwrite` / `fieldio` | accesses to a struct field offset |

### Reachability ("is this code dead?")

`reach <module> <fn>` collects three independent kinds of evidence — direct calls, the address
being stored in a table, and tail-jump/thunk aliases — and never calls a function dead because
one kind is missing. `whyreached` and `guards` print the branch conditions that must hold for
code to run. `diffreach` compares two builds.

### Names and findings

| Verb | What it does |
|---|---|
| `label <module> <addr> <name>` | name a function (stored in `.reverseme/annotations`) |
| `tag <module> <addr> <tag>…` / `find <module> --tag X` | record and search what a function is about |
| `names <module> stats\|list\|resolve` | where every name comes from |
| `names <module> import --from ida <db.i64> \| ghidra … \| file <f>` | pull names from IDA/Ghidra/JSON/CSV |
| `names <module> export --format ida-py\|ghidra-py\|json\|csv` | write a script that applies our names in IDA/Ghidra |
| `import <module> --from ida <db.i64> \| ghidra <proj> <prog> \| file <export.json>` | bring EVERYTHING over from IDA / Ghidra: names, structs / enums / typedefs, prototypes, typed globals, comments, bookmarks, locals (`docs/IMPORT.md`, `howto move-from-ida-ghidra`) |
| `import-script ida\|ghidra` | the exporter to run inside the IDA / Ghidra GUI (no idalib needed), then `import ... --from file` |
| `classes <module> --members` / `class <module> <Class> [--methods\|--ctors\|--dtors\|--layout\|--tree]` | which function belongs to which class and in what role (constructor, virtual slot, method), from RTTI, constructors, calls and names; [CLASSES.md](CLASSES.md) |
| `class assign <module> <fn> <Class> [--role R] [--rename]` / `class define\|unassign\|rename\|delete\|infer\|import\|export` | say which class a function belongs to (it keeps its `sub_` name unless `--rename`); `func` then starts with `// class c_foo (ctor)` |

Names are keyed by the binary's SHA-256, so they follow the file, not its path.

### Library signatures

`sigs <module> match` names statically linked CRT/STL functions by comparing them with the
signature sets in `sigs/` (MSVC 14.16 and 14.29 runtime and STL: a set only fits the toolset it was
made from, `resources <module> rich` shows which one linked the binary). `--apply` stores the matches as names,
`--list` prints them, `sigs stats` shows the sets found. `sigs make` builds a new set from
`.lib`/`.obj` files or from a binary whose functions are already named.

### Names from another build by behaviour (`behaves`)

`behaves match <module> <program with names>` runs every function of both programs in an emulator on the same made-up inputs
and pairs those that do the same, so it works when the compiler or its optimisation level differs. What it proposes are
guesses; `--apply` writes them as low-confidence names and never over an existing one. `behaves eval <A> <B>` measures how
often it is right on two builds that both have names. Needs Unicorn, like `emulate`.

### Shared names (`pool`)

`pool <module> push` adds a build's named functions to a pool folder as code-hash keys (no code), and
`pool <other> pull --apply` gives those names to the same code in another binary: the next patch, another game
on the same engine, any program that links the same library. `--fuzzy` also matches builds compiled
differently, as guesses. A pool is a plain folder (`--pool DIR`, `REVERSEME_POOL`): share it through git or a
network drive. See `docs/POOL.md`.

### Unity games

`il2cpp <GameAssembly.dll>` reads a Unity game whose C# was compiled to native code: every class with its fields and
offsets, every method with its address, every text (Unity 2017.1 to 6000.6; Windows builds). `--types`, `--funcs` and
`--strings` list them, `--match` narrows; `--apply` stores the names, prototypes and class layouts so that the decompiled
code reads `this->health` and `Player::Hit(damage)`. Games that encrypt their metadata are not read. See `docs/IL2CPP.md`.

### Go programs

`go <file>` reads the Go runtime's own symbol table, which survives stripping: Go version, main module and
every function name; `--lines` adds source file and lines, `--types` the structs with their fields and methods, `--itabs`
what each interface call can reach. In a Windows build of Go 1.17 or later the decompiler follows Go's own calling
convention (`--abi` lists it). `go <file> --apply` stores the names of a Windows build for every other verb. See
`docs/GO.md`.

`rust <file>` tells the compiler release, the crates with their versions, and the source file and line of every panic with
the function it is in (`--funcs --own` for the program's own code), also in a stripped program. See `docs/RUST.md`.

`lua <file>` lists compiled Lua 5.1 to 5.5 and LuaJIT bytecode. See `docs/LUA.md`.

### Running one function

`emulate <module> <fn> --args A,B,C,D` runs the function's original bytes under Unicorn with those arguments
(`--mem` / `--str` put data in memory, `--ret` sets what a call returns) and prints what it returned, every call
it made with its arguments and every byte it wrote. Calls are recorded, not entered.

### C++ templates

Template names print compact (`std::string::append`, `std::vector<T>::push_back`; `--full-names` or
`REVERSEME_FULL_NAMES=1` for the stored spelling). `templates <module>` groups the instantiations of
each template (names, library-signature hits, RTTI template classes) with counts and code sizes;
`templates <module> --instances c_static_array::get` lists one family with its concrete arguments.
`templates <module> clusters` finds functions that are the same code up to constants, and
`templates <module> transfer [--apply]` names the unnamed members of those clusters from the named
ones (`c_static_array<?,64>::get`, `by=template-transfer`, low confidence while an argument is
unknown); `--holdout 50` measures it first. `howto work-with-templates` walks through it.

### Whole-program types

`types <module> stats|show|header|sigs|dump` builds a type database for the whole binary
(structure layouts inferred from field accesses, function signatures). `--types` on `func`,
`decompile-all` and `emit` makes the decompiler use it.

### SQL over the whole analysis

`sql <module> "<query>"` answers cross-cutting questions in one query: functions, names,
call and data references, strings, imports, classes, types and signature matches are tables
of a read-only SQLite database (`db <module>` builds it; `sql` rebuilds it when the names,
types or index change). `reverseme help sql` prints the schema; `--attach name=file.csv`
joins your own CSV. Recipes: `reverseme howto sql-csv`, `sql-unnamed-strings`,
`sql-vtable-callers`, `sql-no-callers`.

### Whole-module decompilation

```
reverseme decompile-all <module> --out <dir> [--jobs N] [--timeout S] [--resume] [--types]
                        [--sample K | --range a-b | --list file] [--no-warm]
reverseme emit <module> --out <dir> [--compile | --fix] [--jobs N] [--clang path]
```

`decompile-all` writes one `<dir>/fn/<RVA>.c` per function plus `status.jsonl` (status, time and
size per function). Work runs in `--jobs` worker processes; a worker that crashes or runs past
`--timeout` (default 120 s) is replaced and the function is reported as `crash`/`timeout`, so one
bad function never stops the run. `--resume` skips functions already done.

`emit` goes further: it groups functions into source files, writes headers and globals, and with
`--compile`/`--fix` compiles every file with clang (which must be installed) and repairs what
does not compile.

### Scripts and batch use

`script <file>` runs one command per line (any verb, with `module`, `dll` and `$var` directives);
`repl` reads commands from stdin in one persistent process. Both accept `--json`. A failing line
is reported and the run continues.

### Crash dumps

`crash <file.dmp>` symbolises a Windows minidump (exception, faulting module+RVA, stack), using
the module files on disk for unwinding; `dumpread` reads memory out of the dump.

### Unreal Engine binaries

`ueclasses`, `uestructs`, `ueenums`, `ueglobals`, `uevtable` and `uestaticclass` recover UObject
reflection data (classes, struct layouts, enums, native vtables, the `StaticClass()` accessor) from
a UE4/UE5 executable without running it.

### ELF (Linux, Android, firmware)

`elf <file>` reads an ELF binary (sections, symbols, needed libraries) and `--dis <symbol|address>`
disassembles x86, ARM / Thumb, AArch64, MIPS or PowerPC code. A reader only: the decompiler and the store work on
PE and Xbox 360 images. See `docs/ELF.md`.

### .NET and C++/CLI (managed) assemblies

`winmd <assembly.dll>` reads the ECMA-335 metadata (types, interfaces, signatures); `cil <assembly.dll>
--type T --method M` disassembles a method's CIL (IL) bytecode, resolving type/method/field tokens and
`ldstr` strings. Together they cover mixed-mode C++/CLI DLLs such as Halo's `ManagedBlam.dll`: `cil` reads
the managed IL side, while the native side stays with `func`/`decompile-all`.

---

## 4. Environment variables

| Variable | Effect |
|---|---|
| `REVERSEME_ROOT` | directory that contains (or will contain) the `.reverseme` store |
| `REVERSEME_DLL_ROOTS` | folders searched for modules (`:` Linux, `;` Windows) |
| `REVERSEME_SIGDIR` | extra signature-set folders (same separator) |
| `REVERSEME_ANNOT_DIR` / `REVERSEME_CACHE_DIR` | override the store's names / index folders |
| `REVERSEME_PRIORITY` | `below` (default) / `normal` / `idle` / `high` CPU priority |
| `REVERSEME_JOBS` | cap on worker threads for the heavy scan verbs |
| `REVERSEME_SYMBOL_DIRS` | folders with pre-analysed symbol corpora for `symbols` (`;`-separated) |
| `REVERSEME_CRASH_DIRS` | extra folders `crash` searches for the newest `.dmp` |
| `REVERSEME_UNICORN` | path to libunicorn / unicorn.dll for `emulate`, `behavecmp` and `compare --semantic` |
| `REVERSEME_POOL` | pool folder(s) for `pool` (`:` Linux, `;` Windows; push writes to the first) |
| `REVERSEME_POOL_AS` | contributor name `pool push` records (default: none) |
| `TYPESAFE_API_KEY` | API key for `classify` (or `api_key=` in `~/.env`) |

---

## 5. Troubleshooting

- **"couldn't find X on disk"** — pass `--dll <path>` once, or set `REVERSEME_DLL_ROOTS`.
- **Names you added are missing** — check the `[ReverseMe] store:` line on stderr; set
  `REVERSEME_ROOT` to use one store from everywhere.
- **"index was written by a different reverseme build"** — harmless; the index is rebuilt.
- **A big binary is slow the first time** — the first run builds the analysis index; later
  runs reuse it.
- **Output looks cut off** — a crash stamps `ReverseMe ABORTED … INCOMPLETE` into the output and
  exits with code 3; never read such a file as a complete answer.
