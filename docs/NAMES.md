# Function and global names in ReverseMe

This page covers where ReverseMe gets the names it prints instead of `sub_140678780`, how to add
more names, and what to check when a verb shows only auto names.

Code: `src/Names.h` (the provider, the precedence order and the resolver) and `src/NamesVerb.h`
(the `names` verb). Readers: the native IDA database reader `src/import/IdbNative.cpp` (`--from ida`);
`tools/ida_export_names.py` (idalib, `--from ida --idalib`) and `tools/ghidra/ExportNames.java`.

---

## 1. Where names live

| Layer | Where | Keyed by | Written by |
|---|---|---|---|
| **project** | a GUI `.proj` file: `[binary]` block, `labels=0xRVA:name\|…` | module name or `dll=` path | the Windows GUI (and `label`) |
| **store** | `<root>/.reverseme/annotations/<sha16>.jsonl` | **SHA-256 of the binary** (first 16 hex digits = file name) | `tag --name`, `registrations --apply`, `classify --apply`, `builddiff --port`, `names import` |
| **export** | the PE export directory of the binary itself | the binary | the linker |

### The annotation store (the main source)

* One JSON object per line, append-only. When several records have the same `rva`, the **last
  one wins**. A record with no name, tags or note is a deletion.
  ```json
  {"rva":"0x678780","name":"object_create","tags":["registered"],"note":"[+16] 0x648330",
   "confidence":"high","evidence":"name pointer in a data table at …","by":"registrations",
   "ts":"2026-09-22T20:13:54Z","module":"reach_tag_test.exe"}
  ```
* The file name is the first 16 hex digits of the SHA-256 of the binary on disk
  (`cbdd8448a87a433b.jsonl` = `bins/reach_tag_test.exe`). A **different build never picks up
  another build's names**, because RVAs move between builds. Those records are reported but not
  applied (see §6).
* `by` records who wrote the record: `registrations`, `proj`, `ida`, `ghidra`, `import`,
  `jev:<ver>` (classify), `builddiff`, `sig:<set>` (library signatures, docs/SIGS.md; the weakest
  real name: any import or registration replaces it), or the `--by` value given to `tag`.

### Where the store is (anchor rule, `src/StoreAnchor.h`)

1. `REVERSEME_ANNOT_DIR` is the annotation directory itself. Use it for tests: point it at a
   **copy** of the store.
2. `REVERSEME_ROOT` is the directory that contains `.reverseme/`.
3. Otherwise a `.reverseme/annotations` in the current directory.
4. Otherwise ReverseMe walks up from the executable's directory and takes the first ancestor whose
   `.reverseme/annotations` exists. `build/reverseme` therefore finds `<repo>/.reverseme` from any
   working directory.

Every run prints the chosen store and the rule that picked it to stderr:

```
[ReverseMe] store: ~/repos/reverseme/.reverseme/annotations  (REVERSEME_ROOT)
[ReverseMe] names: reach_tag_test.exe sha cbdd8448a87a433b  store=11534 project=0 export=0
```

The second line gives the names that were loaded for this binary and their source. Set
`REVERSEME_QUIET_NAMES=1` to hide it. A binary built from a git worktree outside the repository
(for example `~/repos/rm-wt/*`) has no store above it, so set `REVERSEME_ROOT`.

### Project file location

`REVERSEME_PROJECT` can be a path to a `.proj` file, which is used as given. It can also be a
project name, looked up in `REVERSEME_PROJECT_DIR`, then `$XDG_DATA_HOME/ReverseMe/projects`, then
`~/.local/share/ReverseMe/projects`. The default name is `mcc`. If the file is missing, the project
layer is simply empty. The project layer has **no build check** (a `.proj` stores no hash). To get
the Windows GUI's labels, prefer `names import --from proj` (§4), which checks the build.

---

## 2. Precedence

For each RVA, the first layer that has a name wins:

1. **project**: `.proj` labels, which are hand curated in the GUI.
2. **store**: the annotation store, last write wins.
3. **export**: the PE export table.
4. **fallback**: `sub_<VA>`. This is only used for display and is never stored.

Auto-generated names are **never** names: `sub_ fn_ FUN_ thunk_FUN_ LAB_ DAT_ PTR_ g_<hex> loc_ unk_
byte_/word_/dword_/qword_ off_ nullsub_ j_ unknown_libname_ jpt_ def_ caseD_ switchD_ …`.
They are skipped in every layer, so a classifier that wrote `sub_140863160` into the store cannot
hide a real name from a lower layer. They also never count as an "existing better name" during an
import.

Inside the store, an import never replaces a real name that is already there. It replaces one only
with `--force`. For example, a name taken from the engine's own registration tables (`by=registrations`)
wins over a GUI guess.

---

### Confidence: guesses are marked `name?`

Not every name is equally trustworthy. A name taken from the engine's own registration
table is a fact; a name the Windows GUI **propagated** to a neighbour (`*_PROP`) is a guess, and
the benchmark found such guesses shifted by one function (`sub_1401D1F20` was shown as
`datum_absolute_index_to_index_PROP`, but the assert it guards reads
`player_mapping_get_input_user(player_index)==NONE`).

A name is a **guess** when its store record has `confidence: low`, or when it ends in `_PROP`.
Guesses are never deleted. They are **rendered with a trailing `?`** everywhere a name is printed,
including `func` pseudocode, call lists, `callers`, `digest`, `explain` and `names list`:

```
  if ( (int)datum_absolute_index_to_index_PROP?(a1) != -1 )
// callers of reach_tag_test.exe+0x1D1F20   datum_absolute_index_to_index_PROP?   172 b   52 caller(s)
```

* Every resolver accepts the `?` form back (`func m foo_PROP?` works), and `--where name:` matches
  the stored name.
* `names <m> list --guesses` lists only guesses; `--no-guesses` hides them (also on `export`, so
  guesses need not be pushed into IDA or Ghidra). `--json` carries `confidence` and `guess`.
* `names <m> stats` counts them (`guesses 1202` on reach_tag_test.exe), and `names <m> resolve`
  prints `conf=… GUESS`.
* `REVERSEME_NAME_GUESS_MARK=0` turns the mark off, for example to diff against old output.
* `names <m> audit` checks names against the assert text (below). Fix a name with `label`; the
  new record is high confidence and the guess mark goes away.

## 3. Which verbs use names

**Output.** Every verb that prints a function or global gets its names from the provider:
`func`/`decomp`, `digest` (the header and the `calls:`/`CALL ARGS`/`FIELDS` lists), `explain`,
`callers`/`callees`/`calltree`/`callpath`, `reach`, `guards`, `whyreached`, `callsites`, `cases`,
`fieldio`/`fieldread`/`fieldwrite`, `funcwrites`, `vcalls`, `vtable`, `ripxref`, `dataxref`,
`dgrep`, `callchain`, `imports --sites`, `iatxref --sites`, `tls`/`tlsslot`, `diffreach`.

The decompiler itself keeps emitting address tokens (`sub_<VA>`, `fn_<VA>`, `FUN_<VA>` for tail
calls, `g_<VA>` for RIP globals). Names are substituted **when the output is rendered**
(`rmnames::RewriteText`). The decompile cache stores text keyed by address, so renaming something
never leaves a stale name in the cache.

**Input.** Every `<fn|rva|addr>` argument goes through one resolver, `rmnames::Resolve`. It accepts:

| Form | Example |
|---|---|
| VA or RVA, hex | `0x140678780`, `0x678780`, `678780`, `140678780h` |
| module prefix | `reach_tag_test.exe+0x678780`, `reach_tag_test.exe+object_create` |
| name (case-insensitive, any layer) | `object_create`, ``"c_event_handler::`vftable'"`` |
| name plus offset | `object_create+0x10` |
| synthetic names that the tools print | `sub_140678780`, `FUN_1403D31C0`, `fn_…`, `j_sub_…`, `loc_…`, `g_…`, `DAT_…` |

If a name is on several addresses, the resolver uses the first one and prints them all. A name
that is not found returns close matches:

```
$ reverseme func reach_tag_test.exe object_creat
[ERROR] 'object_creat' is not an address and not a known name in reach_tag_test.exe (1874 names loaded: store=1874 project=0 export=0)
        close matches: cinematic_object_create … object_create object_create_anew object_create_clone …
```

---

## 4. The `names` verb

```
reverseme names <module> stats   [--json]
reverseme names <module> list    [pattern] [--source project|store|export] [--by WHO] [--guesses|--no-guesses] [--max N] [--json]
reverseme names <module> resolve <name|addr> ...
reverseme names <module> audit   [--all] [--json]
reverseme names <module> import  --from ida <db.i64|db.idb> [--native|--idalib] [--no-copy]
                                 --from ghidra <project.gpr|project-dir> <program>
                                 --from proj <file.proj> [--block <name>]
                                 --from file <names.json|.csv|.txt>
                                 [--force] [--dry-run] [--funcs-only] [--by WHO] [--confidence high|med|low]
reverseme names <module> export  --format ida-py|ghidra-py|ghidra-java|json|csv [--out FILE] [--all] [--source S]
reverseme names demangle <?decorated|@file> ...
```

All forms take `--dll <path>` to choose the binary explicitly.

**Warning:** `--dll` also records the path in `.reverseme/dllpaths.txt`. Later runs then resolve
that module name to the same file. Pass `--dll` for a different build only on purpose.

### `audit`: names against the engine's own assert text

MSVC asserts compile to `call F ; cmp/test eax ; jcc ok ; lea rcx,[rip+record] ; call handler`,
and the record's first field is the asserted expression. When F's **return value** is what is
tested, the identifier called first in that expression is F. `audit` counts these votes per callee
over every call site and reports:

* `CONFLICT`: a named function whose consistent vote (at least 2 sites, at least 75%) is a
  different name;
* `suggest`: an unnamed function with a consistent vote.

```
$ reverseme names reach_tag_test.exe audit                                  [2.6s]
  CONFLICT +0x1D1E80   player_mapping_get_input_user_PROP?   asserts say player_mapping_get_input_controller  (4/4 site(s))
  CONFLICT +0x1D1F20   datum_absolute_index_to_index_PROP?   asserts say player_mapping_get_input_user  (4/4 site(s))
  CONFLICT +0x119130   GameGlobals_IsActivityType3           asserts say game_is_multiplayer  (112/112 site(s))
// 23 conflict(s) with an existing name, 425 suggestion(s) for unnamed functions …
```

It writes nothing. Short predicate names (`valid`, `valid_bit`, `reading`) are often inline
members of the asserted object, so read those votes with care; long, specific names are strong
evidence. Apply a finding with `label`.

### Provenance of hand renames

* `label <m> <addr> <name>` writes `by=label`, `confidence=high` and the evidence
  `hand label; replaced '<old>' (by <old writer>)`. It no longer keeps the overwritten record's
  confidence and evidence (which described the old name and carried an import path).
* `tag --name <new>` on a record with a different name writes `by=user` (or `--by`), not the
  previous writer, with `confidence=med` and `renamed from '<old>' (by <old writer>)` unless
  `--confidence` / `--evidence` are given.

`reverseme import` is the superset: the same names rules plus the database's types, prototypes, comments and bookmarks
(docs/release/IMPORT.md); use `names import` when only names are wanted.

### Rules shared by every import

* Records are written to the store of **this binary's SHA**, with `by=ida|ghidra|proj|import`
  (or `--by`) and `confidence=med` (or `--confidence`). The evidence field names the source.
* Auto names are skipped. An existing real name is kept unless you pass `--force`.
* The build is checked. IDA and Ghidra exports carry the SHA-256 of their input file, and a
  mismatch is refused (exit 5). A `.proj` carries no hash, so it is fingerprinted instead (see the
  `proj` section below).
* MSVC-decorated names (`?foo@@YAXXZ`) are stored as a short qualified name (`foo`,
  ``ns::c_foo::~c_foo``, ``c_x::`vftable'``) and the decorated form is kept in the note
  (`decorated: ?foo@@YAXXZ`). The demangler is built in. For template-heavy names it falls back to
  `llvm-undname` (override with `REVERSEME_UNDNAME`). If neither can produce a clean name, the
  decorated name is kept. On 3000 MCC names, 96.5% became clean short names with 0 mismatches
  against `llvm-undname`.
* `--dry-run` prints the counts (`new`, `overwritten`, `unchanged`, `kept`, and the reasons for
  skipping) without writing anything.

### `--from proj`: the Windows GUI project (Xbox-360 ported symbols, GUI labels)

```
$ reverseme names reach_tag_test.exe import --from proj \
    /mnt/windows/Users/<user>/AppData/Local/ReverseMe/projects/mcc.proj
// proj …/mcc.proj: 15 block(s); candidates for 'reach_tag_test':
//   [5] name=reach_tag_test.exe dll=C:\…\HREK\reach_tag_test.exe : 6326 named fn labels, 4362 (69.0%) on this binary's .pdata function starts
//   using block [5] reach_tag_test.exe: 23325 fn + 5440 data label(s), 19100 generic (method_N/ctor/dtor/switch...) skipped
//   9662 new, 0 overwritten, 0 unchanged, 3 kept (existing better name; --force to overwrite)
// wrote 9662 record(s) (by=proj) to ~/repos/reverseme/.reverseme/annotations/cbdd8448a87a433b.jsonl
```

* The block is chosen by matching its `name=` or the base name of its `dll=` against the module.
  Use `--block <name>` to pick one yourself.
* **Fingerprint.** A `.proj` stores no hash, so each candidate block is scored by the share of its
  named function labels that land on this binary's `.pdata` function starts. A block below 60% is
  refused (pass `--force` to override). With the same proj block, the current haloreach.dll scored
  88.3%, and the Feb 2024 haloreach.dll scored 12.7% and was refused.
* Both `labels=` (functions) and `dataLabels=` (globals, tagged `global`) are imported. Global
  names then appear in `func` output: `g_1415AD9B8` becomes `game_engines`.
* Generic GUI placeholders (`method_N`, `ctor`, `dtor`, `deallocate`, `switchD`, `default`,
  `thunk_FUN_…`, `vftable_<hex>_ctor`) are not names and are skipped.

### `--from ida`

```
reverseme names reach_tag_test.exe import --from ida bins/reach_tag_test.exe.i64 --dry-run
// names import reach_tag_test.exe: 101952 item(s) from IDA database bins/reach_tag_test.exe.i64 (native reader)
//   15336 new, 0 overwritten, 0 unchanged, 0 kept (existing better name; --force to overwrite)
//   skipped: 52 auto names, 86563 non-user data/labels, 1 outside the image, …
```

* The database is **read natively** (`src/import/IdbNative.cpp`, the reader `import --from ida` uses): no IDA,
  idalib or Python, about two seconds for the 500 MB database, and the file is only read (no copy). It reads
  IDA 9.x databases with uncompressed sections; for anything else it says why and falls back to idalib.
  `--native` refuses the fallback, `--idalib` goes straight to the exporter below.
* Names imported: every named function, plus labels and data that IDA flags as user names (the per-byte
  flags of the database). String-literal names (`aNetworkFoo`) and other names IDA generated are skipped.
  `--funcs-only` imports functions only. Prototypes the database carries and a comment at the function
  start go into the note. On reach_tag_test.exe.i64 the native and the idalib import agree on 15,277
  names (none different); the native one adds 59 data names, misses 4 very long funclet names, and spells
  prototypes with its own spacing (`T * this` for IDA's `T *__hidden this`).
* **`--idalib`** runs `tools/ida_export_names.py` through IDA's idalib. The database is **copied to a
  temporary directory first**: idalib unpacks and repacks the database next to itself, and the copy keeps
  your `.i64` untouched. `--no-copy` skips the copy. Put `TMPDIR` on a disk, not tmpfs, for a 500 MB database.
  Setup: `uv venv <dir>; uv pip install --python <dir>/bin/python ~/ida-pro-9.3/idalib/python/idapro-*.whl`.
  The IDA directory is read from `~/.idapro/ida-config.json`, `IDADIR` or `REVERSEME_IDADIR`. Set
  `REVERSEME_IDA_PYTHON=<dir>/bin/python`.

### `--from ghidra`

```
reverseme names aclui.dll import --from ghidra <scratch>/gh/proj/Test.gpr aclui.dll --dll <scratch>/gh/aclui.dll
//   5 new, 0 overwritten, 0 unchanged, 0 kept …
```

* This runs `analyzeHeadless <loc> <name> -process <program> -noanalysis -readOnly -postScript
  ExportNames.java`, so the project is not modified. Set `REVERSEME_GHIDRA_HOME` if Ghidra is not
  in `/opt/ghidra`.
* If the project is open in the Ghidra GUI, it is locked and the import fails. Close it first.
* Names imported: primary FUNCTION and LABEL symbols whose source is not DEFAULT (`USER_DEFINED`,
  `IMPORTED`, `ANALYSIS`). External symbols are skipped.

### `--from file`

* JSON can take three shapes: `{"image_base":…, "input_sha256":…, "names":[{"va"|"rva"|"ea"|"address":…, "name":…}]}`,
  `[{"rva":"0x…","name":…}]`, or `{"0x678780":"object_create"}`.
* CSV or TSV: `addr,name` (a header row is skipped). Text: `addr name` or `name addr`, with `#`
  comments.
* An address of at least the image base is treated as a VA. Anything smaller is an RVA.

### `export`: apply our names inside IDA or Ghidra

```
reverseme names reach_tag_test.exe export --format ida-py      --out apply_names.py
reverseme names aclui.dll          export --format ghidra-java > ReverseMeApplyNames.java
reverseme names aclui.dll          export --format ghidra-py   > rm_apply_names.py    # PyGhidra
reverseme names reach_tag_test.exe export --format json|csv
```

* Exports cover the project and store layers. Use `--all` to add PE exports, or `--source`.
* Each script checks the database's input SHA-256 against the binary and refuses another build
  (`FORCE_OTHER_BUILD = True` overrides). A name a user already set in IDA or Ghidra is kept
  unless `OVERWRITE_USER_NAMES = True`.
* **IDA** (File > Script file, or in idalib run `exec(open(p).read())` after `open_database`).
  Verified on a scratch copy of `reach_tag_test.exe.i64`: `10008 renamed, 179 already named so,
  1347 user names kept, 0 failed`. `+0x678780` changed from `sub_140678780` to `object_create`.
* **Ghidra (Java)**: save the script as `ReverseMeApplyNames.java` in a script directory. Verified
  headless on a small DLL: `2 renamed`. Re-importing the result with `--from ghidra` returned the
  same names.
* **ghidra-py** needs PyGhidra, because Ghidra 12 has no Jython. Launch Ghidra with
  `support/pyghidraRun`. This format was generated but **not** verified here.

---

## 4b. C++ template names: display, families, transfer

Binaries built with MSVC carry thousands of template instantiations. Their names are long
(`std::basic_string<char,std::char_traits<char>,std::allocator<char>>::append`), impossible to
search as a family, and each one used to be named by hand. `src/templ/` models them:

* **Name model** (`TName.h`, `TDecor.h`): a name is parsed into scope, template, arguments (types,
  constants, nested templates, pointers/references, function types, lambdas, anonymous namespaces,
  `` `vftable' ``, `` `dynamic initializer for 'x'' ``, constructors/destructors/operators) and parameters. The
  parser reads llvm-undname/undname text, the short form `names import` stores and IDA's underscored
  spelling (`c_flags<enum_e_x,unsigned___int64,41,s_res>_>`). `TDecor.h` is a standalone x64 MSVC demangler
  for decorated names (sig sets, RTTI type descriptors, exports); it agrees with llvm-undname on 3,063
  of the 3,338 decorated names of the sig sets and the three binaries, the rest differing only in
  llvm's spelling of local scopes, function-pointer returns and `&function` template arguments.
* **Display** (`TCompact.h`): `Shown()` compacts every template name: STL aliases (`std::string`,
  `std::wstring`, `std::ostream`, `std::vector<T>::iterator`), default arguments of well-known STL
  templates elided (`vector<T,allocator<T>>`, `map<K,V,less<K>,allocator<pair<const K,V>>>`,
  `unique_ptr<T,default_delete<T>>`, `basic_string<C,char_traits<C>,allocator<C>>`), `class `/`struct `
  words dropped, `Foo<T>::Foo<T>` shown as `Foo<T>::Foo`, a scalar/vector deleting destructor as
  `delete Foo<T>` / `delete[] Foo<T>`. Names with no template argument list are returned unchanged.
  `--full-names` (any verb) or `REVERSEME_FULL_NAMES=1` prints the stored spelling; the compact
  spelling also resolves (`names resolve`, `func`, `callers`, ...) and `names list` matches both.
  The stored name is never rewritten.
* **Compilable output**: `emit` keeps its identifiers unique and valid (`std__vector_int___push_back`;
  `*` and `&` in template arguments become `_ptr` / `_ref`), and writes `names.json` mapping each
  template function's C identifier to its C++ name, so the mapping is reversible. Output for
  non-template names is byte-identical to before.
* **Families** (`Families.h`, `TemplVerb.h`): `templates <module>` groups instances by
  scope + template + arity from the name provider, from library-signature hits (decorated names
  demangled in-tool) and from the virtual functions of RTTI template classes. `--instances T` lists
  one template or member. SQL tables `templates` and `template_instances` (schema 4) carry the same
  data; `names list --template T` filters the listing; the MCP tool `templates` is the read-only form.
* **Clusters and transfer** (`Shape.h`, `Transfer.h`): `templates <module> clusters` hashes each
  function's instruction stream with registers renamed and immediates, displacements, scales and call
  targets abstracted; functions with one hash are the same code up to those parts. `transfer`
  names the unnamed members of a cluster whose named members all belong to one template member:
  `c_static_array<?,64>::get`. Arguments are read back only where the code shows them (value
  constants, struct sizes with exactly one matching type, shared callee names, the RTTI class);
  unknown slots stay `?`. Records are `by=template-transfer`, `confidence med` (all arguments known)
  or `low` (shown with a trailing `?`); a project / store / export / sig name is never replaced without
  `--force`, `--dry-run` prints the counts. `--holdout PCT[,SEED]` hides part of the named template
  functions and measures the proposals against them. A cluster that also contains a plain-named
  function is skipped.
* **Folded instantiations**: when the linker folds identical code (`/OPT:ICF`) one address carries several
  names. `names import` keeps the first as the name and the others as `also: a ; b` in the record's note;
  `names resolve` and `func` show `// also: A<unsigned>::f, ...` and every alias resolves.

## 4c. Names derived from analyses: `by=rpc`, `by=label`, `by=etw`

Analysis verbs propose names and write them through the same store as `tag`/`label` (an existing real name always wins; proposals are printed first,
`--apply` writes; applying twice changes nothing):

| writer | verb | names | confidence |
|---|---|---|---|
| `rpc` | `rpc M --names --apply` | `<Interface>_Proc<N>` server routines, MIDL tables, proxy vtables, client stubs | med |
| `label` | `rpc M --names [--with SPEC]`, `rpc scan SPEC --names` | **label strings**: an RPC client wrapper that references exactly one identifier-like ASCII string (what it hands to a trace helper) becomes `<Interface>_<Label>`; the server routine of that opnum in another module of the set becomes `<Label>_server` | med (own string), low (helper string, TraceLogging event, server routine) |
| `etw` | `etw M --apply` | `Etw_<Event>` thin emitters; `<Event>_emitter` for any function of at most 8 KiB that emits exactly one event | med / low |

`by=label` is also what the manual `label` verb writes (confidence high); the passes above write med or low, so `names M list --by label` shows both and the
confidence column tells them apart. A label name replaces only the generic `by=rpc` name an earlier run wrote for the same function, never a real one. See
docs/RPC.md ("Labels") and docs/ETW.md.

## 5. Current store contents

These counts were taken on 2026-10-09 with `names <m> stats`.

| Module (build) | Names | by |
|---|---|---|
| reach_tag_test.exe (`cbdd8448a87a433b`) | 11534 | proj 9662, registrations 1872 |
| haloreach.dll, current MCC (`738dd2d24ea3aea1`) | 3351 | proj 2553, registrations 798 |

Other `.proj` blocks that match a binary on this machine but have **not** been imported yet
(dry runs):

| Block | Score | Would add |
|---|---|---|
| halo4.dll | 95.1% | 1840 |
| halo4_tag_test.exe | 90.6% | 11853 |

The `MCC-Win64-Shipping` block scores only 4.2% against the current MCC exe. It was made for a
different build and is refused.

---

## 6. Troubleshooting: "I see `sub_`/`FUN_` names"

1. **Check the store.** Read the `[ReverseMe] store:` line on stderr. If it points at an empty or
   unexpected directory, set `REVERSEME_ROOT=~/repos/reverseme`. If
   `REVERSEME_ANNOT_DIR` is set, it overrides everything.
2. **Check the names that loaded.** The `[ReverseMe] names: <mod> sha <sha16> store=N project=N export=N`
   line is printed on stderr. If `store=0`, read the next lines:
   ```
   [ReverseMe] names: WARNING: the store holds NO names for this build, but N record(s) exist for
   M OTHER build(s) of haloreach.dll:
   [ReverseMe]   bc358f9b81c7ca27.jsonl  773 record(s)  module=haloreach.dll  -- not applied: RVAs differ …
   ```
   This means you are looking at a different build of the module, often through `--dll` or a
   stale `dllpaths.txt` entry. Compare `names <m> stats` (binary path and SHA) with the build you
   meant. Port names between builds with `builddiff --port`.
3. **Check whether the function has a name at all.** Run `names <m> resolve 0x<rva>`. The output
   ends in `[store:proj]` and similar, or in `[no name; sub_<VA> fallback]`.
4. **Check whether the name is an auto name.** `names <m> stats` reports `+N auto names like
   sub_/FUN_ ignored` (for example, classify writes `sub_…` as a name).
5. **Check for `--no-project`.** Verbs that take `--no-project` skip **all** name layers for
   output. They still resolve names given as input.
6. **Import what you have.** The Windows GUI's `mcc.proj`, an IDA `.i64` or a Ghidra project can
   all be imported. See §4.
