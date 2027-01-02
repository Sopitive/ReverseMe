# Moving your IDA / Ghidra work over (`import`)

`reverseme import <module> --from ida|ghidra|file ...` brings what you already have in an IDA database or a
Ghidra program into ReverseMe in one command: names, your struct / union / enum / typedef definitions,
function prototypes with their argument and return types, typed globals, comments, bookmarks, local-variable
and stack-frame names, and the function boundaries the database knows. Nothing is typed again by hand.

`--from ida` reads the `.i64` / `.idb` **natively** -- no IDA, idalib or Python needed. It recovers names,
function boundaries, comments (line, function, anterior / posterior), bookmarks, prototypes, typed globals,
structs / unions, typedefs and enums directly from the database. Your Hex-Rays edits (renamed locals, pseudocode
comments), renamed stack-frame variables and bitmask (flag) enums still need idalib (`--idalib`); the import says
how many functions have Hex-Rays edits it left behind. Ghidra, and anything IDA's own API exposes that the native reader does not, go through one neutral
file, `rm-import-v1` (JSON, section 3): an extractor script writes it, the importer reads only that file.

| You have | Run |
|---|---|
| IDA 9.x `.i64` / `.idb` (any; no tools required) | `reverseme import mylib.dll --from ida mylib.dll.i64` -- native reader |
| IDA, and you renamed locals or commented the pseudocode in Hex-Rays | add `--idalib` (needs the `idapro` Python package); or `import-script ida` in the GUI, then `--from file` |
| IDA without idalib (just the GUI) | `reverseme import-script ida --out ida_export.py`, run it in IDA (File > Script file...), then `reverseme import mylib.dll --from file mylib.dll.i64.rm-import.json` |
| Ghidra (headless or GUI) | `reverseme import mylib.dll --from ghidra proj.gpr mylib.dll` or `reverseme import-script ghidra`, run it in the Script Manager, then `--from file` |
| A PDB | `reverseme import mylib.dll --from pdb mylib.pdb` |
| DWARF (gcc, clang, rustc) | `reverseme import ./server --from dwarf` (see DWARF.md) |
| A Unity game (IL2CPP) | `reverseme il2cpp GameAssembly.dll --apply`, the same as `import GameAssembly.dll --from il2cpp` ([IL2CPP.md](IL2CPP.md)) |

Start with `--dry-run`: it prints every count and writes nothing.

## 1. Commands

```
reverseme import <module> --from ida <db.i64|db.idb> [--native|--idalib] [--no-copy]
reverseme import <module> --from ghidra <project.gpr|project-dir> <program>
reverseme import <module> --from file <export.json>
    [--only names,types,protos,locals,comments,funcs,bookmarks] [--dry-run] [--force]
    [--by WHO] [--confidence high|med|low] [--all-protos] [--keep-boilerplate]
    [--report FILE] [--json] [--dll <path>]
reverseme import-script ida|ghidra [--out FILE]
```

| Option | Effect |
|---|---|
| `--native` | `--from ida`: require the native reader; error out instead of falling back to idalib |
| `--idalib` | `--from ida`: use the idalib (Python) extractor instead of the native reader -- needed for Hex-Rays locals and pseudocode comments, stack-frame names and bitmask enums |
| `--only a,b` | import only these categories (default: all) |
| `--dry-run`, `-n` | print the summary, write nothing (no records, no types, no report file) |
| `--force` | overwrite existing real names, existing user types and applied types; accept a build mismatch |
| `--by WHO` | the `by=` written on records (default `ida` / `ghidra` / `import`) |
| `--confidence` | confidence written on name records (default `med`) |
| `--all-protos` | also import the prototypes IDA / Ghidra inferred (library signatures, type libraries); by default only prototypes a person set |
| `--keep-boilerplate` | also import comments the loader / analyzers generated (`UWOP_*`, `jumptable ... case`, `StackCookie`, Ghidra's `RTTI ...` / `::vftable` plates) and any text that repeats on 25 or more addresses |
| `--report FILE` | where the list of skipped / degraded items goes (default `<store>/<sha16>.import-report.txt`) |
| `--json` | the summary as one JSON document |
| `--no-copy` | `--from ida`: open the `.i64` in place (default: a temporary copy; idalib rewrites the database it opens) |

Exit codes: 0 ok, 1 usage, 2 file / store error, 3 the extractor failed, 5 the database is from another build
(refused; `--force` overrides).

## 2. What comes across, and where it goes

| Category (`--only`) | From the database | Lands in | If it cannot be represented |
|---|---|---|---|
| `names` | function, data and label names (user-given; library and loader function names too) | annotation store, `by=ida` / `by=ghidra` | auto names (`sub_`, `FUN_`, `loc_`...), non-user data labels, thunk aliases `j_*`: skipped, counted |
| `types` | structs, unions (members at absolute offsets, arrays, nested structs, pointers), typedefs, enums, function-pointer typedefs | user types store (`<store>/usertypes/<sha16>.types.json`) | see the list below |
| `protos` | user prototypes: argument and return types, parameter names, `const`, calling convention, `void`; typed globals | applied types (the `types <m> set-arg / set-ret / set-global` store) plus the declared signature (`protos` in `<sha16>.applied.json`) | struct by value: counted; a custom (`__usercall`) convention places the arguments held in rcx / rdx / r8 / r9 / xmm0-3 by position, the rest is counted; the prototype text is kept as a note either way |
| `locals` | user-renamed / retyped local variables, user-named stack-frame variables | notes on the function's record | always notes (below) |
| `comments` | regular, repeatable, function, anterior, posterior, pseudocode (Hex-Rays) comments; Ghidra EOL / pre / post / plate / repeatable | notes on the record of the address | loader boilerplate skipped (`--keep-boilerplate`) |
| `bookmarks` | IDA bookmarks; Ghidra `Note` bookmarks | notes on the record of the address | -- |
| `funcs` | function starts and ends | tag `function-start-hint` + a note for every start this tool's index lacks; counts of both differences | -- |

Names follow `names import` exactly: a real name already in the store is kept unless `--force`; a name
from a signature set (`by=sig:*`) is replaced; the input file's SHA-256 must match.

**Types.** The database's definitions become user types, and the user's names win: an inferred type with
the same name is renamed `<name>_inferred`; an existing user type of the same name is kept unless `--force`.
Degraded, never fatal (each is counted by reason and listed in the report file):

* enum -> an integer typedef of the enum's width; the enumerators are written to
  `<store>/usertypes/<sha16>.import-enums.h`
* bitfields -> one storage integer per unit (`_bits_<hex offset>`); the bitfield names are in the report
* function pointers (typedefs, members) -> `void *`
* a member whose type cannot be mapped, or whose mapped size differs from the database's -> `uint8_t name[size]`
* a pointer to a type the database does not define -> a forward declaration (`struct X *`)
* flexible / zero-length arrays -> dropped
* a struct whose members end past the database size is flagged ("layout larger than the database size");
  members that end before it are listed as a gap (padding is not an error)
* names: `Outer::Inner`, `X::$<hash>` and other non-identifiers become `Outer_Inner`, `X_anon_<hash>`; a type whose name
  is also a function or data name of the database (`_stat64i32`) gets a `_t` suffix, because the emitted externs would clash
* compiler built-ins (`__m128`, `__m256i`, `__int128`, `_BYTE`...) are never defined as structs: a member of that type
  becomes a byte blob, a pointer to it `void *` (they would collide with `<immintrin.h>` in `emit`)

IDA / Ghidra spellings are mapped to the tool's scalars: `__int64`, `unsigned __int8`, `_DWORD`, `_QWORD`,
`_BOOL4`, `undefined4`, `qword`, `uint`, `longlong`, `pointer`, `byte`, `HANDLE`, `LPVOID`, `LPCSTR`, `DWORD_PTR`,
`wchar_t` and the usual Windows typedefs. A type the database leaves to a type library (`errno_t`, `FILE`) is
exported with its definition, so the mapping does not stop at the local types.

**Signatures keep their spelling.** The prototype is printed the way the database spells it: `func` shows
`void __fastcall c_network_message_election_refuse::encode(c_bitstream *packet, int message_storage_size, const void *message_storage)`,
the parameters take the database's names (in the body too), a declared `void` return drops `return v;` and the result
variables nobody reads, and `Class::method` names are printed as written (`emit` and `decompile-all` keep C identifiers:
`Class__method`). Types the database lists beyond the arguments dc found stay in the signature; extra arguments dc found
beyond the declared ones are appended (`a4`). A parameter the database leaves untyped that is handed to a callee whose
parameter is a user struct pointer takes that type too (Hex-Rays does the same), and a local loaded from a member is named
after it (`accumulator_bit_count = packet->m_bitstream_data.accumulator_bit_count;`, the returned one `result`; the first
variable that earns a name keeps it, later ones stay `vN`; `--no-name-locals` turns it off). `types <m> applied` lists
the stored signatures as `proto` lines.

**Locals are notes.** `types <m> set-local` names a variable the way `func` prints it (`v3`); the numbers
do not match IDA's or Ghidra's variable names and our output carries no stack offset to match them by, so a
guess would put a type on the wrong variable. The names, types and locations are kept as
`[import:ida] local <name> : <type> @ reg r8 | stack -0x20` lines in the note of the function (`show <module> <fn>`),
and the count is reported.

**Notes.** Comments, bookmarks, locals and hints are `[import:<tool>] <kind>: text` blocks in the `note` of the
annotation record at their address (one record per address: name, tags, note), with a tag (`ida-comment`,
`ida-bookmark`, `ida-proto`, `ida-locals`, `function-start-hint`). `show`, `find --tag ida-comment`,
`names list` and the SQL `annotations` table (`reverseme sql <module> "select * from annotations where tags like '%ida-comment%'"`)
see them. A re-import replaces the blocks of the categories it covers (so edits in IDA come across, and the
import is idempotent: the second run writes 0 records); text you wrote by hand in the same note stays.

## 3. The `rm-import-v1` format

One JSON object. Addresses are RVAs (hex strings `"0x1A30"`); sizes and offsets are bytes; an integer
field may be a number or a string (`"0x..."`, decimal, `"-0x.."`) because JSON numbers are doubles
(the exporters use strings only above 2^53). Every section is optional; `parts` lists the ones the
exporter filled in (a section absent from `parts` is never used to remove earlier imports).

```
{ "format": "rm-import-v1",
  "tool": "ida" | "ghidra", "tool_version": "9.3",
  "database": "mylib.dll.i64", "module": "mylib.dll", "input_file": "C:\\...\\mylib.dll",
  "input_sha256": "<64 hex>", "input_md5": "<32 hex>",           the build check
  "image_base": "0x180000000",
  "parts": ["names","funcs","protos","locals","types","globals","comments","bookmarks","segments"],

  "names":   [ {"rva":"0x1A30", "name":"ParseHeader", "kind":"function|data|label",
                "user":true, "library":false, "public":false, "source":"USER_DEFINED"} ],

  "functions": [ { "start":"0x1A30", "end":"0x1B10", "name":"ParseHeader", "user_name":true,
                   "library":false, "thunk":false, "noreturn":false,
                   "user_proto":true, "prototype":"int __fastcall(Header *h, unsigned int n)",
                   "cc":"__fastcall", "ret":"int", "variadic":false, "usercall":false,
                   "params": [ {"name":"h","type":"Header *","location":{"kind":"reg","reg":"rcx"}} ],
                   "locals": [ {"name":"count","type":"int","location":{"kind":"stack","offset":-24},
                                "comment":"", "source":"hexrays-user"} ],
                   "frame":  [ {"name":"buf","type":"char [64]","offset":-88,"frame_offset":0,"size":64} ],
                   "comment": "<Ghidra plate comment>" } ],

  "types": { "structs":  [ {"name":"Header","union":false,"size":24,"comment":"",
                            "members":[ {"name":"magic","offset":0,"size":4,"type":"unsigned int"},
                                        {"name":"tag","offset":4,"size":16,"type":"char","dims":[16]},
                                        {"name":"f","offset":20,"size":4,"type":"unsigned int",
                                         "bitfield":{"bit_offset":0,"bit_size":3},"comment":""} ]} ],
             "typedefs": [ {"name":"rm_u32","type":"unsigned int","funcptr":false} ],
             "enums":    [ {"name":"Mode","width":4,"bitfield":false,"members":[{"name":"OFF","value":0}]} ],
             "funcptrs": [ {"name":"Callback","type":"int (__cdecl)(void *, int)"} ],
             "forward":  [ {"name":"Opaque"} ] },

  "globals":   [ {"rva":"0x16040","name":"g_widget","type":"struct rm_widget","size":56,"dims":[]} ],
  "comments":  [ {"rva":"0x1A34","text":"...","kind":"regular|repeatable|function|function-repeatable|anterior|
                  posterior|pseudocode-anchor|eol|plate","function":"0x1A30"} ],
  "bookmarks": [ {"rva":"0x1A30","description":"start here","category":""} ],
  "segments":  [ {"name":".text","start":"0x1000","end":"0x1B000","class":"CODE","perm":"r-x"} ],
  "notes":     [ "Hex-Rays is not available: ..." ] }
```

Types are C-like STRINGS plus structured members, so the importer maps them itself: `type` is the member's
element type, `dims` the array dimensions (IDA / Ghidra arrays are reported as element type + dims), `size`
the member's total size in bytes (the importer checks its mapped size against it). A bitfield member has
`offset` = the byte holding its first bit, `size` = the storage type's size.

A hand-written or converted file works the same: only `format` and the sections you have are needed, and
`input_sha256` makes the build check effective (without it the importer says so and applies to the module as
given).

## 4. The extractors

**IDA, native (default for `--from ida`): no IDA / idalib / Python.** The reader parses the database file
directly -- the IDA 9.x ("v910") container, the ID0 B-tree, netnodes, the serialized `tinfo_t` type strings
and the TIL "Local type definitions" section -- and fills the document in process (no JSON round-trip). It
recovers names, function boundaries, comments of every kind the disassembly shows, bookmarks, function prototypes (return / calling convention /
parameter types, with ordinal type references resolved through the TIL), typed globals, typedefs and enums.
The per-byte flags (ID1) tell a user-given name from one IDA generated (string literals `aFoo`, names derived
from a type), as idalib's `has_user_name` does, so generated data names are skipped like with `--idalib`
(a database whose ID1 does not have the expected shape counts every name as user-given, with a note).
On a ~500 MB `.i64` this is a few seconds and needs nothing installed. Uncompressed databases only (the
common case); a zstd/zlib-compressed section is detected and reported. `--native` forces this path (errors
instead of falling back); `--idalib` uses the Python path instead. **Hex-Rays user edits (local
variables, pseudocode comments), stack-frame names and bitmask (flag) enums are not decoded natively**; the
import counts the functions with Hex-Rays edits and says so, and `--idalib` imports them.

**IDA, with idalib** (`--from ida --idalib`): runs `tools/import/ida_export.py` (embedded in the binary) with
`REVERSEME_IDA_PYTHON` (a Python with the `idapro` wheel from `<IDA>/idalib/python`; default
`~/.cache/reverseme/idavenv/bin/python` when it exists, else `python3`) and `REVERSEME_IDADIR`. The database is
copied to `$TMPDIR` first (idalib unpacks and rewrites what it opens) and closed without saving; put `TMPDIR`
on a disk with room for the database. 100k names, 98k functions and 400k comments export in about 30 seconds.

**IDA, without idalib**: `reverseme import-script ida --out ida_export.py`; in IDA: File > Script file... >
`ida_export.py`. It writes `<database>.rm-import.json` next to the database and prints the path. Set
`RM_IMPORT_OUT` / `RM_IMPORT_ONLY` (e.g. `names,types`) in IDA's environment to change that. It uses the
IDAPython API: local types (`ida_typeinf`), `ida_funcs`, `ida_nalt`, `ida_bytes` comments, the Hex-Rays
user data (`restore_user_lvar_settings`, `restore_user_cmts`) when the decompiler is installed, and the
bookmark list. A missing decompiler only drops the pseudocode comments and the local variables (it says so
in `notes`). Tested on IDA 9.3.

**Ghidra, headless** (`--from ghidra <project.gpr|dir> <program>`): runs `analyzeHeadless ... -process <program>
-noanalysis -readOnly -postScript ghidra_export.java` (Ghidra at `REVERSEME_GHIDRA_HOME`, default
`/opt/ghidra`; close the project in the GUI first). A project under a dot-directory (`~/.cache/...`) is reached
through a symlink, because Ghidra refuses such paths.

**Ghidra, GUI**: `reverseme import-script ghidra --out <dir>`, add the directory in Window > Script Manager
(script directories), run `ghidra_export.java`; it asks for the output file. Then `--from file`.
Exported: functions, labels and namespaces, signatures with custom storage and calling convention,
local variables the user named, Structure / Union / Enum / TypeDef / FunctionDefinition data types, typed
data, EOL / pre / post / plate / repeatable comments, `Note` bookmarks (Analysis / Info / Warning bookmarks
are tool-generated and skipped), memory blocks.

## 5. Where things are written

| File | Content |
|---|---|
| `<store>/<sha16>.jsonl` | annotation records (names and note blocks) |
| `<store>/usertypes/<sha16>.types.json` | user types (merged with what is there) |
| `<store>/usertypes/<sha16>.applied.json` | applied argument / return / global types |
| `<store>/usertypes/<sha16>.import-enums.h` | the enumerators of the imported enums |
| `<store>/<sha16>.import-report.txt` | counts, reasons, and one line per skipped or degraded item |

`<store>` is the annotation store (`reverseme help store`; `REVERSEME_ANNOT_DIR` redirects it). Nothing is
written with `--dry-run`.

## 6. Checking the result

```
reverseme names mylib.dll stats                       # records by writer
reverseme types mylib.dll applied | head              # what was applied where
reverseme types mylib.dll show Header                 # one imported layout
reverseme types mylib.dll check                       # accesses that conflict with the imported layouts
reverseme func mylib.dll ParseHeader                  # typed signature, names in callees
reverseme show mylib.dll ParseHeader                  # the notes: comments, proto, locals
reverseme find mylib.dll --tag ida-comment            # every function with an imported comment
```

`types <m> check` after an import is how you find a struct whose layout the code contradicts (a width clash,
a read past the end): the database may be wrong, or a type library's version may differ from the build's.

## 7. Limits

* IDA / Ghidra data-flow facts the database holds but this tool does not model (value ranges, xref types,
  struct-offset operands, enum-typed immediates, switch overrides, patched bytes) are not exported.
* Imported local variable names are notes, not names in `func` output (section 2); parameter names are printed.
* Types of arguments pass through `types apply`: pointers to imported structs change the printed signature and the
  body; scalars print as the database spells them in readable output, and in `emit` when their width matches dc's.
* Prototypes with a custom (`__usercall`) calling convention type the arguments in rcx / rdx / r8 / r9 / xmm0-3 only;
  the signature is not printed in the database's spelling.
* Types flow from callers to callees only with `--propagate-types` (`reverseme docs types`).
* A bitfield group is one integer; the individual bit names are in the report, not in the layout.
