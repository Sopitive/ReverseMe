# SQL: the analysis as a database

`reverseme db <module>` writes everything the tool knows about one binary into a SQLite
database; `reverseme sql <module> "<query>"` queries it, read-only. It exists so that a
question that cuts across functions, names, strings, call edges and types is one query, for
someone working by hand or for a small model that is shown the schema (`reverseme help sql`),
instead of a chain of verbs.

It is a QUERY LAYER: every table is generated from the structures the verbs print from, and
nothing about how the index, the decompiler, the type solver or the annotation store keep
their data changed. A row agrees with what `funcs`, `callers`, `strings`, `imports`, `names`,
`classes`, `types` and `sigs match` print (the project's tests check this).

```
reverseme sql mylib.dll "SELECT display, size FROM unnamed_v ORDER BY size DESC LIMIT 10"
reverseme sql mylib.dll ".tables" ".schema xrefs"
reverseme sql mylib.dll --attach their=symbols.csv "SELECT ... FROM their t JOIN functions f ON f.rva = rva(t.rva)"
reverseme db  mylib.dll                       # build/refresh explicitly; prints row counts
```

## Where it lives, and when it is rebuilt

`<cache>/<sha16>.sqlite`, next to the index (`<sha16>.idx`) and the decompiler caches
(`REVERSEME_CACHE_DIR`, else `.reverseme/cache`). `db --out FILE` writes elsewhere and
`sql --db FILE` reads that file.

The table `meta` records the inputs the database was built from (`fp_*` rows):

| key | what changes it |
|---|---|
| fp_sha256 | a different build of the binary (a different file altogether) |
| fp_index | the analysis index: extraction version, build time, body hash. A rebuilt `reverseme` rebuilds the index, and so the database |
| fp_names | the annotation store file of this build (size + mtime), the GUI project file, `REVERSEME_NAME_GUESS_MARK` |
| fp_usertypes | `usertypes/<sha16>.types.json` / `.applied.json` (`types <m> import / apply / set-*`) |
| fp_sigs | the signature set files found (`sigs stats`) |
| fp_facts | the type-fact cache (`<sha16>.tyfacts`) when it is usable |
| fp_schema, fp_tool | the schema version (src/sql/Schema.h) and the tool version + git hash |

`sql` recomputes these on every run (hashing the binary and opening the index: ~0.3 s on a
35 MB binary) and rebuilds when any differs, saying which on stderr
(`[db] reach_tag_test.exe: names changed -- building ...`). A rebuild writes a temp file and
renames it over the old one, so a concurrent reader never sees a half-written database.
Imported and optional tables (`bytecmp`, `semantic`, `equiv`, `emit`, `insns`, `immediates`, `inline_sites`, `field_access`) are copied into the rebuilt database; `functions.probe` ... are re-filled from `emit`.

| binary | functions | build | size | with inferred types |
|---|---|---|---|---|
| reach_tag_test.exe | 102,251 | 3.8 s | 95 MB | 6.4 s, 146 MB |
| haloreach.dll | 33,551 | 1.1 s | 25 MB | 2.5 s, 44 MB |

(32 threads; the index existed. Building the index itself adds 1-2 s.)

## Read-only

The database is opened with `SQLITE_OPEN_READONLY`, and an authorizer refuses ATTACH and
DETACH (VACUUM INTO attaches, so it is refused too): a query cannot change the database or
write any other file. TEMP tables are allowed (they live in memory), which is how `--attach`
works and how a multi-statement query can stage intermediate results:

```
reverseme sql mylib.dll "CREATE TEMP TABLE hubs AS SELECT dst FROM xrefs WHERE kind = 'call'
                         GROUP BY dst HAVING count(*) > 500; SELECT count(*) FROM hubs"
```

## The tables

`reverseme help sql` prints the full schema with one example per table (it is generated from
src/sql/Schema.h, the same text that creates the tables). In short:

| table | from | one row per |
|---|---|---|
| functions | `funcs` (.pdata + discovered + named code) + index traits | function: rva, size, end, name / display / name_source / name_by / confidence, is_thunk, is_stub, is_import_thunk, n_insns, n_blocks |
| xrefs | the index (direct call sets, indirect edges) + a per-site rescan | reference: src_func, src_rva, dst, kind, aux, slot |
| strings, string_refs | `strings` (min 4, ASCII + UTF-16) | literal; code site that loads a literal or an address inside it (`offset` > 0: a `lea` into the middle, e.g. the tail of a format string) |
| imports, import_refs | `imports --sites` | import; `call/jmp [iat]` site |
| exports, sections | the PE | export; section |
| names, annotations | the name provider (`names`), the annotation store (`show`) | name in effect; store record |
| globals | code's data targets + named + typed data | data address |
| vtables, vtable_slots, classes, class_bases | the RTTI model (`classes`, `class`) | vtable; slot; class; ancestor |
| class_defs, class_members | the class association layer (`classes --members`, `class`; [CLASSES.md](CLASSES.md)): every class (RTTI, found by constructor, named, yours) and which function belongs to which class in what role, from every source in one table | class; (function, class, role) membership with `source`, `confidence`, `user`, `shadowed` |
| types, fields | user types (`types import`) + the type DB (`types list`) | struct; member |
| func_types, params, user_applied | the type DB's signatures + user-applied types | prototype; parameter; applied record |
| sig_matches | `sigs <m> match` over every set found | library-signature hit |
| templates, template_instances | `templates <m>` (names, signature hits, RTTI template classes) | C++ template (scope, name, arity, n_instances, min/max code size); one function of it (rva, args, size, name, demangled, member, source, kind) |
| resources, rich_header | the PE file (`resources`) | resource leaf (type, name, lang, rva, size, codepage); Rich-header entry (prodid, build, count) |
| bytecmp, semantic, equiv, emit | imported (`db --import-...`) | recompiled-function byte comparison; semantic-gate result; equivalence verdict; emit-tree manifest + compile row |
| answers | `ask` (docs/ASK.md) | what Jev answered about one function for one question: choice, probability, evidence score; the cache of `ask` |
| insns, immediates | `db --insns` / `--immediates` (optional, large) | instruction (operand kinds, registers, immediate, displacement); instruction with an immediate |
| inline_sites | `db --inlines` (optional) | inlined body: the region, the template function it repeats, confidence, how much of the template matched, register bindings |
| field_access | `db --fieldio DIR` (optional) | `p->member` access of a typed decompile |
| meta | the build | key/value (module, image base, versions, fingerprints, row counts) |

Views: `callers_v` / `callees_v` (call edges with both names), `class_methods_v` (class_members with the function's name and size, guesses you overrode left out), `unnamed_v`,
`game_code_v` (the functions no embedded library owns: needs `db --sdk auto`), `string_users_v`, `import_users_v`, `import_calls_v` (the imports a function calls, directly or through
an import thunk), `no_callers_v`, `answers_v` (answers with the function's name and size), and
`ledger_v`, the per-function rebuild ledger (below).

### xrefs kinds

| kind | source | meaning |
|---|---|---|
| call | per-site scan | `call imm` |
| tail | per-site scan | `jmp imm` leaving the function (a tail call) |
| jump | per-site scan | a conditional jump leaving the function |
| data_read, data_write | per-site scan | a RIP-relative operand on data (IAT slots go to import_refs) |
| addr_taken | scan / index | `lea` of a data address; for a function target, the index's address-taken edge |
| vcall | index | virtual call whose vtable is known at the site |
| this_typed | index | virtual call through a this-typed `this`: a candidate target |
| fnptr_table | index | entry of a function-pointer table the function references |
| vtable_slot | index | an RTTI vtable slot (src_func NULL, src_rva = the slot cell) |
| data_ptr | index | an aligned 8-byte pointer to a function stored in data, outside RTTI vtables (src_rva = the cell, aux = the first cell of its run, slot = index in the run); `callers`/`xref` print the same edges |

`call` + `tail` are exactly the index's direct edges (`callers --direct`): the builder
re-decodes every indexed range the way the index extractor does, and checks per function that
the call/tail targets it found equal the index's call set (meta `xref_index_only_edges` /
`xref_scan_only_edges` count any difference; an index edge the scan did not see is still
written, with src_rva NULL). The indirect kinds are the index's records verbatim, so
`callers` (which prints direct + indirect) and the table never disagree.

### Names

`functions.name` is the name in effect, as stored (precedence project > store > export;
auto names like `sub_<VA>` are never names), NULL when there is none. `functions.display` is
what `funcs` prints: the name with a `?` when it is a guess (low confidence or `*_PROP`), else
`sub_<VA>`. `name_by` is the store record's writer (`label`, `sig:<set>`, `ida`, ...).

### Types

User types (`types <m> import`) are always included, with their members flattened through
anonymous unions/structs. The inferred type DB (origin rtti / tagdefs / inferred) needs the
type facts, which take minutes to extract on a large binary the first time; `db` includes it
when the facts are already cached (after one `types <m> stats`), `db --types` extracts them,
`db --no-types` leaves them out. Meta `types_inferred` says which happened.

## The `sql` verb

```
reverseme sql <module> "<query>" ["<query>"...] [--json | --csv] [--limit N] [--raw]
              [--attach NAME=FILE.csv]... [-f FILE | -] [--db FILE] [-q]
```

- Several statements (`;`-separated) and several query arguments run in order. Dot commands
  on a line of their own: `.tables` (with row counts), `.schema [table]`, `.help`.
- Table output (default) is capped at 200 rows per statement (`--limit N`, `--limit 0` = all);
  `--json` and `--csv` print everything unless `--limit` is given.
- After each statement stderr gets `// 5 row(s) in 0.12 s` (`// 500 row(s), first 200 shown (--limit N,
  --limit 0 for all) in 0.12 s` when the table was cut); stdout carries only the data, so
  `--csv` / `--json` output can be piped as is.
- Address columns (rva, va, end, dst, src_func, func, caller, callee, site, vtable, aux, col,
  `*_rva`, `*_va`) print as `0x` hex in all three formats; `--raw` prints integers.
- Functions: `tohex(x)`, `fromhex('0x1a2b')`, `rva(x)` (an RVA from an RVA, a VA, a `0x..`
  string or a `sub_<VA>` name), plus SQLite's own (printf, json_*, math functions).
- Exit codes: 0 ok, 1 SQL error, 2 bad usage / module not found, 3 the database could not be
  built or opened, 4 an `--attach` file could not be loaded.

### --attach

`--attach NAME=FILE` loads a CSV (tab-separated when the header has tabs and no commas) into
the TEMP table NAME. The header row names the columns (non-identifier characters become `_`).
Per column: every non-empty value `0x...` -> INTEGER, the original text kept in `<col>_text`;
all decimal -> INTEGER; all numeric -> REAL; else TEXT. Empty cells are NULL. A column of VAs
joins through `rva()`:

```
reverseme sql reach_tag_test.exe --attach their=their_names.csv \
  "SELECT t.rva, t.name AS theirs, f.name AS ours, t.confidence FROM their t
   JOIN functions f ON f.rva = rva(t.rva)
   WHERE f.name IS NOT NULL AND f.name <> t.name ORDER BY t.confidence DESC"
[sql] attached their from their_names.csv: 8 row(s); rva (hex -> integer; text in rva_text), size (integer), name, confidence (real)
rva       theirs                      ours                              confidence
--------  --------------------------  --------------------------------  ----------
0x956B0   unit_euler_aiming_update    unit_euler_aiming_update_PROP            0.9
0x15F7D0  tag_files_pin_layout_cache  tag_files_pin_layout_cache_PROP          0.7
0xFE700   progress_create             progress_new_PROP                        0.6
0x1C30E0  file_location_get_path      file_location_get_full_path_PROP         0.4
0x4BA50   lambda_invoke               operator()                               0.2
(stderr: // 5 row(s) in 0.01 s)
```

## Imported tables

```
reverseme db mylib.dll --import-bytecmp out/mylib/rows.json      # from `reverseme bytecmp`
reverseme db mylib.dll --import-semantic gate.txt                # compare ... --semantic [--verbose] > gate.txt
```

`bytecmp(rva, va, name, orig_size, new_size, exact, exact_reloc, sim, ni_orig, ni_new)` holds
`reverseme bytecmp`'s per-function rows (docs/BYTECMP.md); `semantic(rva, status, seeds_compared,
seeds_run, mismatched, reason)` the semantic gate's per-function lines (the gate prints only
non-ok functions unless `--verbose`). Importing again replaces the table; meta
`import_bytecmp` / `import_semantic` / `import_equiv` / `import_emit` name the source.

### Inlined bodies (optional table)

```
reverseme db mylib.dll --inlines
reverseme sql mylib.dll "SELECT template_name, count(*) n FROM inline_sites WHERE conf >= 1 GROUP BY template ORDER BY n DESC LIMIT 20"
reverseme sql mylib.dll "SELECT s.func, s.start_rva, s.end_rva FROM inline_sites s WHERE s.template = 0x16EF8 AND s.conf >= 1"
```

`inline_sites` holds what `reverseme inlines <m> --all` prints: one row per region of a function that repeats a small function of
the module (`kind = 'function'`) or a region repeated across the module with no function of its own (`kind = 'repeated'`; `template` is a
function holding the first copy, `template_start` that copy). `conf` is 2 / 1 / 0 (about 80-95% / 65-90% / below 60% right against a PDB's inline
records, less on game code), `template_callers` the template's direct callers plus code that takes its address (0 caps conf at 0).
Schema version 4 added the table. The scan costs 2 to 8 s on a 2 to 5 million instruction module and survives a rebuild.
See DECOMPILER.md "Inlined functions".

### Instructions, immediates and field accesses (optional tables)

```
reverseme db mylib.dll --insns            # insns + immediates
reverseme db mylib.dll --immediates       # immediates only (small)
reverseme db mylib.dll --fieldio out/typed   # field_access from `decompile-all --types --out out/typed`
reverseme db mylib.dll --fieldio out/typed --fieldio-for s_player   # one struct
```

`insns(func, rva, mnemonic, op1_kind, op1_reg, op2_kind, op2_reg, imm, disp, size)` has one row per
instruction of every function (capstone; `func` is the function range's start). `op*_kind` is `reg`,
`imm`, `mem` or NULL; `op*_reg` is the register name (`reg`) or the base register of the memory operand
(`mem`; `rip` for RIP-relative). `imm` is the first immediate operand as capstone reports it (branch
and call targets are RVAs; the third operand of `imul r, r/m, imm` counts), `disp` the first memory
operand's displacement. The mnemonic is capstone's (`je`, not `jz`). `immediates(func, rva, mnemonic,
imm, width)` is the subset with an immediate that is not a branch target, `width` the operand size in
bytes. Cost on haloreach.dll (33,550 functions): 2.35M instruction rows, 326k immediate rows, +158 MB,
6 s. Both survive a rebuild. The questions they answer:

```
-- every `cmp reg, 0x10`
SELECT func, rva FROM insns WHERE mnemonic = 'cmp' AND op1_kind = 'reg' AND imm = 0x10;
-- every `and reg, 0xf`, `imul reg, ?, 0xf0`, `mov edx, 0x800`
SELECT func, rva FROM insns WHERE mnemonic = 'and' AND op1_kind = 'reg' AND imm = 0xf;
SELECT func, rva FROM insns WHERE mnemonic = 'imul' AND imm = 0xf0;
SELECT func, rva FROM insns WHERE mnemonic = 'mov' AND op1_reg = 'edx' AND op2_kind = 'imm' AND imm = 0x800;
-- stack frame sizes, largest first
SELECT func, imm AS frame FROM insns WHERE mnemonic = 'sub' AND op1_reg = 'rsp' AND op2_kind = 'imm' ORDER BY imm DESC LIMIT 20;
-- who touches [reg + 0xd8], whatever the register
SELECT DISTINCT func FROM insns WHERE disp = 0xd8 AND (op1_kind = 'mem' OR op2_kind = 'mem');
```

`field_access(func, site, struct, offset, size, rw, member, line)` comes from a typed decompile
(`decompile-all --types`): every `p->member` the C text prints, with the struct of the pointer (member
chains give one row per hop, each offset relative to its own struct), the member's byte offset and width,
and `rw`: `r`, `w`, `rw` (compound assignment, `++`) or `addr` (`&p->member`). `line` is the line in the
function's C text (`fn/<RVA>.c`); `site` is NULL because the text has no instruction addresses. It
reads the tree's `types.h`, so `--fieldio` works on exactly the types the decompile used. It does not see
accesses the decompiler left as raw `*(_DWORD *)(p + 0x1CC)`; for those use `insns.disp`.

```
SELECT func, line FROM field_access WHERE struct = 't_tls' AND offset = 0x188 AND rw IN ('w', 'rw');
```

### The rebuild ledger

```
reverseme db mylib.dll --import-bytecmp rows.json --import-equiv eq.jsonl --import-emit out/emit
```

`--import-equiv F` (repeatable) loads JSON lines from a differential-execution test of the
rebuilt functions against the originals (one object per function: `rva`, `cls`, `seeds`,
`detail`; a later file's row for the same rva wins) as `equiv(rva, verdict, class, seeds, detail)`; verdict is `equivalent` (class `eq`),
`equivalent-soft` (a `~class`: differs only where the ABI leaves the value undefined),
`uncheckable`, `not-run` (`nounit` / `nocompile` / `noload`) or `differs`. `--import-emit P`
(repeatable) loads an emit tree (`P` = its directory, or `manifest.jsonl` / `compile.jsonl`) as
`emit(rva, name, file, emitted, compiled, errors, err_class, err_first, probe, frame,
callee_regs, tail, tail_to, ret_type, ret_width, lang, opt, region_tag, eha, gs, tls, why, helpers,
ret_void, ret_narrowed, ret_reason, params_narrowed)`; `compiled` is NULL when the tree has no
`compile.jsonl` row for the function. The import also fills `functions.probe, frame, eha, gs,
callee_regs, tail, ret_width, lang, opt, region_tag, helpers, ret_void, ret_narrowed` (NULL for a
function without an emit row, and for every function before the first import), so a query needs no
join: `SELECT display FROM functions WHERE probe > 0 AND probe < 4096`. `ret_void` / `ret_narrowed` /
`params_narrowed` record a prototype changed on purpose, `ret_reason` why (`reverseme docs emit`).

The view `ledger_v` joins `functions` with `emit`, `equiv`, `bytecmp` and `semantic`, one row
per function, and derives `status` (the best state reached):

| status | meaning |
|---|---|
| byte-exact | bytecmp: identical bytes |
| byte-exact-except-relocs | identical outside the relocation fields |
| equivalent | equiv verdict `equivalent` or `equivalent-soft` |
| compiles / compile-fails | the emitted C compiles / does not |
| decompiled | emitted, and the tree has no compile data for it |
| not-emitted | the manifest says no body was written (`why` in `emit`) |
| unnamed-stub / stub | no emit row; the body is a stub or thunk (with no name / with a name) |
| untracked | none of the above |

Other columns: `compiles`, `equivalent`, `equiv_class`, `byte_match` (`exact`,
`exact-except-relocs`, `similar`), `similarity`, `semantic` (the gate's status), and the manifest
flags `probe eha gs tls callee_regs tail ret_width lang opt region_tag` (all of them also in `functions`). On haloreach.dll
(33,550 functions; the emit tree, bytecmp `rows.json` and an equivalence run on 500 functions):

```
reverseme sql haloreach.dll "SELECT status, count(*) n FROM ledger_v GROUP BY status ORDER BY n DESC"
status                    n
compiles                  28666
byte-exact                 2242
byte-exact-except-relocs   2217
equivalent                  390
not-emitted                  35
```

`howto track-rebuild` has the whole recipe.

## Recipes

`reverseme howto track-rebuild` (the per-function ledger), `howto sql-csv` (an external names CSV against ours and the byte matches),
`howto sql-unnamed-strings` (naming candidates), `howto sql-vtable-callers` (who can reach a
method through a vtable), `howto sql-no-callers` (entry points, callbacks, dead code). A few
more one-liners:

```
-- the 20 most-called functions that still have no name
SELECT f.display, count(DISTINCT x.src_func) n FROM xrefs x JOIN functions f ON f.rva = x.dst
WHERE x.kind IN ('call','tail') AND f.name IS NULL GROUP BY x.dst ORDER BY n DESC LIMIT 20;
-- functions that write a global and call a given import
SELECT DISTINCT w.src_func FROM xrefs w JOIN import_refs i ON i.func = w.src_func
WHERE w.kind = 'data_write' AND w.dst = 0x1A2B3C0 AND i.import LIKE '%!EnterCriticalSection';
-- every name the signature sets would give that differs from the name in effect
SELECT m.func, m.name, f.name FROM sig_matches m JOIN functions f ON f.rva = m.func
WHERE f.name IS NOT NULL AND f.name <> m.name;
```

## Limits

- Handler tables without RTTI show up as `xrefs` kinds `data_ptr` / `fnptr_table` (no calling
  function), not in `vtables`; `howto sql-vtable-callers` has the query.
- Calls through pointers with no static evidence (heap objects, arguments, globals written at
  run time) are not edges, as in `callers`; `no_callers_v` is "nothing static references it".
- `data_read` / `data_write` / `addr_taken` cover RIP-relative operands only (x64 code
  addresses data that way); a pointer to data held in a register is a field access, which
  `fieldio` answers.
- The database describes one build. A different build (another sha256) gets its own file;
  names do not move between builds here (`builddiff --port` does that).
- The Windows build builds and queries the same database; its type-fact extraction runs
  serially, so `db --types` on a large binary is slow there.

## Resources and the Rich header

`resources(type, name, lang, rva, size, codepage)` and `rich_header(prodid, build, count,
product, toolset)` are read from the PE file itself (`reverseme help resources`), always present:

```
reverseme sql haloreach.dll "SELECT product, build, sum(count) c FROM rich_header GROUP BY prodid, build ORDER BY c DESC LIMIT 3"
product       build  c
Utc LTCG C++  27050  2393
Utc C         31104   494
Import0           0   475
```

`sql --format table|csv|json` is the long spelling of `--csv` / `--json`.

## Searching code: source and decompiled functions (FTS5)

`reverseme code` keeps a second SQLite file, `<cache>/code.sqlite` (`$REVERSEME_CODE_DB`, `--code-db`), with
full-text indexes over (1) source trees and (2) the decompiled C of a module's functions. It is a separate file
because source belongs to no binary, and a module database is rebuilt whenever its analysis changes.
`reverseme sql <module>` attaches it read-only as schema `code`, so one query spans the binary and the text.

```
reverseme code index ~/repos/mylib --exclude 'third_party/*'     # source (incremental, honours .gitignore)
reverseme code index --decompiled mylib.dll                      # decompile-all once, then ingest fn/*.c
reverseme code index --decompiled out/emit                       # or an existing decompile-all tree
reverseme code search "ParseHeader AND bad" --limit 5
reverseme code search "__readgsqword" --in decompiled --context 2
reverseme code symbols HandlePacket --kind function     reverseme code refs kMaxPlayers     reverseme code stats
```

| table | one row per | notes |
|---|---|---|
| `code_files(id, root, path, rel, lang, sha, bytes, lines, mtime, indexed)` | indexed file | `sha` = sha256 of the content |
| `code_lines(file, line, text)` | line of a file | lines over 1000 characters are cut |
| `code_chunks(id, file, line_from, line_to)` + `code_fts(text, path)` | block of 12-48 lines | FTS5; rowid = chunk id; `bm25` ranks |
| `code_symbols(file, line, kind, name, scope)` | definition | functions, methods, structs, classes, enums, macros, typedefs, namespaces, headings, ... |
| `code_refs(file, line, name)` | identifier on a line | not for Markdown; `--no-refs` leaves it empty |
| `fn_text(id, module, sha, rva, name, bytes, lines, csha, text)` + `fn_fts(text)` | decompiled function | `sha` = the module build; FTS rowid = `fn_text.id` |

Words are letters, digits and `_`: `__readgsqword`, `sub_180001250` and `0x40` are single words, so
`"calls sub_180001250 and compares with 0x40"` is `sub_180001250 AND 0x40` (or `NEAR(sub_180001250 0x40, 30)`).
FTS5 syntax: `AND OR NOT`, `"phrase"`, `prefix*`, `NEAR(a b, 10)`, `path:name`; a query that is not valid FTS5 is
retried as a literal AND of its words and the CLI says so. The symbol scanner is a ctags-class tool: C, C++, C#,
Java, Rust, Go, JS/TS, Python, shell, Markdown headings and CMake are understood, other text files are only searched.

Inside `sql <module>` the temp views `code_files`, `code_lines`, `code_symbols`, `code_refs` and `fn_text`
(this module's functions: `id, module, rva, name, bytes, lines, text`) are ready; the FTS tables are named in
full, `code.code_fts` / `code.fn_fts`, and MATCH needs the table name on its left:

```
-- functions whose decompiled text mentions _CxxThrowException and that nothing calls
SELECT f.display, f.size FROM functions f JOIN fn_text t ON t.rva = f.rva
WHERE t.id IN (SELECT rowid FROM code.fn_fts WHERE fn_fts MATCH '_CxxThrowException')
  AND NOT EXISTS (SELECT 1 FROM callers_v c WHERE c.func = f.rva);
-- source lines that mention a constant the binary uses, next to the functions that use it
SELECT l.text, f.display FROM code_lines l, functions f JOIN fn_text t ON t.rva = f.rva
WHERE l.text LIKE '%kMaxPlayers%' AND t.text LIKE '%0x10%' LIMIT 20;
```

Indexing is incremental (unchanged size + mtime: skipped; unchanged sha: touched; changed: re-indexed;
deleted: dropped; `--prune` also drops files a narrower run did not visit). Skipped and counted: ignored,
binary, over `--max-bytes` (2 MiB), other languages; `--max-files` (200,000) is a hard cap. Measured, on this
repository and on haloreach.dll (see docs/ASK.md for the questions asked of the same rows):

| | files / functions | lines | index time | code.sqlite |
|---|---|---|---|---|
| ReverseMe source tree (C++, docs, tests) | 670 | 257k | 1.5 s | 67 MB |
| haloreach.dll decompile (`--decompiled`, tree already on disk) | 33,550 | 1.70M | 1.5 s | +72 MB |

Decompiling the module first (`code index --decompiled haloreach.dll` without a tree) is `decompile-all
--resume` into `<cache>/<sha16>.dcall` and takes as long as that does; later runs reuse it.

## Questions to Jev: the `answers` table

`reverseme ask` (docs/ASK.md) stores every answer in table `answers` and the view `answers_v`; they
carry over a rebuild of the database like the imported tables. Join them with everything above:

```
SELECT f.display, a.p_yes, a.evidence FROM answers a JOIN functions f ON f.rva = a.rva
WHERE a.question_id = 'unhandled-exception' AND a.choice = 'yes' ORDER BY a.p_yes DESC;
```
