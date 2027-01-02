# Microsoft PDB files (`pdb`, `import --from pdb`, `export --to pdb`)

A **PDB** (program database) holds the symbols, types and line info a Microsoft toolchain emits next to an
`.exe`/`.dll`. `reverseme pdb` reads one **natively** — the MSF container and the PDB info / DBI / TPI streams
and the CodeView symbol and type records — with no DIA, `llvm-pdbutil` or other toolchain (REA and most tools
shell out to DIA; here it's built in). Read-only, offline, nothing is executed.

```
reverseme pdb <file.pdb> [--funcs] [--globals] [--types] [--udts] [--decls] [--func <name>] [--streams]
```

| Option | Effect |
|---|---|
| (none) | summary: block size, stream count, age/signature, module & section counts |
| `--funcs` | every function: RVA, byte length, prototype (from its CodeView type) |
| `--globals` | every typed global: RVA, C type, name |
| `--types` | struct / union / enum definitions with member offsets and enum values |
| `--udts` | the `S_UDT` name → type-index bindings (typedefs and tag names) |
| `--decls` | reconstruct C: enums, structs/unions, typedefs, `extern` prototypes + globals |
| `--func NAME` | one function's signature + its locals, source-like |
| `--streams` | the raw MSF stream table (bytes + block count per stream) |

Exit codes: 0 ok, 1 usage / no such function, 2 unreadable / not a PDB.

## Enrich the decompiler: `import --from pdb`

To bring all of a PDB's symbols and types into a module's analysis at once — so **every** verb (`func`, `sql`,
`types`, `fields`) shows the real names and types — import it:

```
reverseme import <module> --from pdb <file.pdb>
```

It feeds the PDB's function names + prototypes, typed globals, and struct/union/enum/typedef layouts through
the same annotation-store pipeline the IDA/Ghidra importers use. PDB addresses are already image-relative
(RVAs), so they line up with the module directly. On a controlled MSVC build the function RVAs matched
ReverseMe's own function index and every struct layout was byte-for-byte identical to the PDB's.

## Take your work to another debugger: `export --to pdb`

```
reverseme export <module> --to pdb [<file.pdb>] [--all] [--no-guesses]
```

Writes everything ReverseMe knows by name into a new PDB: function names with their address and length, prototypes,
globals with their type, and the structs, unions, enums and typedefs you imported or wrote. `--all` adds the functions
without a name as `sub_<address>`; `--no-guesses` leaves out low-confidence names.

- The PDB carries the program's own identifier (GUID and age), so a debugger accepts it as that program's PDB. The
  default file name is the one the program asks for; put it beside the program or on the symbol path.
- A program linked without a debug record has no identifier. Its PDB has to be loaded by hand.
- A PDB that ReverseMe did not write is never replaced.
- Not included: source lines, local variables, and the types ReverseMe worked out by itself (`types`).

`tests/pdb_write.sh` reads the files back with LLVM's `llvm-pdbutil` and `llvm-symbolizer`, and takes a compiler's PDB
through import and export to check that functions, prototypes and layouts come out the same.

## How it works

- **MSF container** — the `.pdb` is a set of numbered streams stored as scattered fixed-size blocks; the stream
  directory (itself a stream) is reconstructed from the block map.
- **DBI stream** — the module list (each module's symbol stream), the global symbol-record stream, and the
  section-header stream (which maps a symbol's `(segment, offset)` to an RVA).
- **CodeView symbols** — `S_GPROC32`/`S_LPROC32` (functions: RVA, length, type), `S_GDATA32` (globals),
  `S_UDT` (type bindings), and per-function `S_LOCAL`/`S_REGREL32` (locals).
- **TPI stream** — the CodeView type records (`LF_STRUCTURE`/`LF_UNION`/`LF_ENUM` → members **with explicit
  offsets**, so no alignment guessing; `LF_POINTER`/`LF_ARRAY`/`LF_MODIFIER`, `LF_PROCEDURE`/`LF_MFUNCTION` →
  prototypes). Forward references resolve to their full definition by name.

Verified against `llvm-pdbutil` ground truth on a controlled MSVC `/Zi` build.
