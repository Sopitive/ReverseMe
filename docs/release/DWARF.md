# Debug data of gcc, clang and rustc (`dwarf`, `import --from dwarf`, `symstore fetch`)

Programs built on Linux and macOS, and Windows programs built with mingw, carry their debug data in the DWARF format.
ReverseMe reads versions 2 to 5 itself, from ELF, Mach-O and PE files.

```
reverseme dwarf <file> [--funcs] [--globals] [--types] [--udts] [--decls] [--lines] [--sections] [--match T]
reverseme dwarf <file> --func <name> | --line ADDR...
reverseme import <module> --from dwarf [<debug-file>]
reverseme symbolize <file> ADDR...
```

Without options `dwarf` says where the data was found, its versions, languages and compilers. Addresses are relative to
the image base, as in every other command, and fit the form an x86-64 ELF program is converted to for decompiling.

## Where the data is looked for

Only on this computer, in this order:

1. in the program itself,
2. `/usr/lib/debug/.build-id/xx/....debug`, then the symbol store (`symstore path`), by build-id,
3. the file named in `.gnu_debuglink`: beside the program, in `.debug/`, below `/usr/lib/debug`,
4. for a Mach-O program, the `.dSYM` bundle beside it.

Split data (`.dwo` files, `.dwp` packages) and the shared file `dwz` makes are followed. A file found this way is used
only when its build-id, UUID or checksum is the program's. `--debug-file F` names one yourself: a file from another
build is refused unless you add `--no-verify`.

Packed sections: zlib is built in. zstd needs the system's `libzstd` (Linux); without it the command says so.

## What `import` stores

Function names, prototypes, typed globals, structs, unions, enums and typedefs, the source file and line of each function,
and local variables as notes. What is *not* applied, and is reported with a count:

- **Prototypes whose registers are not certain** are kept as a note: integer and float parameters mixed (the machine code
  does not show their order), C++ and Rust objects passed by value, functions whose parameters the optimizer changed.
- **Files compiled with `-g1`** record no parameters or types. Their functions are listed as `? name(?)`.
- **One name, several layouts** (two files each with their own `struct node`): the others become `node__2`, `node__3`.
- **Thread-local variables** have no fixed address.

Not read: DWARF in `.o` files that were not linked, macros, call-site data, and version 1.

## Getting a debug file from a server: `symstore fetch`

```
reverseme symstore fetch <program> [--server URL]... [--yes]
```

Without `--yes` nothing is sent. The command prints the exact address it would ask and what that tells the server.
No other command ever asks a server.

| Program | Server | What is asked for |
|---|---|---|
| Windows (PE) | Microsoft's public symbol server | `<name>.pdb/<GUID><age>/<name>.pdb` |
| ELF | `DEBUGINFOD_URLS`, else `/etc/debuginfod/*.urls`, else `debuginfod.elfutils.org` | `buildid/<build-id>/debuginfo` |

Whoever runs the server sees your internet address and that someone there has this exact program. For a Windows program it
also sees the PDB's file name, which can be telling when the program is not public.

The answer is stored only when its GUID or build-id is the program's. That shows which build the file is for; it does not
show who made it. Downloads over 2 GB are refused. Exit codes: 0 stored, already there, or nothing sent; 3 the program has
no identifier; 4 no server has the file; 5 a wrong file came back.

**Microsoft's licence terms.** Using the server means accepting the
[terms](https://learn.microsoft.com/en-us/legal/windows-sdk/microsoft-symbol-server-license-terms) (June 2022 version
read). In short:

- You may download and copy the files "solely for purposes of performance, security or functional debugging and testing of
  your software as used with Microsoft software, or as otherwise authorized by Microsoft".
- You may not share or publish them.
- You may not reverse engineer "the binary code or executables", except as needed for that debugging.
- The server may collect data about you and your use.

Whether your use fits is for you to judge; this is a summary, not legal advice.
