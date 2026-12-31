# Rust binaries (`rust`)

A stripped Rust program has no names, but it still says which compiler and which crates it was built from, and where in the
source each index, `unwrap`, division and `panic!` is: the runtime needs those positions for its messages.

```
reverseme rust <file|module>                    # compiler release, crates, the program's own source files
reverseme rust <file|module> --crates           # every dependency with its version
reverseme rust <file|module> --locations [--own] [--match TEXT]   # each position and the functions using it
reverseme rust <file|module> --funcs [--own] [--match TEXT]       # each function and the source lines known for it
reverseme rust <file|module> ... --json
```

`--own` leaves out the standard library and the crates, which leaves the code worth reading:

```
0x55B10  src/db/mod.rs:218; src/util.rs:125,370
0x5D630  src/db/stream.rs:28,93,96,103
```

## Where it comes from

* **Compiler**: standard library paths hold the compiler's commit (`/rustc/<commit>/library/...`), looked up in a built-in list
  of releases (1.31 to 1.101). A distribution's own compiler leaves no commit; an ELF file's `.comment` may name it.
* **Crates**: cargo unpacks dependencies into `<crate>-<version>` folders, and their paths are in the binary. A crate whose
  code cannot panic leaves no path, so the list is a lower bound.
* **Positions**: `core::panic::Location` records (file, line, column) are found by their shape. The function is the one whose
  code loads the record's address: x64 only, with function starts from `.pdata` (Windows) or `.eh_frame_hdr` (ELF).
  Inlined code brings its own positions along, so a function can show several files.

Windows PE, ELF and Mach-O are read; in Mach-O, positions are listed without functions. A build with
`-Zlocation-detail=none` has no positions, and `--remap-path-prefix` changes what the paths look like.

## Measured

| Program (Linux distribution build, stripped) | Crates | Positions | Traced to a function |
|---|---|---|---|
| ripgrep | 23 | 1,648 | all |
| fd | 28 | 1,383 | all |
| alacritty | 76 | 3,423 | all |
| eza | 36 | 595 | all |
| zoxide | 11 | 355 | all |

`tests/rust.sh` builds a program for every installed target, and compares lines, crate, compiler and (with an unstripped
build's symbols) the function of each panic.
