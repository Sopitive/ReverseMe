# Xbox 360 executables: the XEX2 loader and the link-map importer

An Xbox 360 title or system module is an `.xex`: a big-endian container around a PowerPC PE image. ReverseMe reads the
container itself (this is a file-format loader for analysis, like the XEX loaders of IDA, Ghidra and Xenia), so every verb
that takes a module also takes a `.xex`. The linker's `.map` file, when you have the one that came with the image, names
the code: `names import-map` turns it into names, object-file attribution and decorated (type-carrying) names.

```
reverseme xex info <file.xex> [--json] [--no-image]
reverseme xex extract <file.xex> --out FILE.pe [--raw] [--json]
reverseme xex imports <file.xex> [--map FILE.map] [--json]
reverseme xex exports <file.xex> [--json]
reverseme xex selftest                          AES-128 known-answer vectors (FIPS-197, SP 800-38A)
reverseme names import-map <module> <file.map> [--apply] [--force] [--max N]
reverseme db <module> --map <file.map>          table map_symbols
```

The same text is `reverseme help xex` and `reverseme help names`.

## What is read

The container: `XEX2` magic, module flags, the PE data offset, the security info offset and a table of optional headers.
Decoded: execution info (title id, media id, versions, disc), original PE name, image base and entry point, file format info
(encryption, compression), import libraries (name, version, and every import slot with its ordinal), exports, TLS info,
resources, the checksum / link time stamp, the default stack size, the static-library list (name + version of every SDK
library and toolchain stamp the title was linked with) and the page descriptors. Secrets are never printed: the container's
wrapped file key is parsed but not shown.

The payload is AES-128-CBC encrypted with the file key the container carries. That key is itself wrapped with one of the
two publicly documented container keys (the retail key and the all-zero devkit key, as embedded by the open-source XEX
loaders); the loader tries both and keeps the one that yields a valid PE. If neither does, it says
`image did not decrypt to a valid PE with the documented container keys` and stops: nothing else is attempted.
Compression: none, *basic* (a list of `(data size, zero size)` blocks) and *normal* (LZX in 32 KiB frames, written from the
public LZX description, checked against `cabextract` on frames made by an independent encoder). Delta patches carry no
standalone image and are reported as such. A payload that is a few bytes short at the end of the file (one of the beta
builds is 4095 bytes short) is extracted with a zero-filled tail and a warning; a file cut anywhere else is refused.

The result is a PE32 image, machine `0x1F2` (PowerPC big-endian), image base `0x82000000`. The PE header fields are
little-endian; code and data are big-endian. The decrypted image is a *memory image*: sections sit at their virtual
addresses, and the section table's raw pointers are stale (the linker's file layout). `xex extract` therefore writes the
**flat** form by default: `PointerToRawData = VirtualAddress`, so **file offset = RVA** for every section. `--raw` keeps
the bytes exactly as decompressed.

## Using a .xex with the other verbs

`funcs halo3.xex`, `sections`, `strings`, `readstatic`, `names`, `db`, `sql`, `index` ... all accept the `.xex` file name
(searched in `REVERSEME_DLL_ROOTS` like any module), a path to it, or `--dll file.xex`. Bare `halo3` and `halo3.dll` fall back
to `halo3.xex` when no PE of that name exists. The loader extracts once to `.reverseme/cache/<sha16>.xexpe`, keyed by the
SHA-256 of the file (a small `xexmap.tsv` remembers path, mtime and size so an unchanged file is not hashed again); the rest of
the tool sees an ordinary PE. Names and tags are stored per image (the SHA-256 of the extracted PE), as for any module.

Function boundaries come from the PowerPC `.pdata`: 8-byte big-endian entries, `{BeginAddress; prolog length (8 bits),
function length in instructions (22 bits), 32-bit flag, exception flag}`. Leaf functions have no entry; their sizes come from
the link map when one was imported. The x64 decompiler and the x86 call-graph passes do not read PowerPC: `func` and `explain`
on an Xbox 360 image print the name, the object file and the decorated name and say so.

## The link map

`names import-map <module> <file.map>` reads an MSVC link map: the section list, `Preferred load address`, `Publics by Value`
(`seg:offset  name  Rva+Base  [f] [i]  Lib:Object`) and `Static symbols`. Both the plain x64 layout (16-digit Rva+Base) and
the Xbox 360 layout (8 digits) parse. Binary data appended after the listing (some builds do this) is ignored: parsing stops at
the first NUL byte, or at a line of non-text bytes. Names with spaces in the library column (`interfacelib xbox 360tag_play`)
are handled.

* **Address**: `Rva+Base` minus the preferred load address. The preferred address must equal the image base (exit 5 otherwise).
* **Build check**: a map and its image must come from the same link. The importer measures how many of the image's
  function-table entries start at a function the map names, and how many mapped functions sit on the table; if both are low
  (under 50% and under 35%) it refuses (exit 5, `--force` overrides). The PE time stamp is shown for comparison.
* **What becomes a name**: functions (`f`, in code), data symbols and import slots (`__imp_*`, with the importing library in the
  note). Skipped and counted: EH / unwind labels (`__unwind$`, `__catch$`, ...), string-literal pool symbols (`??_C@`),
  `<absolute>` / `<linker-defined>` symbols, addresses outside the image and duplicate addresses.
* **Demangling**: the existing demangler (`names demangle`: the internal short form, `llvm-undname` for the rest; templates
  use the compact name model). The store record keeps, in its note, `decorated:` (the full MSVC name, which encodes parameter
  and return types: `?editor_render_ui@@YAXW4e_window_index@@PBTshort_rectangle2d@@@Z` is a function taking an
  `e_window_index` and a `const short_rectangle2d *` and returning `void`; this is the *signature hint* for the decompiler),
  `obj:` (`library:object` from the Lib:Object column) and `size:`.
* **Sizes**: a function's `.pdata` length when it has an entry; otherwise the distance to the next symbol of the same map
  segment (it includes alignment padding). The report counts both and how often they agree.
* **Existing real names win**; library-signature names are replaced; `--force` overwrites. Records are written with `by=map`.
* **Proposals by default**: without `--apply` nothing is written; the report and a sample (`--max N`, default 12) are printed.

`xex imports --map FILE` names every import slot from the map (on `play`, 431 of the 431 variable import slots are the map's
`__imp_*` publics, and all 416 function thunks are mapped functions at the same ordinal). `func` and `explain` print `// from <library>:<object>` above a function the map named. After `--apply`, the SQL table
`map_symbols(rva, name, demangled, flags, obj, lib, size, section)` exists in the module's database (schema version 14): `name` is
the decorated name, `demangled` the name in effect, `flags` `f` / `i`. `db <module> --map FILE` builds it from a map file
without writing names.

```
reverseme names import-map halo3_tag_play.xex halo3_tag_play.map            # report + sample
reverseme names import-map halo3_tag_play.xex halo3_tag_play.map --apply
reverseme sql halo3_tag_play.xex "SELECT obj, count(*) n FROM map_symbols WHERE flags LIKE '%f%' GROUP BY obj ORDER BY n DESC LIMIT 10"
```

## Measured on the July 2011 beta builds

Four builds (`play`, `test`, `debug`, `debug-patched`); all are basic-compressed, AES-encrypted, decrypt with the devkit key
and extract to a valid PowerPC PE.

| build | xex | image | blocks | static libs | `info` / `extract`, wall |
|---|---|---|---|---|---|
| play | 33,386,496 | 58,982,400 | 6 | 23 | 1.0 s / 1.2 s |
| test | 33,714,177 (4095 bytes short, warned) | 60,555,264 | 6 | 23 | 1.0 s / 1.2 s |
| debug | 55,091,200 | 82,575,360 | 5 | 21 | 1.7 s / 2.0 s |
| debug-patched | 46,829,568 | 82,575,360 | 9 | 21 | 1.4 s / 1.7 s |

`play`: `.text` at RVA `0x530000`, `0x172B67C` bytes (the map's `0004:` segment), 81,667 `.pdata` functions, entry
`0x82534F98` = the map's `entry point at 0004:00004f98`. `names import-map` on its own map, in 1.7 s: 272,602 symbols
(251,515 publics + 21,087 statics), 187,719 usable (151,857 functions, 421 import slots, 35,441 data), 82,959 string-literal
symbols and 376 EH labels skipped; 81,094 mapped functions start exactly on a `.pdata` function start and cover 81,410 of the
81,667 table entries (99.7%); 70,763 mapped functions (mostly small leaf functions) have no `.pdata` entry and are sized from
the symbol list. The `test` build's map carries a different link time stamp than its image and is refused (21% / 11%); the
`debug` pair fits the same way as `play`.

The static-library list agrees with the map's library column: of the 23 `play` entries, 14 appear by name or prefix as
`Lib:` parts in the map (`XAPILIB` / `xapilibi`, `XBOXKRNL`, `LIBCPMT`, `D3D9I`, `D3DX9`, `XGRAPHC` / `xgraphics`, `XNET`, `XONLINE`,
`XBDM`, `XAUDI` / `xaudioi`, `X3DAUDI`, `XMP`, `XPARTY`, `TRACERC` / `tracerecording`), two more by abbreviation (`RTDMP` / `retaildump`,
`THASH` / `xtitlehash`); the other seven are the runtime and toolchain stamps (`XRTLLIBI`, `ALTITLE`, `LINK`, two `C1`, two `C2`).
The map also names about 45 libraries the title linked that the XEX does not list (the game's own libraries, Havok, CRT, Bink, ...).

## Limits

* LZX ("normal" compression) is verified on fixtures made by an independent encoder (and that encoder against
  `cabextract`), not on a real title: the beta files here are all basic-compressed.
* Only the documented container keys are used; an image wrapped with anything else is reported and left alone. Console and
  licence handling, signatures and running the title are out of scope.
* The decompiler, call graph and xref passes are x64-only. A PowerPC analysis layer reads the flat PE (file offset = RVA,
  big-endian code) and the sizes above.
* XEX1 and delta-patch containers are not extracted.

## Tests

`tests/xex.sh`: AES vectors, five synthetic container variants (`tests/xex/make_fixture.py` writes them: plain, encrypted,
basic, basic unencrypted, LZX with verbatim / aligned / uncompressed blocks over several frames and blocks), exact header
fields, byte-exact extraction, refusals (undocumented key, truncated file, not an XEX), cache reuse and invalidation, the
importer's exact counts, `map_symbols`, and, when `~/.cache/reverseme-ppc/beta` (or `$RM_XEX_REAL_DIR`) holds real builds, a
check of each. The fixtures contain nothing from any game.
