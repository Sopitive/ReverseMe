# resources: PE resources and the Rich header

`reverseme resources <module> [list|tree|version|manifest|strings|icons|rich|extract]` reads the
PE resource directory and the Rich header straight from the file. No index or analysis is built.
`<module>` is a module name (as everywhere) or a path to any PE file, which is used as given and
recorded nowhere. `rsrc` is an alias. `--json` works on every subcommand. `reverseme help
resources` has the options and output formats; this page has the format notes.

```
reverseme resources reach_tag_test.exe
// resources reach_tag_test.exe: 4 resource(s) in 4 type(s)
   #  type           name         lang      rva             size  codepage
   0  ICON           1            0x0409    0x06244130      9640  1252
   1  GROUP_ICON     102          0x0409    0x062466D8        20  1252
   2  VERSION        1            0x0409    0x062466EC       676  1252
   3  MANIFEST       1            0x0409    0x06246990       381  1252
reverseme resources reach_tag_test.exe version
// version info of reach_tag_test.exe (resource #2, lang 0x0409)
  fixed file info
    FileVersion     1.903.0.0
    ProductVersion  1.903.0.0
    FileFlags       0 (mask 0x0)
    FileOS          UNKNOWN
    FileType        APP (subtype 0)
  string table 040904b0
    CompanyName        Microsoft Corporation
    LegalCopyright     © Microsoft Corporation. All Rights Reserved.
    ProductName        HR Tag Test
    FileDescription    HR Tag Test Standalone
    FileVersion        1.903.0.0
    ProductVersion     1.903.0.0
  translations       0409,04B0
```

## What is decoded

| kind | subcommand | notes |
|---|---|---|
| any | `list`, `tree` | type / name / language leaves with the data RVA, size and codepage; `--type T` filters (name, `RT_` name or id) |
| RT_VERSION | `version` | VS_FIXEDFILEINFO (file / product version from the numeric fields, flags, OS, type) and every StringFileInfo table, plus the VarFileInfo translations |
| RT_MANIFEST | `manifest` | the XML (a UTF-8 BOM is dropped) |
| RT_STRING | `strings` | 16 strings per block, id = (block - 1) * 16 + slot; one row per non-empty string and language |
| RT_GROUP_ICON / RT_GROUP_CURSOR | `icons` | image sizes, bit depth and byte counts; not the pixels |
| anything else | `list`, `extract` | RCDATA, bitmaps, custom types, Wine's WINE_REGISTRY: listed and extractable |
| Rich header | `rich` | `prodid`, compiler `build`, object `count` per entry, with the tool name and a toolset hint |

`extract <sel> --out FILE` writes the resource's bytes. `<sel>` is the `#` column of `list`, or
`type/name[/lang]` (`VERSION/1`, `rt_manifest/1/0x409`, `MyBlob/DATA/*`); the first match wins.
Unlike other verbs, `--out` here belongs to `extract` (it is not the global stdout redirect; use
`--out-file` for that).

## The Rich header

MSVC's linker stores, between the DOS stub and the PE header, a masked list of
`(prodid << 16 | build, count)` pairs: one per tool that contributed objects. The pairs are XORed
with a key stored after the `Rich` marker; the list starts at `DanS ^ key`. Product ids seen:
255 cvtres, 256 export, 257 implib, 258 linker, 259 masm, 260/261 C/C++ compiler, 264/265 the
same with `/GL` (LTCG), 267-270 POGO. `docs/BYTECMP.md` decoded haloreach.dll's by hand and
found MSVC 14.16.27050 for the game (2,393 LTCG C++ objects), 14.31.31104 for the 494 OpenSSL C
objects; `rich` prints the same numbers. The toolset hint is by compiler build range (27xxx =
VS2017 15.9, 14.16; 30xxx = 14.29; 31xxx = 14.31) and is a hint only.

## SQL

The database carries both as tables, always present (a rebuild refreshes them):

```
resources(type, name, lang, rva, size, codepage)      -- the leaves of `list`
rich_header(prodid, build, count, product, toolset)   -- the rows of `rich`
```

## MCP

Tool `resources` (read-only): `module`, `section` (list, version, manifest, strings, icons,
rich), `type`; `extract` is not exposed (it writes a file).

## Checked against

`tests/resources.sh` pins reach_tag_test.exe's numbers, the selector forms and the exit codes;
with `pefile` installed, `tests/resources_xcheck.py` compares every resource (rva, size, bytes
via `extract`), version string, STRINGTABLE entry and Rich row of reach_tag_test.exe,
haloreach.dll, vcruntime140.dll and a Wine DLL with pefile's. `wrestool -l` lists the same
resources.
