# SDK extraction: lift a statically linked library out of a binary

Many game DLLs embed third-party SDKs: a physics engine, an audio engine, a crypto library, a
compression library. They arrive as static libraries, so their functions sit in the same `.text`
as the game's, with no symbols and often no RTTI. `reverseme sdk` finds them, gives every function a
membership with a confidence, names what the SDK's own data allows, and writes the member functions
out as a tree of decompiled files you can read as a unit.

```
reverseme sdk list                                   the built-in profiles
reverseme sdk detect  game.dll                       which libraries are in there (overlaps resolved), how big, where
reverseme sdk auto    game.dll --out out/auto        every library in its own directory + the residual (game code)
reverseme sdk residual game.dll [--rvas|--csv|--json]  the functions NO library owns: what a decompile project has to rebuild
reverseme sdk funclets game.dll [--csv|--json]       the EH funclets (catch$/dtor$/filt$/fin$) and the function whose owner each shares
reverseme sdk members game.dll havok --ranges        the address runs of one SDK
reverseme sdk members game.dll havok --explain 0x1A30   why is (or is not) this function a member
reverseme sdk classes game.dll havok [hkpWorld]      reflected classes, as structs
reverseme sdk names   game.dll havok [--apply]       names it can recover
reverseme sdk names   game.dll havok --from other.exe  ... and names carried over from another binary with the same SDK
reverseme sdk refbuild openssl --version 1.1.1c --toolset 14.29 --out ref   build a REFERENCE image of a public-source library (SDKNAMES, below)
reverseme sdk names   game.dll openssl --ref ref [--json] [--apply]   real function names from the public source: tiers T1..T5, confidence, evidence
reverseme sdk types   game.dll havok --out hk.h      the reflected classes as a C header for `types import`
reverseme sdk entry   game.dll havok [--digest]      where the program drives the SDK (+ a short report per entry point)
reverseme sdk extract game.dll havok --out out/havok decompile the members into a tree
reverseme db game.dll --sdk auto                     the same, as SQL tables (sdk_members, ...) and the view game_code_v
reverseme decompile-all game.dll --out d --residual  only the game code (emit --residual: libraries stay original machine code)
```

The same text is `reverseme help sdk`; MCP clients have the read-only `sdk` tool.

## How membership is decided

A **profile** is evidence, not a list of addresses: regular expressions over string literals, over
source paths (the `__FILE__` an `assert` embeds), over function names the store already holds, and
the names of signature sets (`sigs`) whose matches belong to the library. Nineteen are built in
(`sdk list`): Havok, FMOD, Wwise, zlib, libpng, libjpeg, OpenSSL, Lua, Bink/Miles, Scaleform, Ogg/Vorbis,
FreeType, SQLite, libcurl, LZ-family codecs, expat/tinyxml, protobuf, Boost, TBB. They contain only the
generic marker text of those libraries.

1. **Seeds.** A function that references a string or path a profile knows is a seed, with a weight
   (a class name or an assert path ~0.85-0.99, a bare enum-style string ~0.45).
2. **Runs.** Linkers lay one library's objects out contiguously. The strong seeds (>= 0.7) are
   clustered by address (`--gap`, default 256 KB) and the holes between anchors are filled
   (`run`, 0.6). A cluster needs `--min-anchors` (3) seeds. Another SDK's strong seed, or a
   CRT/signature-named function, is a wall: a run never swallows it.
3. **Extension.** Past either end of a run, a function joins (`extend`, 0.5) when at least a third of
   its non-hub neighbours (callers, callees, entries of the tables it sits in) are core members.
4. **Closure.** A function whose callers are all members is an internal helper (`callers`, 0.65; 0.4
   when it is far from any run). A function in a function table whose substantial entries are mostly
   members joins (`table`, 0.7). A wall-free hole of <= 64 KB between two members is bridged
   (`bridge`, 0.55). Shared stubs (nullsubs, thunks <= 8 bytes, functions with 60+ callers) never
   join by closure.
5. **Agreement.** Members whose neighbours are members gain `link` (0.3).

The confidence is the noisy-OR of the distinct pieces of evidence. `--min` (default 0.5) is the
membership threshold. Every row shows its evidence; `--explain` shows all of it.

Anything can be a profile: `--seed-string RE`, `--seed-source RE`, `--seed-name 'hk*'`,
`--seed-range LO-HI`, or a file (`--profile my.prof`):

```
name mysdk
str 0.9 ^mysdk_[a-z]+$
path 0.95 [\\/]third_party[\\/]mysdk[\\/]
fname 0.9 ^MySdk
sig msvc14.29-libcmt
reflect hkclass            # only for Havok-style reflection
```

## Kinds, EH funclets, fingerprints (the CRT is not a catch-all)

* **Kinds.** `sdk` (a third-party library), `crt` (the C runtime proper), `crt-eh` (`msvc-eh`: `__CxxFrameHandler3`, `__C_specific_handler`,
  `__GSHandlerCheck*`, `_CxxThrowException`, `__ArrayUnwind`, `eh_vector_*_iterator`, plus any function that three or more unwind infos name as
  their exception handler), `thunk` (`import-thunks`: a function that is only `jmp [rip+disp]`, or `lea rax,[rip+disp]; jmp` as a delay-load stub, or
  named `DelayLoad_*`), `stl`. All of them are library code, so they stay out of the residual; `--game crt-eh,thunk` (also a kind list like
  `crt,crt-eh,thunk,stl`, or profile names) counts them as game code instead, in `sdk auto|detect|residual` and in `decompile-all|emit --residual`.
  `--without msvc-eh,import-thunks` drops the profiles. These two only have direct evidence (no address runs), and the specific kind beats `msvc-crt` when both claim a function.
* **EH funclets.** `catch$` / `dtor$` / `unwind$` / `filt$` / `fin$` are separate code ranges with their own `.pdata` entry, put at the end of `.text` by the linker.
  Their addresses are in the unwind data of the function that needs them (the C++ FuncInfo unwind map and try/catch handler arrays, the scope table of
  `__C_specific_handler`, chained unwind info). A funclet takes the owner of that function (game, SDK or CRT). Identical funclets folded into one by the linker
  (`return f(a2+0x40)`) belong to nobody when their parents differ. `sdk funclets M` lists them. (`__CxxFrameHandler4` compressed FuncInfo is not read.)
* **C runtime growth is short.** `msvc-crt` fills between anchors only up to 64 KB apart (other profiles: 256 KB), bridges 4 KB, and a member that is there only
  by position / closure is released when it sits inside another SDK's own address span (anchors of that SDK on both sides, close together, no CRT evidence between), when most of
  its calls go to non-members, or when most of its callers are another SDK's seeds. A CRT claim that loses a tie to an SDK whose span covers the function goes to the SDK.
  `msvc-crt` names more of the runtime (`__security_*`, `__delayLoadHelper2`, `Dload*`, `_Init_thread_*`, `__chkstk`, `__scrt_*` ...).
* **Fingerprints (no strings needed).** A profile can say `fingerprint libjpeg` (or `zlib`). libjpeg: the `jpeg_natural_order` / zigzag tables, the standard
  quantisation tables and Annex K Huffman tables (1-, 2- or 4-byte cells), at least four distinct IDCT fixed-point constants (2446, 3196, 4433, 6270, ... 25172) as
  immediates in one function (three is a weak seed), the YCC colour constants (91881, 116130, 46802, 22554), float IDCT constants in data and SIMD constant pools.
  zlib: inflate's length / distance / code-length-order tables. The functions that use them are seeds (`fingerprint`), grown by the usual runs. The libjpeg string
  profile also knows the IJG version / copyright banner, `Wrong JPEG library version` and the error-message table text, and its path and name markers are the IJG's
  (a game's own `jpeg/` directory or `jpeg_compress_*` wrapper is not libjpeg).

## What it can name (Havok)

Havok keeps reflection data even in shipping builds. Each reflected class has a static initialiser
that calls `hkClass::hkClass(&classObj, "hkpWorld", &parentObj, size, ..., members, n)` and one
that fills an `hkTypeInfo` with the class's vtable (usually by constructing a temporary and
returning its vptr). `sdk` reads both with a small register tracker, then the member tables
(`name, class*, enum*, type, subtype, flags, offset`) and enums. It yields class names, parents,
sizes, every member with its byte offset and type, enum values, vtable addresses, the vtable slot
functions, and the initialisers themselves. `sdk classes game.dll havok <Class>` prints the struct,
`sdk names ... --apply` stores `<Class>_Class`, `<Class>_vtbl`, `<Class>_classInit`,
`<Class>_typeInfoInit`, `<Class>_finishLoadedObject` and `<Class>_vfn<slot>` (or the known slot name:
slot 0 `deletingDtor`, 1 `firstVirtualTableFunction`, 2 `calcContentStatistics`). The names go to the store as
`by=sdk:havok` with the evidence; an existing name always wins; `--dry-run` writes nothing. To try it
on a copy of your store, point `REVERSEME_ANNOT_DIR` at the copy.

## Where the program drives the SDK

`sdk entry` prints, for the members: the **entry points** (SDK functions with callers outside the
SDK, most callers first), the **glue layer** (outside functions that call the most entry points),
the **callbacks / host services** (outside functions the SDK calls: allocators, assert and log
handlers, the program's own callbacks), **orchestrators** (virtuals of a reflected class that call
two or more other virtuals of their own vtable: a class's step or update driver), **drivers**
(functions that load a pointer field of a reflected class and call virtuals of the class it
points to: for a physics engine, the world-level step) and which members work on which reflected
class (they touch several of its field offsets).

## The extract tree

```
out/havok/index.md        start here: runs, files, top entry points, callbacks
out/havok/classes/<Class>.c   the class's struct layout, then its functions
out/havok/source/<dir>.c      functions grouped by the SDK source directory of an assert path
out/havok/ranges/<rva>.c      the rest, per contiguous block of <= 64 KB
out/havok/classes.h       every reflected struct
out/havok/{members,entry_points,callbacks,callgraph,names}.tsv
```

Functions are decompiled by the same engine as `func` / `decompile-all` (readable text; `--compilable`
for the compile-oriented form), with the recovered names substituted for `sub_...` / `unk_...`.
`callgraph.tsv` has one row per edge that touches the SDK: `internal`, `in` (the program calls the SDK)
or `out` (the SDK calls the program).

## Auto mode: every library at once, and what is left

`sdk auto` (and `sdk detect`, which prints the same attribution) runs all profiles together. Forty-nine are built in: the SDKs above,
`msvc-crt`, `msvc-eh`, `import-thunks` and `msvc-stl` (the statically linked C runtime proper (kind `crt`), its exception-handling helpers (`crt-eh`), the linker's import / delay-load stubs (`thunk`) and the C++ library (`stl`); the `sigs` sets are matched in
memory, nothing is written to the store), and middleware profiles (Opus, Theora/VPX, Brotli/bzip2, Oodle, Dolby, Crypto++, mbedTLS/wolfSSL, PCRE/ICU, JSON/YAML,
ImGui, PhysX, Bullet, OpenAL/SDL/GLFW, SpeedTree/Umbra, Recast/Detour, NVAPI/AGS, D3DX/DirectXTex, Detours/MinHook, Steamworks and Xbox Live stubs,
Breakpad/Sentry, FFmpeg, FlatBuffers/Cap'n Proto, Mono/V8/QuickJS). They hold generic marker text only (public banners, error messages, API prefixes).

* **Overlaps.** A function two libraries claim goes to the better evidence (direct evidence outranks run / closure growth; then the
  higher confidence); the loser is kept as `contested_with` in `libs.tsv`. One library's strong seed is a wall for the runs of the
  others (the C++ library is "scattered": its seeds are no walls, and it only grows in tight local runs).
* **Glue demotion.** A function that is a member only by position (run / extend / bridge / closure) but whose calls mostly go to game code
  is the program's glue, not the library's. It is released (direct evidence is never revoked).
* **Unknown libraries.** Functions no profile owns are searched for style: a source directory outside the game's own tree
  (the game root is the longest directory prefix shared by half of the source paths its own functions mention; a `third_party` / `libraries`
  directory inside it counts as foreign), an identifier prefix (`png_`), a namespace (`Foo::`), a message prefix (`inflate: `). A token qualifies when
  its functions sit in one address run; the token becomes a synthetic profile, grown like any other, and the result is judged by how
  self-contained it is (few members called from outside, few calls into game code). Output: `unknown-N` with the evidence, a ready `profile.prof`
  (`reverseme sdk members M unknown-1 --profile unknown-1/profile.prof`), and `?` flags in the residual. Name it by renaming the `name` line. Check it
  by taking a profile away: `sdk auto reach_tag_test.exe --without fmod,libjpeg` finds FMOD's DSP layer again as `namespace DSPI` (2,672 functions).
* **The residual.** `sdk residual M` lists the functions that belong to no library (`--rvas` for `decompile-all --list`, `--csv`, `--json`; stubs are
  flagged, `--no-stubs` drops them, `--drop-unknown` also drops probable unknown libraries). The same list is the SQL view `game_code_v`
  (after `db M --sdk auto`), the MCP actions `auto` / `residual`, and the selector `--residual` (alias `--exclude-sdk`) of `decompile-all` and `emit`:
  `decompile-all` leaves the library functions out; `emit` keeps them as original machine code (`--bytes`), so the rebuilt part links against them.
  `decompile-all --exclude-list FILE` is the general form.
* **Output of `sdk auto --out DIR`.** `index.md` (table of libraries, unknown libraries with evidence, how to feed the residual on), `libs.tsv` (every library
  function: rva, size, library, kind, confidence, evidence, contested_with), `residual.tsv` / `residual.rvas`, one directory per SDK (the extract tree below) and a
  `members.tsv` per CRT / STL / unknown library. Each SDK is stitched (vtables, types, `--from`) before its members are decompiled, so its tree reads with the recovered structs.

## Stitching the dump back together

Everything below runs by default in `sdk names|members|entry|extract` (`--no-stitch` turns the vtable naming off, `--no-types` the type hand-over).

* **Vtables.** Pointer runs in the initialised data are split where code refers to an address inside the run (every vtable is loaded by its
  own constructors) and kept when most of their substantial entries are members. A table gets a class from (1) the SDK's reflection (hkTypeInfo),
  (2) RTTI where the module has it, (3) another binary (`--from`, below), (4) the names its slots already carry. Slots are named
  `<Class>_vfn<N>` after the class nearest the root that has the function in that slot (the hierarchy is the reflection's `parent`, RTTI's bases or the other
  binary's), `<Class>_deletingDtor` for slot 0 with the destructor body it calls as `<Class>_dtor`, thunks are marked. Tables whose class stays unknown are
  shown as `vt<rva>_vtbl` / `vt<rva>_vfn<N>` and never written by `names --apply`.
* **`--from OTHER`.** When the same SDK is embedded in two binaries one may have names the other lacks (a tool build with symbols or project names vs. a shipping DLL).
  Functions are matched by structure (the `templates` shape hash: mnemonics and operand kinds, registers renamed, constants and callees abstracted), seeded by identical
  code, identical strings and vtable position, then spread along the call graph, and by aligning vtables (slots that matched vote for the class). Every match carries a tier
  (`A` slot anchor, `V` aligned slot, `K` identical code, `S` same structure, `T` same strings, `P` call-graph propagation, `N` best neighbour) and a similarity; names follow with
  confidence high / medium / low (low is shown and never used). Human names (project, registration, signature) are carried as they are; names the other binary derived
  from its own reflection are carried one confidence level down. Works for any profile (`fmod`, `openssl`, `msvc-crt`).
  `--holdout F` is the honest check: it hides fraction F of the reflected classes both binaries have (their vtable labels and slot anchors), turns string-based
  matching off, and counts what is recovered and what is wrong against three oracles: slot functions of the hidden classes, class initialisers, and 125 function pairs that
  reference exactly the same non-trivial strings in both binaries (independent of the structural matcher).
* **Types.** `sdk types M S [--from OTHER] [--out hk.h]` turns the reflected classes into a packed C header the `types` subsystem imports: members at their reflected
  offsets with `_pad_` gaps, `hkEnum<E,int32>` as a typedef of the right width named after the enum, pointers to reflected classes typed, `hkArray<T>` as
  `{T *data; int32 size; int32 capacityAndFlags;}`, `vector4` as `{x,y,z,w}`, every struct checked against its reflected size (`_Static_assert`) and the whole header compiles with clang.
  This Havok build keeps no enum link in the member records; the enum is taken from the other binary's record when `--from` is given, else by Havok's own naming
  convention (member `contactPointGeneration` is enum `ContactPointGeneration`, when exactly one reflected enum has that name). Classes only the other binary reflects are included.
  The same layer types `this`: every slot function of a labeled class gets `struct <Class> *` as its first argument, and a scan of each function's register use
  assigns a class to the argument that most of the function's field offsets belong to (own and inherited fields, several offsets no other class uses).
  `sdk extract` hands these to the decompiler in memory (the store is untouched), so `*(_DWORD *)(a1 + 0x170)` prints as `a1->simulationType`; `sdk types --apply`
  writes them as the build's user types (refused when the build already has some).
* **Tidy tree.** Functions are filed under their best class (vtable slot, `this` type, reflected-field affinity, then the class most of their neighbours belong to),
  else under a subsystem (`subsystems/<name>.c`: class-name keywords such as collision / dynamics / constraint-solver / broadphase / serialization / memory, or the first token of
  a function's name for other SDKs, spread by call-graph consensus), else the address block. `index.md` lists the subsystems with sizes;
  `reading_order.md` is the call graph bottom-up (strongly connected components, callees first: leaf helpers are read first; `~` marks a cycle);
  `unresolved.tsv` lists what is still unnamed, most worth naming first (fan-in, size, calls from outside).
* **Digests.** `sdk entry M S --digest [--top N] [--depth D]` and `entry_digests.md` of the extract tree: per entry point the callers (outside ones marked), the callee tree,
  the classes touched, the fields read and written by name, subsystems, strings and constants.
* **Physics step.** The `Physics step candidates` section of `index.md` ranks functions by what a world step looks like: first argument a `*World*` class that reads its
  `simulation` member, a float time-step argument, callees reaching several subsystems, few callers outside, virtual calls, step / simulate strings. Each row lists its reasons.
  When nothing scores it says so instead of guessing.

## Measured (this repository's test modules)

`sdk.sh` gates these; the numbers are from the runs recorded when the feature landed.

| | haloreach.dll | reach_tag_test.exe |
|---|---|---|
| functions / bytes | 33,559 / 9.44 MB | 102,268 / 21.6 MB |
| attributed to a library | 8,356 (24.9%): fmod 1,861, openssl 2,861, havok 3,051, libjpeg 287, zlib 71, msvc-crt 85, msvc-stl 14, msvc-eh 13, import-thunks 100, vorbis 10, xaudio2-static 3 | 21,775 (21.3%): havok 10,799, fmod 3,674, openssl 5,266, libjpeg 364, zlib 154, msvc-stl 516, msvc-crt 179, bink 80, import-thunks 722, msvc-eh 13, vorbis 5 |
| residual (game code) | 25,203 functions, 6.62 MB | 80,493 functions, 17.1 MB |
| wrongly attributed (names of the store's own game code: script registrations, `c_` / `s_` / `t_` classes) | 0 of 802 | 27 of 3,047 (0.9%; libjpeg's neighbours that the program's jpeg loader sits among) |
| library-named functions attributed (hk*, FMOD*, EVP_*, BN_*, std::, jpeg_, ...) | 38 of 38 | 193 of 194 |
| unknown libraries found | none (no source paths survive in this build) | none; with two profiles removed it finds them again |

Carrying reach_tag_test.exe's Havok over to haloreach.dll: 2,263 of the 3,052 Havok functions are matched (74%); 190 vtables are found (8 reflected, 33 labeled),
2,157 slots; 337 names carried over, 1,088 names proposed in all. Hold-out (`--holdout 1.0`, strings off): haloreach.dll reflects only 8 classes that also have a vtable in reach_tag_test.exe (its other Havok classes carry no hkTypeInfo), so the hold-out is small by construction:
with all 8 hidden and string matching off, 10 of 10 slot functions are recovered and 4 of 4 hidden vtables get the right class (precision 100%); 31 of the 125 string-oracle pairs
(functions that reference exactly the same non-trivial strings in both binaries) are matched by structure alone, all 31 correctly (24.8% recall: a tool build with asserts and a shipping build rarely
compile the same code). With string matching on (the production setting) 84 of the 130 class initialisers of hidden classes are recovered, all correct (64.6%); structure alone recovers 3.
Precision was 100% on every measure; recall is what the two builds' differences cost.

Limits of all of this: libraries are found by contiguity and by what they say; code compiled in pieces (templates, inlined helpers, link-time code generation) is only found
where it carries strings. The unknown-library search needs source paths or a naming style and a self-contained address run; a stripped library with neither is not found.
Matching needs the two binaries to be the same SDK version; structure matches are exact only when both were built alike (a tool build with asserts vs a shipping build differ on every
function that checks something), which is why strings and the call graph take over there. The physics-step ranking is a ranking: read the reasons.

Before / after the CRT and fingerprint work, haloreach.dll: `msvc-crt` 862 -> 85 (683 of the 862 were `run`; now 68 direct by name / signature, 16 `run`, 1 `callers`: the startup / cookie block,
the delay-load helper, `__chkstk`, the svml kernels), libjpeg 0 -> 287 (the IJG library at 0x546000..0x57a200; the user's inventory counts 298 rows), zlib 0 ('traces') -> 71 (0x776C8C..0x77E53F: zlib plus the neighbouring
fiber inflater, which has no marker of its own), 5 CRT members inside the Havok block -> Havok, 378 EH funclets whose owner was the CRT are now their parent's. reach_tag_test.exe: libjpeg 521 -> 364:
the old 521 were mostly the game's own `omaha\interface\jpeg\jpeg.cpp` wrapper (its path contains `/jpeg/`), the real libjpeg (0xEB3A80..0xEE5xxx) was missed; fingerprints alone find 312 of the 364.

## Limits

* Fingerprints need the table or the constants in the image: a build that strength-reduces the IDCT multiplications, or drops the tables, gets fewer seeds. The
  JPEG range-limit table is built at run time and has no static form. Libraries with neither strings nor tables (Rockall's heap, the XAudio2 static component, a fiber-based inflater) are not found unless a marker string is referenced by a function.

* Contiguity is the main assumption. An SDK compiled with function-level ordering or PGO, or one
  mostly made of templates the program also instantiates, is not contiguous: recall drops, and
  `sdk members --seeds-only` shows what direct evidence alone finds.
* The ends of a run are the least certain part. Look at `--ranges` and the `extend` / `bridge`
  rows there before trusting a boundary.
* Membership is not provenance: a program class that derives from an SDK class, or a thin wrapper
  inside the SDK's address range, can be listed. Check `--explain`.
* Names are proposals from the SDK's own tables. Slot names beyond the first three are
  `vfn<slot>`, and a shared stub that sits in several vtables is named for the shallowest class.

## SDKNAMES: real function names from public source

A statically linked library whose source is public (OpenSSL, libjpeg, zlib, libpng, libogg / libvorbis, libcurl, Lua, SQLite ...) keeps no symbols in a shipping
binary, but its source is known: build the same source yourself, with the compiler the binary was built with, and the two images line up. Three routes feed one list
of proposals; every proposal says which tier found it and why.

```
reverseme sdk refbuild openssl --version 1.1.1c --toolset 14.29 --out ~/.cache/reverseme-sdknames/refs/openssl     # the reference (about a minute)
reverseme sdk names haloreach.dll openssl                         # anchors only: no reference needed (OpenSSL: its ERR function-string tables, ASN.1 item wrappers)
reverseme sdk names haloreach.dll openssl --ref ~/.cache/reverseme-sdknames/refs/openssl [--json] [--apply [--dry-run]]
reverseme sdk names haloreach.dll openssl --ref A,B               # several references (other toolset / flags): the best proposal per function wins
reverseme sdk names haloreach.dll openssl --ref REF --holdout 1.0 # hide every name the ERR tables give, recover them from REF, score per tier
reverseme sdk names haloreach.dll openssl --ref REF --cross reach_tag_test.exe   # same library, other build: how often do the two names agree
```

### Matching functions against a library's own source (`sdk match`)

```
reverseme sdk match <image> --list [--json]                  # which libraries with public source are in it, and which release
reverseme sdk match <image> --tree <emit dir> [-j N] [--only RECIPE] [--skip LIB]
reverseme sdk match <image> --tree <emit dir> --own havok=<folder> [--flags havok="/O2 /GS-"]
```

For every recipe that recognises the image, the release its version string names is downloaded and compiled with the toolset and
options that make a sample of functions agree; then every function of the image is compared with the compiled ones, relocated
fields aside. The result is `<emit dir>/library/matches.jsonl`, one row per function: address, library, version, source file,
symbol, and whether the bytes are identical. The desktop app reads the same file ("Match library source"). A library whose
release is not known from a string is tried release by release.

`--own NAME=PATH` uses a copy you have (a source folder, a `.lib` or an `.obj`) for a library that is not published.
`--no-public` leaves the published ones out. `--list` works on any file; matching needs an x64 image. Building needs the
MSVC tools `sdk refbuild` uses, and downloads the published source; nothing about the image is sent anywhere.

### Reference builds (`sdk refbuild`)

`sdk refbuild <lib> [--version V] [--toolset 14.16|14.29|clang] [--opt O2] [--ltcg] [--flags "..."] [--out DIR] [--src DIR] [--recipe FILE] [-j N]`

1. **Source.** The recipe (`tools/sdk/recipes/<lib>.json`) names the release tarballs (URL, sha256 where known). They are downloaded by the binary itself (HTTPS, redirects
   followed, no credentials; OpenSSL loaded at run time on Linux, WinHTTP on Windows -- no Python), checked and unpacked (`.tar`, `.tar.gz`, `.zip`) under `~/.cache/reverseme-sdknames/{dl,src}` (`RM_SDKNAMES_CACHE` moves it). Third-party source and the built images are never put in the
   repository or the release package, only the recipes. Offline, or for your own fork: `--src DIR` uses the source you give (prep steps then run on it, no marker file is written).
2. **Compile** every translation unit with the toolset: `14.16` = cl 19.16 (VS 2017), `14.29` = cl 19.29 (VS 2019), both under wine via `tools/msvc/cl_wine.sh`
   (`~/tools/msvc`, see EMIT.md), or `clang` = clang-cl with the same headers. Default flags are the compiler's own (`/GS` on) plus the recipe's (`/Gy` ...) and `--opt`;
   sources are passed with Windows-style relative paths so `__FILE__` reads `crypto\evp\evp_enc.c` as in a native Windows build (except `clang` on a
   Linux host, where clang-cl needs `crypto/evp/evp_enc.c`). Prep steps and compilers run as plain argv lists (no shell), `-j N` at a time (default 3).
3. **Link** with `lld-link` (all functions kept: `/opt:noref /opt:noicf`, unresolved externals tolerated, `libvcruntime.lib` + import libraries only) and read lld's map:
   it lists every symbol of every input section, **static functions included**, which `link.exe /MAP` does not. Function boundaries come from the map and the image's own index.
4. **Output** in `--out` (default `~/.cache/reverseme-sdknames/refs/<lib>-<ver>-<toolset>-<opt>`): `ref.dll` (the image), `ref.names.tsv` (`rva size name obj order origin`,
   origin `src` = the library's own sources), `ref.meta`, `ref.json` (the same plus the flags), `ref.lldmap`, `obj/`.

`sdk refbuild <lib> --list` prints the versions of a recipe. Recipes are shipped for zlib (1.1.4, 1.2.8, 1.2.11), libjpeg (6b, 7, 8d, 9e), OpenSSL (1.0.2u, 1.1.1c, 1.1.1w),
libpng, libogg, libvorbis, Lua (5.1 - 5.4), SQLite (amalgamation) and libcurl (Schannel). Built and checked here: all but the 1.0.2 / 1.1.1w / 5.1 / 5.3 / 6b / 8d / 9e / 1.2.8 variants.

**Recipe format** (JSON; copy `tools/sdk/recipes/zlib.json` and edit):

| key | meaning |
|---|---|
| `name`, `profile` | library name; the `sdk` profile it belongs to (`openssl`, `libjpeg`, `zlib` ...) |
| `versions` | `{ "1.1.4": {"url", "file", "sha256", "strip"} }`; the first listed is the default; `strip` = leading path components of the archive |
| `sources` | globs relative to the source root (`"src/*.c"`, `"lib/**/*.c"`), compiled in this order = the link order; `exclude`: globs to drop; `sources_file`: a list written by a prep step |
| `includes`, `defines`, `cflags` | `/I` directories, `/D` macros, extra compiler flags |
| `deps` | `[{"lib": "zlib", "version": "1.2.11"}]`: other libraries whose headers are needed (fetched, not linked) |
| `prep` | steps run once in the source root: `{"op":"write","path","content"}`, `{"op":"copy","from","to"}`, `{"op":"run","argv":[...],"env":{...},"stdout_to":"file"}` (argv, no shell) |
| `link_libs` | import libraries to link (`kernel32.lib` ...) |

OpenSSL runs `perl Configure VC-WIN64A no-asm` (with `CONFIGURE_INSIST=1`, Linux perl), generates the config headers with `util/dofile.pl` and reads its libcrypto + libssl source
list from `configdata.pm`; curl, Lua, SQLite, libpng and the Ogg family need only globs and a header or two. Experiments: `--order sorted|reverse|shuffle:SEED` links the objects in
another order and `--subset P[:SEED]` links only a fraction P of the translation units (a target that links a library partially, objects in an order the matcher cannot assume).

### The tiers

The module's SDK members (`sdk members`) are matched to the reference's library functions. Every proposal has a tier, a confidence and the evidence; an address gets one
proposal (confident first, then by tier: carried-over and reflection names, T1 high, anchors, T1, T2, reference anchors, T5, T4); a real name the store already holds always wins.

| tier | evidence | typical confidence |
|---|---|---|
| **T1** | exact normalised bytes: relocations masked (rip-relative displacements, branch targets leaving the function, absolute addresses); unique on both sides. Level 0 keeps the immediates (**high**), level 1 masks them (same code up to constants, **med**) | high / med |
| **T2** | code shape: the `templates` hash (mnemonic + operand kinds, registers renamed, callees and constants abstracted) plus the constants; or the same string literals | med |
| **T3** | **anchors.** OpenSSL: `ERR_put_error(lib, func, reason, __FILE__, line)` sites carry the function code, and the binary's own `ERR_load_*_strings` tables map `(lib, func)` to the name (decoded with `lea ecx,[rax+16]` forms and register-relative loads); `IMPLEMENT_ASN1_FUNCTIONS` wrappers (`d2i_X`, `i2d_X`, `X_new`, `X_free`) load `&X_it` whose name string is `"X"` and tail-call `ASN1_item_d2i` ...; zlib: the `ZLIB_VERSION`/`sizeof(z_stream)` ABI-compatibility-check call sites every `inflateInit`/`deflateInit` macro expands to (below); generic (any library, needs a reference): a string literal, a source path or a constant only one function carries on each side (a path: the mutual best match of the functions that name it), a data object only one function loads, equal in integers, string texts and pointer kinds (`EVP_aes_128_ecb` returns `&aes_128_ecb`) | med (high when the reference agrees) |
| **T4** | call-graph propagation to a fixed point: the callee at the same call position of a matched function, the sole unmatched caller, the best neighbour (the neighbourhood agreement also adjusts every similarity: matched callees / callers of the function should be those of its partner) | med / low |
| **T5** | build order: the linker lays objects out in build order and the compiler lays a file's functions out in source order. Monotone alignment (dynamic programming on the similarity) between two matched functions of one reference object file (survives a different object order), then between any two matched neighbours | med / low |

Small functions (14 instructions or fewer) of a different shape than their partner, identical-shape ones placed by an unequal-count alignment, and T4 / T5 / anchor matches whose two
functions differ in length by more than a quarter (one of them has a helper inlined), are never more than `low`:
a getter or a wrapper says almost nothing about itself. `low` proposals are shown (JSON, text) and never written by `--apply`. Confidence is calibrated on the hold-outs below:
`high` ~ 99.5 % and better, `med` ~ 97 - 99 %, `low` ~ 75 - 95 %.

`--ref A,B` runs the tiers once per reference (several toolsets / flags, since the build of the binary is rarely known) and keeps the best proposal per function; `names --json` then lists
`refs` with the per-reference tier counts, which is also the way to find the flags that fit: for the zlib in haloreach.dll `cl 19.16 /O1` gives 26 exact functions and `/O2` one.
Names that exist twice in the reference (static helpers: `init` in several files) get the object name appended (`encode_mcu_AC_first__jchuff`); `ref_symbol` keeps the plain symbol.

### names JSON (stable; the GUI reads this)

`reverseme sdk names <module> <sdk> --json [--ref DIR[,DIR]] [--from OTHER]` prints one object. Fields are only ever added.

```
{ "module": "haloreach.dll", "sdk": "openssl",
  "ref":  {"dir": "...", "lib": "openssl", "version": "1.1.1c", "toolset": "14.29", "opt": "O2", "functions": 9560},   // absent without --ref
  "refs": [ {"dir", "lib", "version", "toolset", "opt", "tiers": {...}} ],                                                // only with several references
  "members": 2861, "named_before": 12, "named_after": 1940, "named_fraction": 0.678, "named_after_any": 2346,            // SDK members with a real / non-low name
  "tiers": {"T1": 1021, "T2": 46, "T3": 722, "T4": 135, "T5": 407, "reflection": 13},                                    // proposals per tier
  "anchor_check": {"agree": 267, "disagree": 9, "not_comparable": 133},                                                  // with --ref and anchors: T3 names vs the unique exact-byte match
  "names": [
    { "rva": 8010448,                      // function start (decimal RVA)
      "name": "EVP_CipherInit_ex",         // = proposed_name (kept for older readers)
      "proposed_name": "EVP_CipherInit_ex",
      "kind": "function",                  // function | vtable | global
      "tier": "T3",                        // T1 | T2 | T3 | T4 | T5 | reflection | from
      "confidence": "high",                // high | med | low  (low is shown, never applied)
      "score": 0.97,                       // 0..1, same ordering as confidence
      "evidence": "T3: 2 ERR_put_error site(s) with lib 6 function code 0x7C in \"crypto\\evp\\evp_enc.c\"; this binary's ERR function-string table maps that code to \"EVP_CipherInit_ex\" (the reference build agrees)",
      "library": "openssl",
      "ref_symbol": null,                  // the reference function's symbol for reference-derived proposals, else null
      "existing": "" }                     // the name the store already holds ("" = none); an existing real name always wins
  ],
  "synthetic_skipped": 536, "new": 1317, "kept": 12 }
```

`vt<rva>_...` names of vtables whose class stays unknown are not listed (`synthetic_skipped`) unless the SDK has reflection (Havok). `--apply` writes the new non-`low` names as
`by=sdk:<lib>:ref` (reference-derived), `by=sdk:<lib>:anchor` (ERR / ASN.1 / data anchors) or `by=sdk:<lib>` (reflection, `--from`) with the evidence; writing is idempotent
(a second run writes nothing), an existing real name is never replaced, `--dry-run` writes nothing, `REVERSEME_ANNOT_DIR` points at a scratch copy. The MCP `sdk` tool takes
`ref`, `truth`, `holdout`, `min_sim` and returns the same JSON.

### Version detection (stable; the GUI reads this)

`sdk detect` / `sdk members` / `sdk auto` identify, per embedded library, WHICH VERSION is actually in the binary -- not the
`--version` a user hands `sdk refbuild` to build a reference, a real finding about the target. Every library gets a `version`
object (`--no-version` leaves the field out entirely, everywhere, for speed):

```
"version": { "tier": "confirmed", "value": "1.2.11", "evidence": "...", "runner_up": null }
```

```
"version": { "tier": "probable", "value": "1.1.1c",
             "evidence": "best match against 4 candidate(s) tested: 1.1.1c (14.29/O2) has 1468 exact-byte T1 match(es) of 9557 reference function(s) (.../refs/openssl-1.1.1c-14.29-O2)",
             "runner_up": { "value": "1.1.1c", "evidence": "1.1.1c (14.16/O2): 1278 exact-byte T1 match(es) of 9559 reference function(s) (.../refs/openssl-1.1.1c-14.16-O2)" } }
```

`tier` (always one of these four; `value` is `null` for anything but `confirmed`/`probable`/`era`, i.e. never a guess):

* **confirmed** -- a version string literally embedded in the binary AND referenced by one of the library's OWN member
  functions (the gate that makes a bare "1.2.11"-shaped literal trustworthy: not every string in the binary is scanned, only
  the ones `sdk/Seeds.h`'s existing string-reference evidence already attaches to a seeded member). Built-in patterns:
  libjpeg's JVERSION ("`<release>  DD-Mon-YYYY`"), zlib's inflate/deflate "Copyright 1995-" banner, OpenSSL's
  OPENSSL_VERSION_TEXT, libpng's "libpng version X.Y.Z", libvorbis/libopus's version string, libcurl's `curl_version()`
  banner, Lua's LUA_COPYRIGHT, SQLite's bare SQLITE_VERSION. Often stripped in a release build, so this legitimately fails
  and falls through -- it is not a bug when it does.
* **probable** -- the best match against reference images already built by `sdk refbuild` and sitting under
  `$RM_SDKNAMES_CACHE/refs/<lib>-*` (default `~/.cache/reverseme-sdknames/refs`): every cached candidate for that library is
  scored by the same T1 exact-byte-match count `sdk names --ref` computes first, and the winner's `evidence` names how many
  candidates were tested and its own match count; `runner_up` (object, or `null` when there was only one candidate) carries
  the second place the same way, so a close call reads as close. Nothing is built automatically here -- `sdk refbuild <lib>
  --version V --out ...` is a separate, deliberate step; with no cache this tier contributes nothing.
* **era** -- no exact version, but a generation fact from a function NAME the store already holds (a prior `sdk names`
  run, a signature match): e.g. zlib's pre-1.2.0 design split inflate into `inflate_blocks`/`inflate_codes` built on
  `huft_build`/`huft_free`, which 1.2.0 replaced with a single `inflate()` state machine plus `inflate_fast`/`inflate_table`.
  Deliberately NOT a member-count heuristic: this project's own zlib runs mix in neighbouring code with no marker of its
  own (docs above, "Measured"), so a count-based guess would be actively wrong on these exact binaries.
* **unknown** -- nothing legitimately inferable: FMOD and Havok (no public source) are always `unknown`; any public-source
  library whose string was stripped, has no cached reference, and left no era-dating symbol is also `unknown` rather than a
  guess, with `evidence` saying exactly which of the three it tried and why each came up empty.

`sdk members <module> <sdk> --version` prints only that one library's version object (plus the evidence that would
otherwise be buried in a big member table); `--version` there is unrelated to `sdk refbuild <lib> --version V`, which picks
the release a reference is built from. SQL: optional table `sdk_versions(sdk, tier, value, evidence, runner_up_value,
runner_up_evidence)`, one row per library, written by `db <m> --sdk <name>|auto` (schema version 15). MCP: the `sdk` tool's
`action` gains `"version"` (equivalent to `members --version`) and a `no_version` boolean for `detect`/`members`/`auto`.

### How good it is

Three measurements, all reproducible with the commands above (`~/.cache/reverseme-sdknames` holds the references).

**1. Cross-flag hold-out against ground truth** (`--holdout F --truth DIR`: the module is itself a reference build, linked from the same source with another toolset or `/O1`, its objects
in a shuffled order and only 35 - 70 % of them present; F of the names are hidden, the others seed T4 / T5). Applyable = not `low`:

| reference | target (another build) | F | applyable precision | recall of hidden |
|---|---|---|---|---|
| OpenSSL cl 14.29 /O2 | cl 14.16 /O2 | 1.0 / 0.7 | 99.8 % / 99.9 % | 58 % / 58 % |
| OpenSSL cl 14.29 /O2 | cl 14.29 /O1 | 1.0 / 0.7 | 99.4 % / 99.6 % | 46 % / 47 % |
| libjpeg 7 cl 14.16 /O2 | cl 14.29 /O2 | 1.0 / 0.7 | 100 % / 100 % | 87 % / 89 % |
| libjpeg 7 cl 14.16 /O2 | cl 14.16 /O1 | 1.0 / 0.7 | 95.2 % / 100 % | 65 % / 74 % |
| zlib 1.1.4 cl 14.16 /O2 | cl 14.29 /O2 | 1.0 / 0.7 | 100 % / 100 % | 86 % / 80 % |
| zlib 1.1.4 cl 14.16 /O2 | clang-cl /O2 | 1.0 / 0.7 | 100 % / 100 % | 39 % / 33 % |

Counting the `low` proposals too the recall of any is 97 - 99 % (OpenSSL), 96 - 100 % (libjpeg), 89 - 100 % (zlib) at 97 - 99 %, 90 - 100 %, 69 - 100 % precision (zlib vs clang-cl: 23 hidden functions, 21 proposed, 17 right). With the objects in the original order every function is found
(OpenSSL cl 14.16 vs 14.29, all 9,559 hidden: 99.7 % recalled at 99.8 % precision counting `low`, 66.7 % at 99.8 % without them, measured before the length rule); shuffling the objects is the honest test, because a binary's object order is unknown.

**2. Real binaries, independent truth.** OpenSSL's ERR tables name 408 functions of haloreach.dll and 565 of reach_tag_test.exe independently of any reference; `--holdout 1.0` hides
them and asks the tiers to find them: applyable precision 95.8 % / 97.3 %, recall 95 % / 96.5 %. The "wrong" ones are almost all pairs of functions the source gives one error code
or one body (`RAND_DRBG_new` / `rand_drbg_new`, `DSA_do_sign` / `dsa_do_sign`, `ECDSA_sign` / `ECDSA_sign_ex`: the exact-byte match names the static or the public twin), so the true figure is a little higher.
The same ERR anchors checked against a reference build whose symbols are known (the reference image itself): 727 of 738 non-ambiguous (`med`) names correct (98.5 %), ambiguous codes (two functions, one code) are `low`.

**3. The same library in two builds** (`--cross`: haloreach.dll against reach_tag_test.exe; the functions are paired by structure alone, then both are named from the reference):
OpenSSL 1,702 comparable pairs, 99.9 % agree; libjpeg 225 pairs, 100 %; zlib 13 pairs, 100 %.

**4. Sampled by eye.** 165 proposals (not `low`) of the six module / library pairs, stratified by tier, each shown next to the reference function (strings, constants, length, the
first lines of both decompilations) and read for "does it look like that function": 152 agree on strings / constants / length at a glance, the other 13 were read. Correct: 6 (`ec_field_size`,
`hash_init_with_dom`, `bn_mod_add_fixed_top`, `PKCS1_MGF1`, `EVP_DigestSignInit`, `CMS_unsigned_add1_attr_by_txt`), undecidable: 2 (identical-looking one-call wrappers, `SMIME_read_CMS` / `X509_http_nbio`),
not read: 1, wrong: 4 (2.4 % of the sample), all T5 and all caused by inlining or size: `create_context_buffer` is really `jinit_c_prep_controller` (the reference inlined the static helper into it),
`jpeg_read_header` is `jpeg_consume_input` (the reference inlined it into the caller), `inflateInit2_` is `inflateInit_` with `inflateInit2_` inlined (haloreach.dll's zlib is not a plain compile),
`X509_REQ_get0_pubkey` is a different one-call wrapper. The sample was drawn before the "small" and "length differs" rules above; with them all four are `low`. None of the wrong ones was in T1, T2 or T3
(an earlier sample had one tiny T5 wrapper named `BN_pseudo_rand_range`).

**What the module gets** (named fraction of the SDK members, proposals not `low`; the number in brackets counts the `low` ones too):

| module | library (reference) | members | named before | named with `--ref` | T1 / T2 / T3 / T4 / T5 |
|---|---|---|---|---|---|
| haloreach.dll | OpenSSL 1.1.1c (cl 14.29 /O2) | 2,861 | 12 | 1,940 = 67.8 % (82.0 %) | 1021 / 46 / 722 / 135 / 407 |
| haloreach.dll | OpenSSL (+ cl 14.16 /O2) | 2,861 | 12 | 1,963 = 68.6 % (82.9 %) | 1027 / 47 / 724 / 121 / 439 |
| reach_tag_test.exe | OpenSSL 1.1.1c (cl 14.29 /O2) | 5,266 | 5 | 3,336 = 63.3 % (81.1 %) | 1829 / 65 / 1230 / 314 / 816 |
| haloreach.dll | libjpeg 7 (cl 14.16 /O2) | 287 | 0 | 258 = 89.9 % (97.9 %) | 210 / 6 / 5 / 3 / 57 |
| reach_tag_test.exe | libjpeg 7 (cl 14.16 /O2) | 363 | 1 | 331 = 91.2 % (97.8 %) | 322 / 6 / 0 / 5 / 21 |
| reach_tag_test.exe | zlib 1.1.4 (cl 14.16 /O2) | 152 | 13 | 60 = 39.5 % (42.1 %) | 49 / 2 / 2 / 1 / 3 |
| haloreach.dll | zlib 1.1.4 (cl 14.16 /O1 + others) | 70 | 0 | 30 = 42.9 % (70.0 %) | 26 / 1 / 4 / 4 / 14 |

Without a reference, anchors alone name 338 of haloreach.dll's OpenSSL members (11.8 %, T3). Names do not change attribution (`sdk residual` is unchanged); they make the SDK members readable.

**The zlib anchor** needs no reference either. `zlib.h`'s macros (`inflateInit`, `inflateInit2`, `deflateInit`, `deflateInit2`) all expand to a call that passes the library's own `ZLIB_VERSION` and `(int)sizeof(z_stream)` as its *last two* Win64 integer arguments, so every real call site carries them:
```c
#define inflateInit(strm)              inflateInit_((strm), ZLIB_VERSION, (int)sizeof(z_stream))
#define deflateInit2(strm,l,m,wb,ml,s) deflateInit2_((strm),(l),(m),(wb),(ml),(s), ZLIB_VERSION, (int)sizeof(z_stream))
```
Which argument SLOT holds the version string is the same fact as the total argument count, and it names the callee:

| version in | size in | total args | callee |
|---|---|---|---|
| rdx (slot 2) | r8 (slot 3) | 3 | `inflateInit_` — unambiguous |
| r8 (slot 3) | r9 (slot 4) | 4 | `deflateInit_` **or** `inflateInit2_` — genuinely ambiguous, same slot shape |
| `[rsp+0x30]` (slot 7) | `[rsp+0x38]` (slot 8) | 8 | `deflateInit2_` — unambiguous |

The version string must match the binary's own detected `ZLIB_VERSION` (`sdk detect`'s version field) or the generic shape `\d\.\d(\.\d+)?[a-z]?`; the size must be a plausible `sizeof(z_stream)` (0x30-0xC0). The 4-argument case is reported as a **candidate set** (`deflateInit_|inflateInit2_`, confidence `low`) exactly like devirt's `candidates` (`may be: A | B`, [DEVIRT.md](DEVIRT.md)) — never resolved by guessing, and `--apply`'s `confidence != "low"` gate means it is never auto-applied.

Argument reconstruction reuses `pathpp::TraceGp` / `pathpp::TraceStackArg` (`callsites`' own backward, calling-convention-aware dataflow over the decoded CFG), not a byte-pattern scan. The caller doesn't have to be zlib code itself: the scan covers every zlib member function plus every direct non-member caller the boundary (`sdk::ComputeBoundary`) already names, since ordinary game/engine code calling the public API is exactly as common as zlib's own `inflateInit_` calling `inflateInit2_` internally.

Measured on the two binaries this was built against: **reach_tag_test.exe** (a toolset binary that does call the public, version-checked API) gets `inflateInit_` and `deflateInit2_` named `T3`/`high` with zero reference, plus the 4-arg candidate set at the real `deflateInit_` — all three cross-checked against four independently compiled zlib 1.1.4 reference builds (14.16 and 14.29, `/O1` and `/O2`) via the existing anchor/reference cross-check (`anchor_check` in the JSON): 0 disagreements on every build, agreement wherever the reference's own byte signature was unique enough to compare. **haloreach.dll** (and halo3.dll/halo4.dll/groundhog.dll, the same engine) get zero zlib T3 proposals — verified by hand that no `ZLIB_VERSION`-shaped string exists anywhere in those modules at all, so this is a true negative: that build never calls the public, version-checked API (it links only the lower-level compression engine), not a detector miss. A fourth real function, `inflateInit2_`, is not independently reached by any call site in reach_tag_test.exe either (an honest recall gap, not fabricated): this binary may simply never call it.

### Limits

* **The compiler decides.** libjpeg 7 and zlib 1.1.4 in reach_tag_test.exe are `cl 19.16 /O2` byte for byte (322 of 363 and 49 of 152 exact) once `/GS` is left on; OpenSSL in both binaries is closest to cl 19.29 /O2
  (1,021 of 2,861 exact) but is some 19.3x, so a third of it falls to T2 - T5. Try several `--toolset` / `--opt` / `--flags` and pass them all to `--ref` (A,B,...); the per-reference counts tell which fits.
* **LTCG and cross-module inlining** change function bodies and boundaries, and `link.exe /LTCG` objects cannot go through `lld-link`: the zlib of haloreach.dll is only 26 exact at cl 14.16 /O1
  (it also carries a fiber inflater of its own) and has no `/O2` match at all. Inlined functions have no address of their own; a public function with a static helper inlined into it takes the helper's ERR code (T3 loses to an exact match).
* **Versions must be the same source.** A different minor version changes enough to move T1 to T2 / T5; the reference recipes pin the release. Patched forks need `--src`.
* **Inline assembly and perlasm** (OpenSSL's AES-NI, SHA, bignum Montgomery) are not in a `no-asm` reference; those members stay unnamed (or are named by anchors only). C++ libraries keep
  their undecorated map names (not demangled signatures).
* **Tiny functions** (getters, `ASN1` / `EVP` wrappers) are only named safely by a data object, an item name or an exact match; otherwise `low`.
* **Membership**: names are only proposed for what `sdk members` says is in the library (a wrapper outside the address run is not seen).
* libraries without public source (FMOD, Havok binaries) get no reference names; the names they already recover (Havok reflection, `--from`) are unchanged.
