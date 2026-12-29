# QuickJS-ng amalgamation (vendored)

`quickjs-amalgam.c` and `quickjs.h` are the unmodified QuickJS-ng amalgamation, release
**v0.16.2** (published 2026-08-20), used by the `instrument` and `trace` verbs (src/instr,
docs/INSTRUMENT.md) to run instrumentation scripts in the reverseme host process. Both the
Linux and the Windows build compile `quickjs-amalgam.c` into the executable; the QuickJS
standard library (`quickjs-libc`, `QJS_BUILD_LIBC`) is not built, so scripts get no file,
OS or network access beyond what src/instr exposes.

| | |
|---|---|
| Project | https://github.com/quickjs-ng/quickjs |
| Source | https://github.com/quickjs-ng/quickjs/releases/download/v0.16.2/quickjs-amalgam.zip |
| Archive size | 568,486 bytes |
| Archive SHA-256 | `866bad1e2f148b6f8144a4a3d4c3f8a0754495a6920fe56a7dd698cf0ad27f65` |
| quickjs-amalgam.c SHA-256 | `1890c22bd19a6fdd8a1a047b9bb97a82f5d2eb6fa61d666b97805dca3e9015f8` |
| quickjs.h SHA-256 | `9aeb68482fdcdd461ad006933dd360d97b97d75ab0d76a7ccdde4bf52c014c70` |
| LICENSE SHA-256 (tag v0.16.2) | `96f73f9d2a16c21a36b418f06073be26e7d6d5e7c1bc99756b21a4f2c74ef171` |

Only `quickjs-amalgam.c` and `quickjs.h` were taken from the archive (not
`quickjs-libc.h`). `LICENSE` is the repository's LICENSE file at tag v0.16.2.

Build notes (build.sh): Linux compiles this one file with `-std=gnu11 -D_GNU_SOURCE`
(it uses clock_gettime, alloca, localtime_r); Windows compiles it with clang-cl `/TC`
WITHOUT the force-included `src/compat/win/rm_win_posix.h`, like third_party/sqlite.

## Licence

MIT; see `LICENSE` (Fabrice Bellard, Charlie Gordon, Ben Noordhuis, Saúl Ibarra Corretgé).
