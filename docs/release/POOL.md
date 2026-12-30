# Shared names (`pool`)

A pool lets the names you gave one binary land on the same code in other binaries: the next patch of a
game, another game on the same engine, any program that links the same library or vendors the same SDK.
It does the job of IDA's Lumina or Ghidra's BSim, but the pool is a folder you control, not a server.

```
reverseme pool mylib.dll push --as <your handle>       # add mylib.dll's names to the pool
reverseme pool other.dll pull --list                   # what other.dll could take from it
reverseme pool other.dll pull --apply                  # store those names (by=pool:mylib.dll)
reverseme pool stats                                   # the builds in the pool
```

## What is shared

A pool holds one file per build (`<module>-<sha16>.rmpool`, JSON lines). Each named function is a **key and
a name**, not code:

* **key**: a 64-bit hash of the function's bytes with every relocated field masked (call and branch targets,
  RIP-relative and base-relocated addresses), the imported API names it calls and the constant strings it
  references. The pulling side computes the same key for each of its own functions and looks it up.
* **name** and its confidence. Names you marked as guesses stay guesses.
* with `push --notes`: the function's tags and note.
* with `push --fuzzy`: the IR fingerprints of every function (see `fingerprint`). **These contain the
  binary's strings and constants**, so they say more about the binary than keys do. Leave `--fuzzy` off for
  a pool you hand to people who should not see those.

Nothing is read from your system for the file: the contributor field is `--as HANDLE` or
`$REVERSEME_POOL_AS`, and empty otherwise.

Not pushed by default: names pulled from a pool (no laundering a guess into a fact), guesses
(`--guesses`), and names from `sigs` (`--with-sigs`; the signature sets already hand those out).

## Bundled names and team pools

**Bundled.** ReverseMe comes with a pool of its own, `sigs/pool/`: about 29,000 names of the MSVC C runtime and C++
standard library (static and DLL CRT, VS 2017 15.9 and VS 2019 16.11, /O1 and /O2), zlib, SQLite, Lua, cJSON and
Monocypher, built from source with real symbols (the scripts are in the source tree). `pull` reads it
along with your own folders, offline; `--no-bundled` leaves it out.

**Team** (`--team`). This is a private pool on your own team-server, which never leaves your network.
`push --team` writes the pool file as usual and uploads it; editors and admins can push. `pull --team` fetches
the team's pool files into `.reverseme/team-pool` and reads them like a pool folder; viewers can pull. Run
`reverseme team connect ...` first.

## Exact and fuzzy matches

| Tier | When it matches | Stored as |
|---|---|---|
| exact | the same code compiled the same way (relocations masked; imports and constant strings equal) | confidence med, `by=pool:<source module>` |
| fuzzy A | `pull --fuzzy`: functions sharing rare IR features (constants, strings, switch cases, vtable slots), mutual best | confidence low, printed with `?` |
| fuzzy P | `pull --fuzzy-all`: aligned in the call order of an already-matched caller | confidence low, printed with `?` |

The fuzzy tiers are xdiff's matcher (`xdiff`) run between each pool build's fingerprints and this one's. The
first fuzzy pull fingerprints this build once (minutes for tens of thousands of functions; cached), and a
fingerprint file an earlier version left in the cache is reused.

## Precision rules

* A key that several pool builds name differently: nothing is named (`ambiguous`).
* A key found on several functions of this build (a generic body: getter, thunk, empty destructor): skipped.
* A name that would land on two functions of this build: dropped.
* Exact keys need `--min-strength` (default 16): concrete bytes plus 8 per import or constant string.
* `--apply` never replaces an existing name, except a guess under an exact match. `pull --conflicts` lists the
  functions whose existing name differs from the pool, for you to judge.
* `pool <module> clear` removes every pool name from that build.

## Sharing a pool

A pool is a plain folder. Put it in a git repository, on a network drive or in a sync folder, and point
everyone at it with `--pool DIR` or `REVERSEME_POOL` (several folders: `:`-separated, `;` on Windows; push
writes to the first). Each build is one file and a re-push replaces only that file, so two people pushing
different builds never conflict.

## Measured

* **Same engine, separate game: `halo3.dll` -> `halo3odst.dll`** (MCC). The pool held halo3.dll's 14,129 named
  functions; the pull took 2 seconds and named **5,350** of ODST's 24,196 functions exactly (751 identical
  bodies skipped as generic, 386 too weak, 3 ambiguous, 26 dropped).
* **Tag build -> retail: `reach_tag_test.exe` -> `haloreach.dll`** (Halo: Reach; the tag build's names come from
  its IDA database). Different compiler settings, so exact matches are mostly library code: 131 exact names,
  74 agreeing with names haloreach already had and 5 differing; in 4 of those 5 the existing name was the wrong
  one (field names a GUI propagation had put on Havok functions). `--fuzzy` adds 901 tier-A names (654 agree
  with existing names; most of the 150 that differ are descriptive labels where the pool offers the engine's own name
  (`pull --conflicts` lists them; `--apply` leaves existing names alone), e.g. `GameVariantContext_DecodeFromBitstream` -> `c_game_engine_custom_variant::decode`). Fingerprinting
  haloreach's 33,410 functions took 68 s with 6 workers, once.
