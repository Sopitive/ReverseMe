# Decompiling a whole binary: the working loop

For a full decompile you want to know, after every round of edits, which functions are right, which are wrong and what to
work on next. Two commands do that:

```
reverseme rebuild mylib.dll work/mylib      # the first run decompiles, writes C, compiles and checks it
reverseme todo work/mylib                   # what to fix next
(edit work/mylib/src/*.c)
reverseme rebuild mylib.dll work/mylib      # compiles and checks only what changed
```

You need MSVC's `cl` (on Linux through wine, see `reverseme docs bytecmp`, "Which toolset") and libunicorn 2. In the desktop
app the same loop is View > Recompile: *Run check*, then *Rebuild & check* after your edits.

## What "right" means

A function counts as right when it is **byte-exact** (apart from addresses the linker fills in), or when it is other code that
**behaves the same**: `behavecmp` ran it and the original in an emulator from the same registers and memory, in at least 8 different
worlds, and the calls, their arguments, the memory written and the result all agreed. Calls are recorded, not followed, so each
function is judged on its own. The rest is

| | |
|---|---|
| behaves differently | wrong: `todo` shows the first difference |
| too little of it ran to tell | less than half of the original's instructions ran: not proven either way |
| behaviour not checked | the original itself cannot run on made-up input (it faults or loops) |
| rejected by the compiler | its C did not compile, so it is not in the build |

It is evidence, not a proof: a path no world reached is not checked. The share that ran is in each row (`behave_why`).

## What runs again

* **Decompile and emit** run once. `--decompile` runs them again; functions you edited are kept.
* **Compile:** a file is compiled when its source, a header, the flags or the compiler changed. A function the compiler rejected
  is tried again when its file changes.
* **Behaviour:** a result is kept with the exact code it was found for. Only changed code runs, whichever folder it was built in,
  and undoing an edit brings the old result back at once. A newer checker starts over.

Every step can be interrupted: the next `rebuild` goes on from there.

`rebuild` ends with the totals and how they moved since the last one. A function that was right and now differs is printed as
`REGRESSION`, and the command exits with 4, so it can guard a build script.

## Choosing what to work on

`todo` puts wrong functions first, the smallest first, then what did not compile and what is not proven. It counts the most
common first differences: when one of them explains hundreds of functions, look for the shared cause (a wrong prototype or type)
before fixing them one at a time. For a byte-matching decompile use `todo --kind near`, the functions closest to exact.

For one function, `recomp1` compiles and checks it alone, in about a second:

```
reverseme recomp1 mylib.dll work/mylib 0x180012340 --explain --behave
```

`todo --json` and `build/rows.json` hold everything for your own scripts; `reverseme db mylib.dll --import-bytecmp
work/mylib/build/rows.json` loads it for `reverseme sql`.
