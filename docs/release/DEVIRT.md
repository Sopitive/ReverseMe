# devirt: how far virtual calls can be resolved from the file

`reverseme devirt <module>` lists every `call` through memory (a vtable slot, a function-pointer field, a
global pointer, the CFG dispatch stub) with what the decompiler could prove about its target, and
`func ... --devirt=cha` prints the provable ones as direct calls. Nothing here runs the binary.

```
reverseme devirt reach_tag_test.exe --summary
reverseme devirt reach_tag_test.exe 0xBDE250
reverseme devirt reach_tag_test.exe --status sole --class c_forge --limit 20
reverseme devirt haloreach.dll --index          # callers / callees / xref / explain now list virtual callers
reverseme func reach_tag_test.exe 0xBDE250 --devirt=cha
reverseme db haloreach.dll --devirt             # SQL table vcall_sites
```

## The four answers

| status | meaning | rewritten by `--devirt=cha` |
|---|---|---|
| `exact` | one target, proven | yes |
| `sole` | class-hierarchy analysis: ONE implementation of the slot over the receiver's class and every class derived from it | yes |
| `candidates` | 2 to 16 possible implementations (`may be: A \| B \| C`) | never |
| `unknown` | nothing proven; the `why` column names the first thing that stopped the analysis | no |

The default decompiler level (`--devirt=local`) keeps the old behaviour byte for byte: only a vtable proven
inside the function is rewritten. At that level `sole` and `candidates` appear only as a comment after the call:

```
  v7 = (*(__int64 (__fastcall **)(__int64))(*(_QWORD *)a1 + 0x18))(a1) /* devirt: sole implementation c_foo::vf3 (closed world; --devirt=cha rewrites) */;
  v8 = (*(__int64 (__fastcall **)(__int64))(*(_QWORD *)a1 + 0x20))(a1) /* may be: c_foo::vf4 | c_bar::vf4 | c_baz::vf4 (c_foo::vf4, closed world) */;
```

## What proves what

Every technique below is exact *given its premise*. The premises are what make a rewrite a closed-world
statement; `devirt` labels each site with the technique, so a reader can discount the ones whose premise
does not hold for the binary at hand.

1. **local-vtable / rtti-slot-cell** (the original pass, a proof): the vtable is stored into the object
   (an inlined constructor) or is a constant reaching the call. No premise. Rewritten at every level.
2. **cha-this** (class-hierarchy analysis): the receiver is the incoming `this` of a method held only by
   subobject-0 vtables of one lineage (so `this` is a C\*, C the deepest class every holder derives from).
   Candidates are slot k of C's vtable and of every class that has C as a non-virtual base (at C's subobject).
   Pure-virtual stubs are excluded. Premise (closed world): every class derived from C has RTTI in this
   module, and a method sitting in C's vtables is only called on C-lineage objects.
3. **ctor-summary**: a callee that stores a constant vtable into `[param0]` on every return path (a
   constructor), or returns a pointer to an object holding one (a factory), leaves that vtable behind;
   a later virtual call on the object resolves. No premise beyond the callee's own code (so it is exact),
   but it is part of level `cha` because the semantic gate's seeded memory cannot model it.
4. **caller-agree**: every direct call site of F in the module passes an object whose vtable (or class,
   joined over the callers) is the same; F's own virtual calls on that parameter resolve. Premise: those are
   all the callers: functions whose address is stored in data, taken with `lea`, or exported get no fact.
5. **global-singleton**: every store into global G (and every constructor call on `&G`) leaves one vtable;
   a call through G's object, or through the pointer in G, resolves. Premise: nothing writes G through an
   escaped pointer (a `lea` of G disqualifies pointer globals).
6. **fnptr-table**: `call [X]` with X constant read-only data holding a function pointer (exact); X a
   writable global written only with one constant function (exact); `call [T + i*8]` over a table T of
   function pointers: the run of entries as candidates (never rewritten: the bound of `i` is not proven);
   the CFG dispatch stub (`call [__guard_dispatch_icall_fptr]`) is looked through to the value in `rax`.

The module-wide facts (3 to 6) are built by sweeping every function (each round uses the previous round's
facts) and are cached next to the summaries (`<sha16>.dcvtf`).

## Numbers (this build; `reverseme devirt <m> --summary`)

| | haloreach.dll | halo3.dll | reach_tag_test.exe |
|---|---|---|---|
| functions / RTTI classes | 33,550 / 6 | 23,277 / 251 | 102,251 / 2,383 |
| indirect call sites (through a vtable slot) | 8,751 (7,819) | 7,378 (6,478) | 19,047 (17,187) |
| **before this work**: rewritten (local vtable) | 12 | 20 | 20 |
| default level (`--devirt=local`): rewritten | 12 | 20 | 20 |
| ... plus sole implementation, as a comment | 2 | 158 | 798 |
| ... plus candidate sets, as a comment | 0 | 11 | 145 |
| **`--devirt=cha`**: exact | 36 | 27 | 93 |
| ... of which local vtable / rtti cell | 17 | 26 | 29 + 3 |
| ... constructor / factory summary | 2 | 0 | 16 |
| ... every caller passes the same vtable | 2 | 0 | 26 |
| ... global singleton | 4 | 1 | 15 |
| ... constant function-pointer cell | 11 | 0 | 4 |
| **`--devirt=cha`**: sole (rewritten) | 2 | 195 | 837 |
| **`--devirt=cha`**: candidate sets (2 to 16) | 0 | 12 | 228 |
| resolved / indirect sites | 38 / 8,751 (0.4%) | 234 / 7,378 (3.2%) | 1,158 / 19,047 (6.1%) |
| facts (cached) / cold build / warm run | 451 / 2 min / 1.5 s | 762 / 1.4 min / 1.4 s | 2,743 / 5 min / 5.5 s |

Why so few on haloreach.dll: it has no RTTI to speak of (6 classes), so only the proofs that need no hierarchy apply, and 3,000 of its
indirect calls go through a field (1,958 receivers loaded from a field, 986 from a `this` field). What stops the rest (reach_tag_test.exe, 17,889
unknown; `why` column): receiver loaded from a field 5,119, from a `this` field 2,310, `this` of a method outside any vtable
2,287, argument of unknown class 1,347, result of an unsummarised call 1,227, merge of different objects 676, pointer in a global
652. Field receivers (43% of all sites) need field types; that is the next lever, not more passes over the code.

## Precision

- **Ground truth** (`tests/devirt.sh`, `tests/devirt_target/dv.cpp`, built with MSVC /GR): sole, candidate count and unknown
  verified against the source for six classes, rewrite on/off per level, the decompiled text, `db --devirt` row count, and a
  virtual caller in `callers` after `devirt --index`. 16 checks.
- **Independent re-derivation** (`tools/devirt/check_cha.py`): every class-family claim is recomputed from the `class` verb's RTTI
  model (a different implementation) and compared as a set. reach_tag_test.exe: 1,065 claims, 1,048 agree, 0 disagree, 17 not
  comparable (nonzero subobject); halo3.dll: 207 claims, 203 agree, 0 disagree. (The first run disagreed on 2 halo3 claims: the
  checker walked `derived` links, which stop at a class without a vtable; the decompiler's ancestor-list walk was the complete one.)
- **By hand** (haloreach.dll, against the bytes): a caller-agree site (`sub_1800B8AB8`: its only caller stores `&unk_1809D8A90` in a
  local object, slot 4 of that vtable is `0x1800CFB64`, the claimed target), a global singleton (`Engine_SessionHeartbeat`: the
  startup function stores vtable `0xA4C4B8` into the global, slot 0 is `0x180416A84`, the claimed target), a constructor summary
  (`sub_180179664`: the factory `sub_1802324E8` stores `0xA2FBB8` on every path, slot 6 is `0x18000D560`), a constant cell (the
  callback global written once, with a no-op function).
- **Semantic gate** (`compare --semantic`, machine code against the IR on seeded memory): default flags 335 ok / 0 MISMATCH / 7
  uncheckable on the corpus (unchanged), sets 22/22, 13/13, 35/35, haloreach 11/11. At `--devirt=cha` the same corpus is 334 ok / 0
  MISMATCH / 8 uncheckable: the one extra function holds a closed-world rewrite, which random memory cannot satisfy, so the gate
  says so instead of calling it a mismatch. This is the limit of the gate here: a closed-world rewrite is checked by the
  re-derivation above and by hand, not by execution.
- Default output: `decompile-all` of haloreach.dll (33,550 functions) and reach_tag_test.exe (102,251) differs from main only by
  the new comments (2 and 735 files; with the comments stripped, 0 differ); `compare reach_tag_test.exe --corpus` composite 93.1
  (main 93.1), `emit --compile` on haloreach.dll 33,515 / 33,515.

## Limits

- Closed world (stated on every printed result): all classes in this module's RTTI; all callers of a function are direct calls in
  the swept function list; globals are written only by code of the module. A plugin, a callback registered from outside, a class
  without RTTI or a hand-written vtable can break these. `candidates` and comments never change code; only `--devirt=cha` does.
- No field types (the biggest remaining share), no secondary-vtable `this` (a method reached through a thunk is never typed), no
  virtual-base classes, nothing for inline assembly or for objects created by another module.
- Static data only: initial values of mutable data are ignored for singletons (a static initialiser is assumed to run first).

