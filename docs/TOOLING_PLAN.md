# ReverseMe tooling plan — make it possible to ASK a question of the binary

Status after this session: **7/10**. `guards`, `symbols`, `fieldread`, `reach`
landed and are genuinely good. This plan targets the specific gaps that still
cost real time, ordered by what would have shortened *this* investigation most.

Guiding principle, learned the hard way: **an answer that is confidently wrong
is worse than no answer.** `fieldwrite` silently omitting `btr` is more
dangerous than `fieldwrite` refusing to run. Every item below is judged on
whether it can lie.

---

## P0 — Correctness. These can produce wrong answers today.

### P0.1 `fieldwrite` misses read-modify-write instructions

**Proven now:**
```
rm.bat fieldwrite 0x57368
  -> +0x51B05A  mov dword ptr [rcx + 0x57368], r14d
     +0x51B2D7  mov dword ptr [rcx + 0x57368], eax
```
It omits `0x51B2D9  btr eax,edi` and the whole `bts` family. `+0x57368` is a
**bitmask**, so the omitted instructions are the only interesting writers.

This exact gap is why the two peer latches (`bt/bts [peer+0x1378]`,
`[peer+0x1380]`) were never found by tooling and had to come out of `guards`
by accident.

**Fix:** `fieldwrite` must match `or/and/xor/bts/btr/btc/inc/dec/add/sub` on a
memory destination, and classify each as `rw`. Mirror `fieldread`'s existing
honesty block (it already reports resyncs, unresolved bytes, and coverage %).

**Acceptance:** `fieldwrite 0x57368` returns 4 sites, `0x51B2D9` labelled a
single-bit clear. `fieldwrite 0x30 --in 0x51C6C0` reports the `bts` at
`0x51C866` as a per-peer bit set.

### P0.2 Function attribution fails on `.pdata` continuations

`fieldwrite 0x30 --in 0x51C6C0` reports `in (no function)+0x0`. I had to map
`0x4C9173` and `0x51C866` back to their owners by hand, twice.

**Fix:** fall back to the enclosing `.pdata` range, then to the nearest
preceding function start, and say which method was used
(`in sub_18051C6C0+0x1A6 (via .pdata)`).

---

## P1 — `digest` as a QUERYABLE lens, not a fixed report

This is the core of the request. `digest` should stay the broad-strokes tool —
point-lookups belong to `fieldread`/`ripxref`/`bytesearch`. What it lacks is the
ability to **ask a question across a cluster of functions** and get only the
matching slice back.

Two orthogonal axes:

### P1.1 `--select` — project out ONE kind of fact

Today digest emits everything and caps it. Instead let the caller name what
they want, so a 40-function region returns 15 relevant lines rather than 900:

```
--select fields          struct offsets touched (r/w/size/count)
--select vcalls          indirect calls, as vt+NN, resolved where possible
--select globals         absolute/rip-relative data refs
--select strings
--select imm             compared/stored immediates (how enums get identified)
--select branches        predicates only
--select calls
```
Composable: `--select fields,vcalls`.

### P1.2 `--where` — a predicate over functions, to FIND the cluster

The half that does not exist at all. Select which functions to digest by
*trait*, not by address:

```
--where touches:0x4330            reads or writes that offset
--where writes:0x30 --size 4
--where vcall:+0x58               dispatches through that vtable slot
--where calls:0x4C1160            calls this function
--where string:~session           references a matching string
--where imm:0x25                  contains this immediate  (the 37-component loops!)
--where global:0x2C3CED8
--where size:>2000                big functions
--where indirect:>10              dispatch-heavy
```
Combinable with `AND` semantics, negatable with `!`.

**Why this matters concretely.** The send/receive machinery is exactly
"every function that loops 0x25 times over `[x+0x57238]`". Today that took a
byte search plus reading eight functions by hand. With this it is:

```
rm.bat digest --where imm:0x25 --where touches:0x57238 --select vcalls,fields
```

`--where` without addresses = scan all analyzed functions (a few seconds, the
whole-image index already exists for `reach`).

### P1.3 `--group-by`

Cross-function patterns are invisible when output is per-function. Add
`--group-by field|vslot|callee` to invert:

```
+0x30    written by 3 fns (bts x2, mov x1), read by 1 (sub_1804C1160, -> branch)
+0x34    written by 2, read by 1
vt+0x58  dispatched from 2 sites; targets: 0x51CC50, 0x51EE20, 0x51D1A0 ...
```
That single view is what "who produces / who consumes this" really wants, and
it is how you spot that `+0x30` is a mask rather than a scalar.

### P1.4 `--diff`

`digest --where ... --diff <other.dll>` to answer "what does CE do differently
from Reach here" without me eyeballing two dumps. `diffreach` already proves the
two-image plumbing works.

---

## P2 — Ergonomics that cost real minutes

- **P2.1 A profile/config file.** I wrote `rm.bat` before I could work at all,
  because the DLL path needs quoting. Support `.reverseme` in cwd:
  `dll=E:\...\HaloSimulation_tag_release.dll` + `base=0x180000000`, so every
  command is `rm guards 0x51C310`.
- **P2.2 `bytesearch` caps at 500 with no filter.** Add `--section .text`,
  `--in-functions`, `--count-only`, and honest "N more suppressed".
- **P2.3 Displacement collisions.** `fieldwrite 0x30` = 1654 hits. Add
  `--base-type <vtable-rva>` to keep only accesses whose base register provably
  holds that object, reusing the vtable resolution digest is gaining.

---

## P3 — Speculative, only if P0–P2 land

- **`watchfield <off>`** — emit a ready-made ForgeMP logging snippet for a set
  of offsets. The static→runtime handoff is currently all manual, and every
  conclusion this session ended with "now measure it".
- **`whyskipped <fn> <state.json>`** — given a dump of live field values,
  evaluate `guards`' predicates and print which one bails. Turns the gate
  inventory into a direct verdict.

---

## Ordering and rationale

1. **P0.1, P0.2** — a verb that lies must be fixed before anything is built on
   it. P0.1 is the same class of bug as the `func` branch-dropping issue that
   made me read a mode mapping backwards.
2. **P1.2 `--where`, then P1.1 `--select`** — `--where` is the bigger unlock
   (finding the cluster), `--select` makes its output usable.
3. **P1.3 `--group-by`** — cheap once the above exist, high payoff.
4. **P2.1** — trivial, saves friction on literally every command.
5. Rest as needed.

## Non-goals

- Do not turn `digest` into `fieldread`. Point lookups over the full binary
  already have good verbs; digest's job is *breadth* and *clustering*.
- Do not add heuristics that guess. Every new output must be able to say
  `unresolved` and mean it.

---

## STATUS — 2026-08-04 (implemented and verified against HaloSimulation_tag_release.dll)

- **P0.1 fieldwrite RMW — DONE.** Matches any memory-destination write (not just `mov`),
  and additionally traces register-mediated `load / modify / store` triples, printing the
  modifying instruction. `fieldwrite 0x57368` now reports the `btr` that identifies the
  field as a bitmask; `fieldwrite 0x30 --in 0x51C6C0` reports the `bts` at 0x51C862.
  A related lie was found and fixed while verifying: `fieldio` classified `test [mem],reg`
  as `rw` ("rewrites the field in place"), which is false — `test` writes only flags.
- **P0.2 .pdata attribution — DONE** in `fieldwrite`, `fieldread`/`fieldio` and `ripxref`,
  via one shared resolver (`OwnerResolve.h`) that always reports WHICH method answered
  (`analyzer` / `via .pdata` / `via --in/--range` / `nearest preceding start - UNVERIFIED`).
- **P1.1 `--select` / P1.3 `--group-by` — DONE** (were written but never compiled).
- **P1.2 `--where` — DONE.** Traits: touches/reads/writes, imm, calls, vcall, global,
  string, name, tag, size, indirect; AND across several, `!` negates, `--list`. ~1-2 s over
  14.7k functions. It scans analyzer functions UNION .pdata and prints its own coverage %:
  scanning only the analyzer list silently missed a caller that `ripxref` could see.
- **P2.1 profile — DONE** as `.reverseme/profile` (`.reverseme` is a directory).
- **P1.4 `--diff` — not done.** P2.2/P2.3 not done.

### Found by using it (5-agent swarm), fixed here
- `func` jump-table case counts were wrong BOTH ways: adjacent tables merged (12 entries
  reported as 24 cases) and a `cmp` on an unrelated register truncated a 12-entry table to
  "1 cases". Both fixed; an inferred count now says it is inferred, and runs of cases
  sharing a target collapse (`case 4..10 -> …`).
- **`guards` claimed exhaustiveness while blind.** It printed "if a condition you expected
  is NOT listed here, it is not present in this function" even when an unresolved computed
  jump meant whole blocks were never decoded. It now says so and names the jump.
- **Field search was displacement-keyed, not storage-keyed** — the single largest source of
  false negatives. `--rebased <K>` / `--also <disp>` search the same storage addressed
  through another base. This is what a prior wrong conclusion had rested on.
- `ripxref` could not see image-base-relative refs (`[reg + idx*8 + RVA]`), reporting a
  heavily-used table as "0 referencing site(s)". Now matched and labelled `base?`.
- `--out` reported "output -> file" after a FAILED command; it now reports the exit code
  and byte count, and flags an empty file explicitly.

### Round 2 — fixes driven by the second wave of agents
- **`--auto-alias`** (fieldwrite/fieldio): harvests every `lea rX,[rY+K]` in the image and
  searches the rebased displacements automatically. `--rebased K` only helped once you
  already knew K, and FINDING K was the expensive step; two agents lost an hour each to
  it. `--auto-alias` located `Membership_AddPlayer` (base `session+0x30`) unaided.
- **Index folding is now called out.** `add idx,0x52C; [base+idx*0xC]` IS `[base+0x3E10]`
  with displacement 0, so no displacement search can ever match it. When the requested
  displacement factors as stride*count, the tool says so and names the folded immediates.
- **`digest --where touches:` no longer counts rsp/rbp frame locals** as struct fields
  (they were ~35-50% of matches), and duplicate entries from analyzer-vs-.pdata extents
  are merged.
- **`ripxref` matches image-base-relative refs** (`[reg + idx*8 + RVA]`), labelled `base?`
  because the base register holding the image base is an assumption. It previously
  reported a heavily-used table as "0 referencing site(s)".
- **`--out` no longer reports success after a failure**; it prints the exit code and the
  byte count, and flags an empty file.
- **Jump tables, round 2:** the inferred-count walk is bounded by the next referenced
  table base in BOTH code paths (an unbounded walk turned a verified 10-entry table into
  24 cases); each note names the jmp it describes (one note was being attached to a
  different jump than the one it analysed); equal-target runs collapse to `case 4..10`;
  and a biased index (`dec eax` before the table load) is reported, because case labels
  are table INDICES and reading them as switched VALUES shifted a whole state machine.
- **An incomplete decode says so.** A listing that stops at an unresolved computed jump
  now prints how many bytes of the known extent it actually decoded.
- **`tag --note` no longer destroys another agent's note** — it APPENDS with attribution
  (`--replace-note` to overwrite deliberately), and renames/merges are reported. One
  agent's note was silently overwritten before this.

### Round 3 — found by an agent tasked with adversarially auditing the fixes
- **Two-level jump tables** (MSVC byte-index table + dword target table) were still wrong:
  the dword table's length was read as the case count, so a 67-case switch printed
  "16 cases" with every case number and mapping wrong. 10 of 32 sampled tables have this
  shape. Now detected and rendered through the byte table (`case 0..3 -> …`), with the
  byte table's RVA named. The single-level fixes were verified to still hold.
- **"count INFERRED - no bounds check" was printed unconditionally**, including where
  `cmp eax,0x2d / ja` sat three instructions above and the pretty output showed it. The
  bound is now matched against the whole index register CHAIN, not just the register that
  indexes the table.
- **`--where size:>N` under-selected silently.** Two causes: the analyzer's fragment
  extent was used instead of the coalesced .pdata extent, and `size:>4000` was parsed as
  HEX (16384). Count-like traits are now decimal unless written `0x…`, and the header
  echoes how every value was interpreted (`[size > 4000 = 0xFA0]`).
- **`--where --sites`** prints the instructions that satisfied the predicates. Matching at
  function granularity let a 19 KB function satisfy two predicates on unrelated
  instructions far apart, with nothing in the output to show it.
- **`find --note/--evidence/--text/--by`** — a correction had been recorded on one record
  while EIGHT others kept the wording it refuted. Tags could not find them; the error was
  in prose.

### Reported but NOT reproducible (recorded so it is not "fixed" twice)
`bytesearch` explicit byte patterns were reported broken ("0 hits for `48 8D 68 70`,
length always actual+2"). Retested both quoted and separate-arg forms: 25 hits, correct
4-byte pattern, first hit exactly at the address the reporter said it missed. No defect.

---
## Round 4 — "this cannot be determined statically; use a breakpoint" was a TOOL GAP

Fifteen agents used the tool over one day. Several investigations ended in a verdict of
"settle it with a live breakpoint". In every case below the binary held the answer and the
tool simply had no verb for the question. Four verbs/flags close them.

- **`whyreached <module> <rva>` — DONE.** (`PathAnalysis.h`, aliases `whyhere`,
  `reachedwhen`.) `guards` conditions a FUNCTION; the question that actually stalls people
  is per-INSTRUCTION: *`PeerTable_SetEntryState` is called with state 1 from six sites —
  which one fires?* Resolves the owner (analyzer index, else `.pdata`), rebuilds the CFG
  from raw bytes, and separates:
  - **MUST-hold** — the branch DOMINATES the address, so it is required on every path;
  - **MAY-hold** — the branch lies on SOME path only ("if control passes here it must go
    this way", but another path never evaluates it). Computed as: reachable-to-target,
    non-dominating, and exactly one successor can still reach the target. Never conflated
    with MUST, and branches whose BOTH edges still reach the target are counted separately
    as constraining nothing.
  Each predicate prints the compare + branch raw bytes and the required polarity, reusing
  `guards`' predicate builder verbatim so the two verbs can never disagree. An unresolved
  computed jump or a decode failure prints an explicit PATH SET INCOMPLETE banner: MUST
  then means "must, on every path we can see".
  Verified: `whyreached … 0x521BC1` (a state-1 call site) prints 7 dominating conditions,
  29 of 99 blocks able to reach it, and 45 conditionals that cannot.

- **`callsites <module> <fn> [--arg N=V]` — DONE.** (`PathAnalysis.h`, aliases `callswith`,
  `argsites`.) Requested by three agents; one hand-decompiled seven sites, another wrote
  ~60 lines of Python. Enumerates every direct call/tail-jmp from the SAME index `reach`
  uses, and traces each Win64 integer argument backwards (`rcx rdx r8 r9`, then
  `[rsp+0x20]`, `[rsp+0x28]`, … for 5+). Every argument lands in one of:
  `immediate` (a constant with its value — the only kind `--arg` matches),
  `global` / `field` / `stack` / `retval` (a real load: WHERE it came from is printed, its
  run-time value is not guessed), or `computed` / `unresolved` with the reason.
  `--arg N=V` filters AND always prints how many sites were UNDECIDABLE — a filtered list
  that hides its own blind spots is exactly the confidently-wrong answer this tool exists
  to avoid. `--unresolved-only` shows them.
  Verified: `callsites … 0x522500 --arg 3=1` → **6 match, 15 different constant, 0
  undecidable**, exactly the six sites that had been enumerated by hand.

- **`cases <module> <fn>` — DONE.** (`SwitchCases.h`, aliases `switch`, `arms`.) `func`
  renders switches but gives neither per-arm ADDRESS RANGES, nor per-arm CALLEES, nor a
  trustworthy arm→switched-value mapping; one agent wrote a Python slicer for all three.
  `cases` prints `case value → arm start..end → the calls that arm makes`, recovers the
  MSVC index bias (`lea eax,[v-LOW]` ⇒ table index 0 is case LOW) and, when it cannot,
  prints the column as a raw INDEX and says so. Two-level byte-index tables are followed.
  The table is read by **two independent readers** — `PeGeom::fileOffOf` (the CFG/dataxref
  path) and a transcription of `readstatic`'s byte-at-a-time section walk — and any
  disagreement is reported rather than averaged away.
  Verified: `cases … 0x4C7340` → table `+0x4CBF70`, **46 entries**, bias **+2** (so case
  value = wire type, matching the independently established "index = wire type − 2"),
  readers identical over all 184 bytes.

- **`--materialised` on `fieldwrite` / `fieldread` / `fieldio` — DONE.** (`FieldIo.h`.)
  `mov eax,0x30 ; mov [rdi+rax],rbx` writes `object+0x30` with the instruction's
  displacement **literally 0**, so no displacement-keyed search can ever match it — an
  agent hunting the player-datum allocator hit exactly this and confirmed `--auto-alias`
  does not help (it harvests `lea` bases, a different idiom). The flag detects
  `mov r32, imm32` where the immediate is a wanted displacement and follows that register
  forward (default 16 instructions, stopping at a redefinition or at a call that clobbers
  it) to a `[obj + reg]` operand with no literal displacement. Works whichever way the
  assembler encoded base/index. Hits are **INFERRED**: they are tagged `[materialised]`,
  printed with the `mov` that made the constant, and the counters report how many
  `mov reg,<disp>` sites were seen and how many had no memory use in window.
  Verified: `fieldio … 0x128 --materialised` → 25 inferred hits out of 43 constants,
  e.g. `mov r8d,0x128` at `+0x1CCAD1` feeding `mov r8,[rcx+r8]` at `+0x1CCADB`.

### Defects found while building Round 4
- **Jump-table recovery in `GuardAnalysis.h` REQUIRED a `cmp` range check**, and MSVC omits
  it whenever it can already prove the index is in range (`test eax,eax / je case0 ;
  dec eax ; jmp [tbl+eax*4]`). The dispatch was then unresolvable and the CFG was silently
  amputated: in `sub_1805220E0` that lost **7 of its call sites**, which `guards`,
  `whyreached` and `callsites` all reported as "reachable only through an unrecovered
  computed branch". Fixed: with no bound the table is PROBED and each entry validated
  (in-function, before the table's own bytes), stopping — never guessing — at the first
  entry that fails; a lone plausible entry is discarded as coincidence. This is what took
  `callsites --arg 3=1` from 5 sites + 7 undecidable to the correct 6 + 0.
- **An unbounded table absorbs its neighbour.** MSVC packs a function's tables back to
  back, so probing `+0x4CC028` walked into `+0x4CC058` and reported 24 entries where there
  are 12. `cases` now recognises every dispatch FIRST and uses every other table start in
  the function as a hard ceiling; a count not backed by a `cmp` is labelled UNVERIFIED and
  says what capped it. (`func` had this fixed in Round 2 for its own code path; the CFG
  path had not.)
- **`reach` disagreed with `guards`/`callsites` about who owns an address.** `reach` printed
  `in (no function)+0x0` for `+0x521BCC` while the other two — enumerating the SAME sites
  from the SAME index — correctly named `sub_180521950`. `reachpp::MakeSite` used only the
  analyzer's function list; it now falls back to `.pdata`, as every other verb already did.
