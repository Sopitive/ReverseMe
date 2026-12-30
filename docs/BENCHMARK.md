# ReverseMe vs IDA Pro vs Ghidra: agent benchmark

The same reverse-engineering tasks were run in all three tools, the way an agent does real work:
CLI calls, MCP calls and headless scripts, with output read and claims checked against the
disassembly. The owner wants ReverseMe to replace IDA and Ghidra, so this file is a roadmap. It
lists what ReverseMe must fix or add, and where it already wins. Nothing here favours ReverseMe.

- **Date:** 2026-10-09. ReverseMe @ `979f89a` (`func` defaults to the dc engine).
- **Tools:** ReverseMe (`build/reverseme`), IDA Pro 9.3 (ida-pro-mcp idalib server, plus idalib
  Python scripts), Ghidra 12.1.2 (`analyzeHeadless` with a hand-written Java script).
- **Binary:** `reach_tag_test.exe` (sha `cbdd8448a87a433b`). It was used with ReverseMe's store
  (11,534 game names), a **copy** of the existing `.i64` and a **copy** of the analysed Ghidra
  project. The secondary binary was `haloreach.dll`, analysed from scratch in IDA and Ghidra.
- **Targets** were picked **outside** the 342-function decompiler corpus where possible, so
  ReverseMe's tuning set doesn't flatter it.

## 1. Verdict

**ReverseMe is already the best tool for navigation and for whole-binary scans. It is not yet
safe as the only decompiler.** Every scan-type question (callers, callees, call paths, field
writers, global writers, byte patterns, switch tables, names) is answered in 0.2–5 s with one
command, with game names, and without writing a script. Its field-writer scan matched IDA's
scripted result exactly (79/79 sites). IDA and Ghidra needed a script for half of these
questions, and Ghidra pays about 4–5 s of JVM and project start-up on every call.

Three things stop ReverseMe from being the only tool:

1. **The dc decompiler emits wrong code in ways that look plausible.** In 6 hand-checked
   functions there were 4 semantic errors that IDA did not make:
   - pointer-walking loops over stack buffers lose their induction pointer (2 functions);
   - a float return value is read without ever being assigned;
   - a zero-extend is printed as a signed cast.
2. **Some answers are silently wrong.**
   - `--where calls:`/`global:` misparses any name that starts with a hex letter.
   - xref sites are reported one byte into the instruction and mis-decoded.
   - Some `_PROP` names are wrong, and the decompiled assert records prove it.
3. **It has no type or class model.** There are no struct or type editors, no RTTI class
   enumeration, no local-variable rename and no inline comments.

IDA is still the reference for reading code (types, `fabs`, `for` loops, `float*` params).
Ghidra gave the most useful output in two places: assert-record pointers named with their
strings, and read/write-typed xrefs. It is also by far the slowest per question.

## 2. Scoreboard

Legend: **y** = answered correctly · **p** = partial or needed a workaround · **n** = could not.
Time is wall clock per answer on a warm machine. "calls" is the number of tool invocations an
agent made. ReverseMe is CLI, IDA is MCP (idalib worker, one 13 s open per session) or an idalib
script (4–6 s open per run), and Ghidra is headless (about 4–5 s of JVM and project open per
run).

| # | Task | ReverseMe | IDA 9.3 | Ghidra 12.1 |
|---|---|---|---|---|
| 1 | assert string → function → decompile | **p**. `findstr` says 0 refs; the 2-hop answer needs `dataxref` + `xrefdata`, and the sites are off by one. 4 calls, 0.6 s each + `func` 10.8 s | **y**. 2× `xrefs_to` + `decompile`, instant | **y**. Best output (`&PTR_s_player_mapping_get_input_user…`). Needed a script; 3 runs × 4–10 s |
| 2 | decompile 5 shapes (+1) | **p**. Good names and call args, but 4 semantic bugs in 6 functions. 0.5 s, or **10–11 s** when the function calls the HaloScript family | **y**. Most correct and best typed. Misses some call args (no callee prototypes) | **y**. About IDA level; `void` returns; one run for all 6 (4.7 s) |
| 3 | callers / callees / call path | **y**. 0.5–0.6 s each, named, path with no script | **y/p**. Callers and callees via MCP; the path needed an idalib BFS script (8 s) | **p**. Script needed; 5 s per run |
| 4 | who writes field `+0x1CC` (whole binary) | **y**. 5 s, 79 sites, **identical to IDA** | **p**. MCP `insn_query` can't match displacements and caps at 2M instructions; a script took 36 s | **p**. Script, 18.5 s |
| 5 | xrefs to a global + its writers | **p**. R/W classified, but the reader inside a no-`.pdata` leaf is attributed to the wrong function | **y**. Right functions; no R/W kind | **y**. Best: READ/WRITE plus the right function |
| 6 | switch cases → arms | **y**. `cases` gives table, bias, bound, arms and a self-audit | **y** (in pseudocode) | **y** (in pseudocode) |
| 7 | RTTI class → vtable → methods | **p**. 5 calls and hand-computed MSVC RTTI offsets; no class list; no hierarchy | **y**. One `list_globals *http_post_stream*` | **y**. Labelled `c_http_post_stream::vftable`; script |
| 8 | rename + comment, propagation | **p**. Function names propagate at once; no locals, comments or types; provenance bugs | **y**. Function and local rename, comment shown in pseudocode | **p**. Rename propagates (write mode); a plate comment at a mid-function address isn't shown |
| 9 | bulk: "calls X and writes +Y", "refs strings ~ pat" | **p**. One command, 0.6 s, but the name parser bug gives 0 hits, and the index recall was 12/16 | **y**. 12-line script, 6.5 s, 16 hits | **p**. Script; the string pass was 8.8 s and complete (incl. data refs) |
| 10 | byte pattern + static data | **y**. 0.2 s, 7/7 | **y**. 7/7, instant | **y**. 7/7, 4.8 s |
| 11 | first contact: "explain this function" | **p**. `explain` (2.6 s, 1.7 KB) has no callers or strings; then `func` takes 10 s | **y**. One `analyze_function`: pseudocode, callers, callees, blocks | **p**. 2 runs, 10 s |
| 12 | haloreach.dll, cold | **y**. 1.4 s decompile, 3,354 names, no setup | **p**. 74 s auto-analysis, 32,802 fns, **no game names** | **p**. 258 s auto-analysis, no game names; its decompile is correct (unsigned, `= 0xffffffff`) |

Totals (y = 1, p = ½; IDA task 3 counted as p): ReverseMe **8.5/12**, IDA **10.5/12**, Ghidra **9/12**. Speed per answer
and the scripting cost are not in that score, and that is where ReverseMe leads by a wide
margin (§4).

## 3. Ranked issues for ReverseMe (most impactful first)

Each issue gives where it showed up, what IDA or Ghidra did better, a suggested fix, and effort
(S = hours, M = days, L = weeks).

### R1. dc drops pointer induction variables over stack buffers: wrong code (L–M)
- **Where:** Task 2.
  - `game_engine_spawn_influence_add_equipment_influence` (+0x4DB8D0): the loop calls
    `sub_1404D93C0(*(_DWORD *)v24, *(_DWORD *)&v24[4], v22, 0)` on **every** iteration.
    The asm walks a pointer through the buffer. IDA prints `sub_1404D93C0(*v10, v10[1], …)`
    and Ghidra prints `*puVar10, puVar10[1]`.
  - `c_http_post_stream::unit_test` (+0xBDE250): the 2×128-byte struct copy loop
    (`lea rdx,[rdx+0x80]` / `lea rax,[rax+0x80]`) prints as copying `v18` → `v25` twice at
    fixed offsets.
- **Better:** IDA and Ghidra keep the pointer as a variable.
- **Fix:** the "stack slot → variable" pass treats `lea reg,[rsp+K]` as a non-escaping slot
  even when that register is then incremented and loop-carried. Any `lea` of a stack address
  whose result reaches a φ, or an `add`/`lea` chain, must keep the whole frame region
  addressable, as a `_BYTE v[N]` plus a pointer variable. Add both functions to the corpus as
  `loops_ptr` regressions. The scorecard can't see this bug because the text metrics don't
  check dataflow.

### R2. `--where calls:<name>` / `global:<name>` misparse hex-prefixed names: silent wrong answers (S) — **FIXED** (§9)
- **Where:** Task 9.
  - `--where calls:datum_get` prints `[calls == 218 = 0xDA]` and returns 0 hits.
  - `cheat_drop_object` gives 0xC, `biped_leap` gives 0xB and `edit_x` gives 0xED.
  - `global:dword_145B8E298` gives 0xD and returns **3 unrelated functions**, a false
    positive.
  - Names that don't start with a–f work (`calls:player_reset` → 0x1A4C70).
- **Better:** not applicable, since IDA and Ghidra have no equivalent query. It is still the
  biggest trust problem in the tool's best feature.
- **Fix:** parse a trait value as a number only if the **whole** token is `0x…`, decimal, or a
  full hex VA. Otherwise resolve it as a name (including `dword_`/`sub_` auto names). Echo
  `name → rva` in the header line. Add a test: every `calls:<name>` where the name starts
  with a–f.

### R3. `--where` index recall: 12 of 16 true matches (M) — **FIXED** (§9)
- **Where:** Task 9, "calls datum_get (0x83E20) AND writes +0x1CC".
  - ReverseMe (by RVA) returned 12 functions. An idalib script returned 16.
  - The 4 missing are `0x768830`, `0x12E31E0` (12 KB and 44 KB functions), `0x139B0C0` and
    `0x139B4F0`.
  - `digest` on `0x139B0C0` itself shows `+0x1CC d w x2 [movss]` and the call to `datum_get`,
    and `fieldwrite 0x1CC` lists all 4. Only the index-backed `--where` misses them.
- **Better:** a brute-force script is slow but complete.
- **Fix:** build the `writes:` trait from the same per-instruction scan `fieldwrite` uses. Don't
  build it from digest's per-object model, which merges the base and drops the write. Look
  for a size or budget cap on large functions. Add a consistency test: for 20 random offsets,
  `--where writes:X` ⊇ the functions of `fieldwrite X`.

### R4. xref sites reported one byte into the instruction and mis-decoded (S) — **FIXED** (§9)
- **Where:** Tasks 1 and 9.
  - `xrefdata 0x161D228` prints `0x1401A4BDA … lea ecx, [rip + 0x1478648]`. The instruction is
    `48 8D 0D …` = `lea rcx` at **0x1401A4BD9**, which is what IDA and Ghidra report, and what
    ReverseMe's own `func --raw` shows.
  - `findstr` has the same offset: `0x1401D2BE3` vs the true `0x1401D2BE2`, and
    `0x140D7FE94` vs `0x140D7FE93`.
- **Fix:** the RIP-relative byte scan reports the ModRM position. Back up to the instruction
  start (REX/prefix) and decode from there, or take sites from the decoded instruction
  stream. Wrong addresses poison every follow-up (`--around`, `bp`, patches).

### R5. dc type and dataflow bugs that IDA doesn't have (M)
- **Where:** Tasks 2 and 12.
  - **Float return not captured.** In `biped_build_axes_from_desired_facing` (+0xE170D0),
    `v21 = sub_14009AC90(a4); if (!__isunordered(v22, 0.0) && v22 == 0.0)`: **v22 is never
    assigned**. The callee returns its float in xmm0. IDA (`*(float *)&v34 == 0.0`) and Ghidra
    (`fVar8 = (float)FUN_14009ac90(...)`) are right.
  - **Zero-extend shown as signed.** In haloreach `Player_SetUnit`, `(__int16)a1 * 0x490`
    comes from `movzx r8d, cx`. IDA prints `(unsigned __int16)a1`.
  - **`or r, -1` / known-zero not folded.** The output has `*(_DWORD *)(v7 + 0x1CC) =
    *(_DWORD *)(v7 + 0x1CC) | -1`, `v6 = v9 | -1` with **v9 uninitialised** (r8 after a call)
    and `<= (unsigned __int8)v5` where `v5 = 0`. IDA prints `= -1` and `!*(_BYTE *)…`.
  - **Float stack param typed `int`.** `unit_make_damage_dialogue`'s 5th arg (`movss xmm0,
    [rsp+0x100]`) is declared `int a5` but compared as `a5 > 0.0`. IDA says `float a5`.
  - **Bit tests.** `((char)(*(_DWORD *)(v2 + 4) >> 1) & 1) == 0` where IDA prints
    `(*(_DWORD *)(v7 + 4) & 2) == 0`.
- **Fix:**
  - model `call` as defining xmm0 when the callee summary says it returns a float;
  - track the zero/sign extension kind through narrowing;
  - add the peepholes `x | -1 → -1`, `x & 0 → 0`, and propagation of constants held in
    registers;
  - infer a stack param's type from `movss`/`comiss` uses;
  - fold shift-then-mask into a mask test.

### R6. Wrong `_PROP` names, presented like real names (M) — **FIXED** (§9; marking + audit)
- **Where:** Tasks 1 and 2.
  - `sub_1401D1F20` is shown as `datum_absolute_index_to_index_PROP`, and `sub_1401D1E80` as
    `player_mapping_get_input_user_PROP`. The assert records they guard read
    `player_mapping_get_input_user(player_index)==NONE` and
    `player_mapping_get_input_controller(player_index)==k_no_controller` (Ghidra shows these
    inline). So both names are wrong, shifted by one.
  - `sub_1400EE120(0x6A707421 /*'jpt!'*/, idx)` is `tag_get`, but it shows as
    `s_render_method_postprocess_definition::query_bitmap_reference_PROP`.
  - `sub_1400EB730` shows as `c_render_method::test_category_option_PROP`, and the random
    helpers have each other's names.
- **Better:** IDA shows `sub_`. A missing name is better than a wrong one.
- **Fix:**
  - mark `_PROP` (propagated) names as low confidence in all output, e.g. `?name` or a
    trailing `/*?*/`;
  - add `names … audit`, which cross-checks each name against the assert and format strings
    its callers pass;
  - consider dropping propagated names whose callers' assert text disagrees.

### R7. Strings reached through data records are invisible (M) — **index side FIXED** (§9; dc rendering is separate)
- **Where:** Tasks 1, 9 and 11.
  - `findstr "player_mapping"` lists every assert string with **0 code references**.
  - `findstr "\units\unit"` finds 7 code refs to `units.cpp`. Ghidra shows ~250 more refs,
    all from assert records (`{char *expr; char *file; int line}`) in `.rdata`, and those
    records are what the code `lea`s.
  - In `func`, these pointers print as `assert_handle_slim_constant_PROP(&unk_14161D228)`.
    IDA prints `off_14161D228`. Ghidra prints `&PTR_s_player_mapping_get_input_user_pl_14161d228`,
    which on its own made the function readable and exposed R6.
  - `explain` lists no strings for a function with 7 asserts.
- **Fix:**
  - (a) `findstr` should list data refs and follow one hop: record → code sites, marked
    `via record 0x161D228`;
  - (b) `func`/`explain`/`digest` should render a global that holds a pointer to a string as
    `&rec_14161D228 /* "player_mapping_get_input_user(player_index)==NONE" */`;
  - (c) `digest --where string:~` should match through one data hop.
  This is the fastest way to give names to unnamed engine functions.

### R8. dc costs 10 s per process when the function calls an expensive callee (M)
- **Where:** Tasks 1, 2 and 11.
  - `func` on a 49-byte wrapper (`unit_set_enterable_by_player`) takes **11.0 s**, and
    `sub_1401A4B40` (304 b) takes 10.8 s. Other functions take 0.5 s.
  - In one `script` process, the next two `func`s took **4 ms and 2 ms**. The cost is building
    callee summaries (the `0x3D1F20` HaloScript family), and it is thrown away when the
    process exits.
  - Agents run one CLI call per question, so they pay this every time.
- **Fix:** persist callee summaries in `.reverseme/cache/<sha>.dcsum`, keyed by tool build and
  invalidated like the index. Or precompute them for the whole binary in call-graph order
  (`Decompiler::summary` already exists for this, see FULL_DECOMP_PLAN.md). Until then, USAGE.md
  should tell agents to use `repl` for decompiles.

### R9. No RTTI class model (M) — **FIXED** (§9)
- **Where:** Task 7. Getting from `c_http_post_stream` to its vtable took:
  1. `findstr` for the type descriptor;
  2. `dataxref TD-0x10` (2.3 s);
  3. working out by hand that the COL is at the reference minus 0xC;
  4. `bytesearch 0x<COL VA>`;
  5. `vtable` (+8).

  `rtti` printed no base classes, and the vtable slots had no names. IDA did it in one
  `list_globals` (`??_7c_http_post_stream@@6B@`, `??_R4…`). Ghidra's analysis labels
  `c_http_post_stream::vftable`.
- **Fix:**
  - `rtti <module> --list [pat]` enumerates every COL → class, vtable, slot count and bases;
  - `rtti <module> <ClassName>` looks one class up by name;
  - `vtable`/`func` label slots `Class::vfN` when nothing better exists;
  - `--where class:X` matches functions in X's vtables.
  The index already has everything needed. 2,364 `.?AV` strings exist in this binary.

### R10. Function model: `.pdata` only (66,383 functions vs IDA's 98,038) (M) — **FIXED** (§9)
- **Where:** Task 5. `xrefdata`/`ripxref` attribute the read of `byte_14402B60C` at
  `0x1401D0BB0` to "(no .pdata function)" or "`sub_1401D0B60+0x50` (nearest preceding start,
  UNVERIFIED)". It is really an 8-byte getter `sub_1401D0BB0`: IDA and Ghidra both found it,
  and ReverseMe's own `func 0x1D0BB0` and `callers 0x1D0BB0` (16 callers) know it too.
  - `digest --where global:` misses it as well.
  - `callers`/`callees` print `0 b [not an indexed function start]` for these.
- **Fix:** add every direct `call` target (and tail-jmp target) to the function set at index
  time, with a size from linear decode to the first `ret`/`jmp`. Make all verbs use that one
  set.

### R11. No interactive model: locals, comments, types, structs (L)
- **Where:** Task 8.
  - `label`/`tag --name` propagate to `func`, `callers` and `explain` at once. That's good.
  - There is no local or parameter rename, no per-address comment shown in pseudocode, no
    prototype or type setting, and no struct definition that turns `*(_DWORD *)(v1 + 0x1CC)`
    into `unit->field`.
  - IDA did a function rename, a local rename and an address comment in 2 MCP calls, and all
    three showed up in the next `decompile`.
- **Provenance bugs found:**
  - `label` keeps the overwritten record's `confidence` and `evidence`. The new record says
    "imported from proj … `.proj`" and contains a Windows user path.
  - `tag --name` writes `"by":"proj"` instead of the real writer.
- **Fix:** see §6. Start with `tag --proto` (callee signature override fed to dc summaries),
  `local` renames keyed by (fn, ssa-var/stack offset), and `comment <addr>` rendered as a
  `//` line by dc.

### R12. Output volume on bulk verbs (S) — **FIXED** (§9)
- `callsites 0xEE120` (`tag_get`, 4,869 sites) printed **53,433 lines** (~600k tokens).
  - It traces all 4 argument registers even though the dc summary knows the arity is 2.
  - It repeats the same 2-line "why not a constant" text on every site.
  - Fix: `--histogram` (count by arg value, e.g. `'jpt!' ×312`), arity from the summary, and
    each reason printed once.
- `dataxref` adds a fuzzy "dispatchers within ±0x800" list (95 lines for a 2-reference
  answer), which buries the exact answer. Fix: print it only behind `--near`.

### R13. Stack frame flattened into byte arrays (M)
- `unit_make_damage_dialogue` prints `*(_BYTE *)&v25[24] = a4; *(_BYTE *)v25 = a3;
  *(_DWORD *)&v25[4] = a1;`.
- IDA has separate `v38`, `v8` and `v35`. The same happens in `sub_1401AE0A0` (`v21[…]`).
- Fix: split a stack region into scalars wherever accesses don't overlap. Use arrays only for
  ranges accessed with a variable index or by `memset`/`memcpy`.

### R14. `explain` is a weak first call (S) — **partly FIXED** (§9: callers, record strings)
- Task 11: `explain 0x1AE0A0` (2.6 s, 1.7 KB) gave callees and a TLS how-to. It had no
  callers (it has one: `main_game_reset_map`), no strings or assert text, and no pseudocode.
  IDA's `analyze_function` gave pseudocode (truncated at 120 lines), callers, callees, xrefs
  and block count in one call.
- Fix: in `explain`, add callers with names, assert and format strings (R7), the dc
  pseudocode head under the budget, and the global R/W list.

### R15. Smaller items (S each) — **partly FIXED** (§9)
- **`fieldio --in <fn>` still decodes the whole binary.** `--in unit_make_damage_dialogue`
  took 4.6 s for 1 site. It should decode only that function (~5 ms).
- **`digest` reports junk objects.** It lists `obj0 param1 [RCX] +0x0 & -> _alloca_probe` for
  all four params, and stack temporaries as objects (`RSP = call __security_check_cookie`).
  Drop `_alloca_probe`/`__chkstk` argument tracking and stack-relative "objects".
- **`readstatic` shows no 32-bit float view.** `00 00 00 40` should also read `float 2.0`.
  IDA's `get_global_value` doesn't do this either; Ghidra's does when the data is typed.
- **`vcalls` doesn't use a vtable stored in the same function.** It reports `call
  [rax+0x28]` in `c_http_post_stream::unit_test` as "dynamic — vtable not tracked", although
  `&c_http_post_stream::vftable` was stored to that stack object 40 instructions earlier, so
  slot 5 = `0xBDDBE0`. None of the three tools devirtualizes this, which makes it a possible
  differentiator. **FIXED** (§9, branch `vcalls`): `vcalls`, dc (`sub_140BDDBE0(&v24) /* c_http_post_stream::vf5 */`)
  and the call graph (`callers 0xBDDBE0` lists the site) all resolve it.
- **`name:~` is not a regex.** The error message explains this well, but agents write regexes
  by reflex. Accept `name:/re/`.
- **IDA side, for context:** `idapro.open_database` on a database already open in the MCP
  worker returns non-zero, and a script that doesn't check this silently sees 0 functions.

## 4. Where ReverseMe already wins

- **Zero setup, no scripts.** Every answer above was a one-line command.
  - IDA needed 4 idalib scripts (call path, field scan, bulk query, batch decompile; 7–20
    lines each). MCP alone could not answer the field or path questions.
  - Ghidra needed a 148-line `Bench.java` with 15 operations before it could answer anything.
  - An agent pays for writing and debugging those scripts in both time and tokens. The
    Ghidra wrapper also needed a debugging round, because its output is interleaved with
    INFO logging.
- **Latency per answer.** Navigation verbs take 0.2–0.7 s. Whole-binary scans take 5 s.
  - **Field writers:** ReverseMe 5 s, IDA script 36 s (+ open), Ghidra 18.5 s.
  - **Call path:** ReverseMe 0.6 s, IDA 8 s, Ghidra 5.7 s.
  - **Byte search:** ReverseMe 0.2 s, Ghidra 4.8 s.
  - Ghidra's floor is ~4–5 s per question (JVM + project open). IDA's MCP is instant after a
    13 s open, but each idalib script run reopens the DB (4–6 s).
- **Cold start on a new binary.** ReverseMe answered on `haloreach.dll` immediately. IDA
  auto-analysis took 74 s and Ghidra 258 s. (The original reach_tag_test Ghidra project took
  1,005 s, per `tools/ref_ghidra.sh`.)
- **Names.** ReverseMe has 11,534 game names on reach_tag_test and 3,354 on haloreach. The
  IDA `.i64` has 2,306 non-`sub_` names, all CRT/STL/RTTI (FLIRT); Ghidra has `FUN_`
  everywhere. On every task, ReverseMe output was the only one that read as game code
  (`player_reset`, `main_game_reset_map`, `Unit_NotifyVehicleChange`). See R6 for the caveat.
  The tools complement each other: ReverseMe has **no** CRT/STL names
  (`sub_14004A0B0` = `std::wstring::erase` in IDA).
- **Call arguments where IDA has no prototypes.** dc's callee summaries were more accurate
  than Hex-Rays on this database (checked against asm):
  - **HaloScript wrapper:** IDA prints `sub_1403D1F20()` and Ghidra `FUN_1403d1f20()`; dc
    prints `sub_1403D1F20(a1, a2, a3)`, the pass-through the asm does.
  - **Float args:** IDA drops the float argument of `sub_1400BD1F0` (`movss xmm0, 0.25`
    before the call); dc prints `sub_1400BD1F0(0.25)`.
  - **`tag_get`:** IDA prints `sub_1400EE120((void *)0x6A707421)`; dc prints
    `(0x6A707421, a2)`.
  - **sprintf:** for `sub_1400783D0(Buffer, "POST …%s…")` IDA drops the `%s` argument; dc
    passes `v27`.
- **Switch recovery as data.** `cases` printed the jump table, the bias (`case = idx + 1`),
  the bound, all 11 arms with ranges, and a two-reader self-check. IDA and Ghidra only show
  the switch inside pseudocode.
- **Bulk queries as one command.** `digest --where calls:X --where writes:Y` takes 0.6 s. The
  idea is right, and no competitor has a query language for it. R2 and R3 make it
  untrustworthy today.
- **Read/write classification and value follow-through** in `fieldwrite`/`fieldread`/
  `xrefdata`/`funcwrites` (`[rmw: arithmetic increase]`, "cmp … je → taken …"). IDA's MCP
  returns `type: data` only.
- **Honest failure modes.**
  - `name:~^(a|b)` explained that it is literal, not regex.
  - `callsites` says why a value is not a constant instead of guessing.
  - `findstr` and `ripxref` report their decode coverage.
  - The cost is verbosity (R12).
- **Parallel-safe.** The cache is read-only and memory-mapped, so many agents can query at
  once. IDA needed a **second copy** of the 536 MB `.i64`, because the MCP worker held the
  first (§3, R15), and idalib allows one process per DB.
- **Token economy on decompiles.** Function by function, dc output was 0.8–1.2× the size of
  Hex-Rays (`wc -c`, see §8). IDA MCP adds a JSON `refs` list and, by default, per-line
  `/*0x…*/` markers (turned off here). Ghidra adds `undefined`/`WARNING` noise.

## 5. Agent preferences: which tool for which job, tomorrow

| Job | Pick | Why |
|---|---|---|
| Orient in a Halo binary ("where is X, who calls it, how do we get here") | **ReverseMe** | Names, 0.5 s answers, `callpath`/`calltree`, no setup |
| Whole-binary scans (field writers, global writers, byte patterns, string users) | **ReverseMe**, then check odd results against raw `fieldwrite`/`xrefdata` | 5 s vs a 36 s script; until R2/R3 are fixed, don't trust `--where` zeros |
| Reading or reasoning about a function's **exact semantics** (loops over buffers, float math, signedness) | **IDA** (`decompile` via MCP), with ReverseMe for names | R1/R5: dc can be confidently wrong; Hex-Rays wasn't in these samples |
| Functions full of asserts or `.rdata` records | **Ghidra** (or IDA + following `off_` by hand) | String-labelled pointers until R7 lands |
| Who writes a global, with R/W kind | **Ghidra** if open; else ReverseMe `xrefdata` and check the containing function with `entry` | R10 attribution bug |
| Switch tables | **ReverseMe** `cases` | Exact table data plus audit |
| C++ classes, RTTI, vtables | **IDA** | One query; ReverseMe needs 5 and RTTI knowledge (R9) |
| Annotating as I go (rename locals, comments, types) | **IDA** | ReverseMe only names functions (R11) |
| Argument values at call sites | **ReverseMe** `callsites --arg N=V` (filtered) | Unique, but unfiltered output is huge (R12) |
| A brand-new DLL / build | **ReverseMe** first, IDA analysis in the background | 0 s vs 74 s (IDA) / 258 s (Ghidra) to the first answer |
| Many agents at once | **ReverseMe** | Read-only mmap cache; IDA wants one process per DB |

In practice: ReverseMe for search and navigation, IDA MCP open beside it for reading the code
that matters. Ghidra only when its labelled data views are worth 5 s per question.

## 6. Missing features needed to fully replace IDA/Ghidra

In priority order:

1. **Correctness harness for dc beyond text metrics.** The scorecard (91.3) is text
   similarity, and it can't see R1/R5. Add semantic checks:
   - emulate the lifted IR against `tools/emu.py` traces on random inputs, for leaf
     functions;
   - or diff the dataflow facts (which memory each call reads) against Hex-Rays ctree on the
     corpus.
2. **Type system.**
   - A struct/type DB (create, edit, apply to a register or param), shown in dc output as
     `p->name`.
   - Import tag layouts from `tagdefs` as structs: unique and high value for Halo.
   - Pointer typing (`float *` params from use, as IDA does).
3. **Interactive annotations rendered by dc.** Local and param rename, per-address comments,
   function prototypes and return types (fed into callee summaries), and enum constants
   (`'jpt!'` → `TAG_GROUP_DAMAGE_EFFECT`).
4. **RTTI and class view** (R9), plus vtable-slot naming and devirtualising locally known
   vtables (R15). **Done** (§9): class model, `Class::vfN` slot names, indirect call-graph edges,
   dc devirtualisation.
5. **Full function set** (R10): call-target and tail-call discovery beyond `.pdata`, and one
   function model shared by every verb.
6. **Data typing.** Define and label data, so assert records, string-pointer tables and float
   constants print typed in `func`, `readstatic` and `findstr` (R7, R15).
7. **Persistent analysis.** Persisted dc summaries (R8). Optionally a precomputed whole-binary
   decompile cache for `dgrep`; that takes 139 s today.
8. **Library identification.** FLIRT-like signatures for CRT/STL. IDA names 2,306 of these
   that ReverseMe shows as `sub_`. `names import --from ida` can carry them over today, so
   this is S if you accept a one-time IDA dependency. **Done** (§9): `sigs` (docs/SIGS.md).
9. **Cross-tool parity checks built in.** `compare` already shows IDA and Ghidra side by side
   from cache. Extend it to xrefs (`compare --xrefs <addr>`), so an agent can spot R4/R10-style
   disagreements without a second tool.
10. **Not tested here (live verbs).** attach, bp, hook, callnow and crash were not exercised,
    because no live process was allowed. IDA's debugger was also not compared.

## 7. Decompiler samples in detail (Task 2 and 12)

Bytes and gotos are measured on the printed text. "Correct?" was settled by reading the
disassembly (`func --raw`) wherever the tools disagreed.

| Function (rva, size) | Shape | dc time | dc bytes / gotos | IDA bytes / gotos | Ghidra gotos | Who is right where they disagree |
|---|---|---|---|---|---|---|
| `unit_set_enterable_by_player` 0x697520, 49 b | tiny wrapper | **11.0 s** | 245 / 0 | 300 / 0 | 0 | **dc**: forwards rcx/rdx/r8 into `sub_1403D1F20`; IDA and Ghidra show no args |
| `unit_make_damage_dialogue` 0xE0FBA0, 1476 b | jump-table switch | 10.5 s | 7247 / 19 | 6318 / 15 | 6 | Mixed. **IDA** on `float a5` (dc says `int`). **dc** on the float arg of `sub_1400BD1F0` and the 2-arg `tag_get`. Same 11 cases. dc names wrong (R6) |
| `game_engine_spawn_influence_add_equipment_influence` 0x4DB8D0, 902 b | loops | 0.7 s | 4377 / 2 | 3729 / 0 | 0 | **IDA/Ghidra**: dc loses the array walk (R1) |
| `biped_build_axes_from_desired_facing` 0xE170D0, 798 b | float/SSE | 0.5 s | 3118 / 0 | 3396 / 0 | 0 | **IDA/Ghidra**: dc reads an unassigned float return (R5); dc prints `_mm_cvtpd2ps(_mm_andps(...))` where IDA prints `fabs` |
| `c_http_post_stream::unit_test` 0xBDE250, 829 b | vtable call + loops | 0.5 s | 4059 / 0 | 4432 / 0 | 0 | **IDA**: dc's struct-copy loop doesn't advance (R1). **dc**: the sprintf `%s` arg that IDA drops. vcall arity (2 vs 1) unresolved |
| `game_engine_compare_players` 0x206880, 720 b | branchy | 0.5 s | 3816 / 3 | 4013 / 2 | 2 | not inspected in depth |
| `sub_1401A4B40` 0x1A4B40, 304 b | assert chain | 10.8 s | 1115 / 0 | – / 0 | 0 | All equivalent; Ghidra's string labels are the only readable ones |
| haloreach `Player_SetUnit` 0x45814, 698 b | struct writes | 1.4 s | 103 lines | – | – | **IDA/Ghidra**: dc signed cast on `movzx`, `x \| -1`, uninitialised `v9` (R5) |

## 8. Reproducing

Scratch: `/tmp/claude-1000/bench/`. The originals were never opened for writing.
- The `.i64` was copied twice: `ida/` for the MCP worker and `ida2/` for idalib scripts.
- The Ghidra project was copied to `ghidra/` and opened `-readOnly`, except for the Task 8
  rename/comment runs.
- The annotation store was copied to `annot/`, and every ReverseMe command ran with
  `REVERSEME_ANNOT_DIR` pointing at it.

```sh
# ReverseMe (scratch store; never --dll)
export REVERSEME_ANNOT_DIR=/tmp/claude-1000/bench/annot REVERSEME_QUIET_NAMES=1
R=~/repos/reverseme/build/reverseme
$R findstr reach_tag_test.exe player_mapping          # T1: 0 code refs shown
$R dataxref reach_tag_test.exe 0x161D240              # T1: 2 .rdata records + fuzzy list
$R xrefdata reach_tag_test.exe 0x161D228              # T1: sites 0x1A4BDA/0x1AE249 (off by one, R4)
$R func reach_tag_test.exe 0x1A4B40                   # T1 decompile (10.8 s)
for r in 0x697520 0xE0FBA0 0x4DB8D0 0xE170D0 0xBDE250 0x206880; do $R func reach_tag_test.exe $r; done   # T2
$R func reach_tag_test.exe 0xBDE250 --raw             # T2 asm check (R1)
$R callers reach_tag_test.exe player_reset; $R callees reach_tag_test.exe player_reset
$R callpath reach_tag_test.exe main_loop_body_main_part player_reset                 # T3
$R fieldwrite reach_tag_test.exe 0x1CC                # T4: 79 sites
$R fieldio reach_tag_test.exe 0x1CC --in unit_make_damage_dialogue
$R xrefdata reach_tag_test.exe 0x402B60C; $R ripxref reach_tag_test.exe 0x402B60C   # T5
$R cases reach_tag_test.exe unit_make_damage_dialogue                               # T6
$R findstr reach_tag_test.exe c_http_post_stream; $R dataxref reach_tag_test.exe 0x21E16B8
$R bytesearch reach_tag_test.exe 0x141BDB290; $R rtti reach_tag_test.exe 0x141982848
$R vtable reach_tag_test.exe 0x1982848                # T7
$R label reach_tag_test.exe 0x1D1F20 player_mapping_get_input_user
$R tag reach_tag_test.exe 0x1D1E80 bench --name player_mapping_get_input_controller --note "…"   # T8
$R digest reach_tag_test.exe --where calls:datum_get --where writes:0x1CC --list    # T9: 0 (R2)
$R digest reach_tag_test.exe --where calls:0x83E20 --where writes:0x1CC --list      # T9: 12 (R3)
$R findstr reach_tag_test.exe "\\units\\unit"         # T9 strings
$R bytesearch reach_tag_test.exe "41 83 BE CC 01 00 00 FF"; $R readstatic reach_tag_test.exe+0x158C508 16   # T10
$R explain reach_tag_test.exe 0x1AE0A0 --budget 3000  # T11
$R func haloreach.dll Player_SetUnit                  # T12
printf 'module reach_tag_test.exe\nfunc 0x697520\nfunc 0x1A4B40\n' | $R script -   # R8: 2nd func 4 ms
$R callsites reach_tag_test.exe 0xEE120 | wc -l       # R12: 53,433 lines
```

IDA, MCP (`mcp__plugin_ida-pro-mcp_idalib__*`):
- `idb_open(/tmp/claude-1000/bench/ida/reach_tag_test.exe.i64, run_auto_analysis=false)`
- then `xrefs_to`, `decompile(include_addresses=false)`, `disasm`, `callees`,
  `list_globals(filter="*http_post_stream*")`, `insn_query(op_any=0x1cc)` (fails, see T4),
  `find_bytes`, `get_global_value`, `rename`, `set_comments` and `analyze_function`.

IDA, idalib scripts: `~/.cache/reverseme/idavenv/bin/python run.py <snippet> args`. `run.py`
opens `ida2/…i64` and closes it without saving. The snippets are:

| Snippet | Lines | Answers |
|---|---|---|
| `path.py` | 20 | T3, BFS over code refs |
| `field.py` | 18 | T4, `o_displ` with `addr == off` |
| `bulk.py` | 12 | T9 |
| `decomp.py` | 7 | T2 |
| `count_names.py` | 7 | function and name counts |

`hr_analyze.py` opens `haloreach.dll` with auto-analysis (74.2 s, 32,802 functions).

Ghidra: `g.sh <op> args` wraps
`analyzeHeadless gproj ref_cbdd8448a87a433b_full -process reach_tag_test.exe -noanalysis
-readOnly -postScript Bench.java <op> …`. The ops are decomp, xrefs, callers, callees,
strings, disasm, rename, comment, bytes, read, fieldrefs, vtable, funcname, path and sym.
haloreach was imported with `analyzeHeadless hrproj hrproj -import haloreach.dll` (258 s,
default analyzers).

The scripts live in `/tmp/claude-1000/bench/{iscripts,gscripts}`, and the raw outputs are in
`/tmp/claude-1000/bench/out/`. These are scratch directories, not kept in the repo.

## 9. Fixed on branch `fixidx` (2026-10-09)

Measured on reach_tag_test.exe against the same IDA 9.3 database (copy), with the store copied to
a scratch directory. "Before" is the `main` build at `3d89a6d`. The regression checks for R2–R4 are
in `tests/index_regress.sh`.

| Issue | Status | Before | After | Evidence |
|---|---|---|---|---|
| R2 `--where calls:`/`global:` hex-prefix names | fixed | `calls:datum_get` → `0xDA`, 0 hits; `global:dword_145B8E298` → `0xD`, 3 unrelated fns | `[calls datum_get -> +0x83E20]`, 15 hits; `global:dword_145B8E298` → +0x5B8E298, 6,546 fns, **all 6,296 IDA functions included** (the other 250 are functions IDA never defined) | `ParseHex64` is strict (whole token); `calls:`/`global:` values are numbers only with `0x`, else names first; ripxref/dataxref/addr/`fieldio --in`/nbridge verbs resolve names before hex, and `name+0x10` no longer reads as `0x10` |
| R3 `--where` recall | fixed | 12 of IDA's 16 | 15 of 16; the 16th (`0x12E31E0`) writes `[rsp+0x1CC]`, a stack local the IDA script counted | digest treated rbp as a frame base everywhere; it now asks UNWIND_INFO like `fieldwrite`. `writes:X` ⊇ `fieldwrite X` (frame locals excluded) on 20 offsets; the only leftovers are `fieldwrite` desync decodes (`add byte ptr [rcx+0x4c], ch`). `digest --verify`: 0 trait differences on 102,290 functions |
| R4 xref sites off by one | fixed | 41 of 263 sampled sites exact (222 reported 1 byte in, e.g. `lea ecx`) | **263 / 263** exact vs IDA `DataRefsFrom`, 0 extra, 0 missing (150 random data targets) | RIP candidates are re-anchored on a linear decode of the containing function (`0x1401A4BD9 lea rcx`, `0x140D7FE93`) |
| R6 wrong `_PROP` names | fixed (marked, audited) | guesses printed like facts | 1,202 `*_PROP` / `confidence=low` names render as `name?` in every verb incl. dc output; `names list --guesses/--no-guesses`; `names audit` reports 23 conflicts incl. `0x1D1F20 -> player_mapping_get_input_user` and `0x1D1E80 -> player_mapping_get_input_controller` (4/4 sites each) | provider rule, the store is untouched. `0xEE120`/`0xEB730` are `_PROP` and so marked; audit also flags `0xEB730` (23/26 sites say `structure_bsp_get_instanced_geometry_instance`) |
| R6/R11 provenance bugs | fixed | `label` kept the old record's confidence/evidence (with an import path); `tag --name` kept `by:"proj"` | `label`: `by=label`, `confidence=high`, `hand label; replaced '<old>' (by proj)`; `tag --name`: `by=user`, `renamed from '<old>' (by proj)` | |
| R7 strings via records (index side) | fixed | `findstr player_mapping`: 0 code refs; `explain 0x1AE0A0`: no strings | 90 indirect sites (`<~ … via record`), `\units\unit`: 434 indirect sites, **434/434 confirmed by IDA drefs**; `digest --where string:~player_mapping_get_input_user` finds 4 fns; `explain` lists 8 `[rec]` strings | one/two hops (string ← record ← code, record ← table ← code) |
| R9 class model | fixed | 5 calls + hand RTTI offsets | `classes` (2,383 classes, 2,349 vtables, 0.2 s), `class c_http_post_stream` (bases, derived, every subobject vtable, slot → fn with inherited/override/new, `Class::vfN` hints); all 1,295 IDA `??_7` vftables are among ours | |
| R10 function model | fixed | 66,084 fns (.pdata); precision 0.9997 / recall **0.674** vs IDA starts | **102,288** fns; recall **0.9993**, precision 0.958 vs IDA starts. Of the 4,316 starts IDA lacks: ~3,950 are code IDA left unowned, ~267 IDA typed as data (samples are real code, e.g. `0x47A60 mov qword ptr [rcx],0; mov rax,rcx; ret`), 87 are IDA's far tail chunks, and **11 (0.01%) split an IDA function body** (e.g. a thunk's `jmp short $+2; jmp rax` tail at `0x11E6015`). haloreach.dll vs IDA auto-analysis: 24,547 → 33,568 fns, recall 0.748 → 0.998, precision 0.975 | call/tail-jmp/lea/data-pointer/export candidates + gap sweep, each validated by recursive descent; jump tables between functions skipped; disk-cached (0.8 s first run). `xrefdata 0x402B60C` now attributes the read to `sub_1401D0BB0` |
| R12 output volume | fixed | `callsites 0xEE120`: 53,433 lines; `dataxref 0x161D240`: 95 fuzzy lines | 256 lines (2 args from the callee's arity, 40 sites, each reason once; `--histogram`: per-value counts with FourCC); `dataxref`: 3 exact loader sites (`--near` for the old list); caps with footers on ripxref/xref/callers/callees/fieldwrite/fieldio | |
| R14 `explain` | partly | no callers for 0x1AE0A0 | `CALLED BY (1) main_game_reset_map` (from the call-graph index) and `[rec]` assert strings | pseudocode head not added |
| R15 smaller | partly | `fieldio --in`: 3.7 s; no float view; `name:~` literal only | 0.46 s; `readstatic` prints `floats: +0x00 2 +0x04 300`; `name:/re/`, `string:/re/` | `digest` junk objects not done (`vcalls`: next row) |
| R15 `vcalls` local devirtualisation (branch `vcalls`) | fixed | `call [rax+0x28]` in 0xBDE250: "dynamic — vtable not tracked" | `vtable c_http_post_stream::vf5 -> sub_140BDDBE0 [vtable stored in this function]` | a must-dataflow over the function's blocks (registers, frame and object cells) shared with the index |
| §6.4 indirect call-graph edges (branch `vcalls`) | fixed | `callers`/`xref`/`callpath` held direct edges only | reach_tag_test: 43,874 indirect edges (26,614 vtable slot, 31 exact vcall, 1,099 this-typed candidate, 11,384 fn-ptr table, 4,746 address-taken); haloreach.dll (6 RTTI vtables): 13,707 (24 exact vcall, 11,155 table, 2,499 address-taken). vs IDA (random samples): vtable slots 60/60, exact vcalls 31/31 (all 31; vftable assignment checked in Hex-Rays text), candidates 30/30 slot targets, table edges 40/40, address-taken 40/40 xrefs (3 targets are `loc_` in IDA, not functions) | `--direct` = old output; index extract version 5 |
| §6.4 dc devirtualisation (branch `vcalls`) | fixed | `(*(void (__fastcall **)(__int64, __int64))(v24 + 0x28))((__int64)&v24, v4)` (arity 2, IDA 1) | `sub_140BDDBE0(&v24) /* c_http_post_stream::vf5 */` (arity 1, from the callee summary); 12 sites in haloreach.dll, 0 in the 342-fn corpus; every dc devirt site's target = IDA's vtable qword and the IDA pseudocode's vftable assignment | gates unchanged: 92.4, 335/0/7, 17/17; new devirt set 13/13 |

**Branch `libsig` (2026-10-09): §6 item 8, library identification.** `reverseme sigs`
(docs/SIGS.md) builds FLIRT-like signatures from COFF `.lib` archives (relocations
wildcarded, imports/constants/callees checked) or from a named build, and names matches as
`by=sig:<set>` below every other source. reach_tag_test.exe with the MSVC 14.29 sets:
**65 named, 65/65 correct by hand** (55 equal IDA's FLIRT name; IDA's own FLIRT set is mostly
noise: 1,885 FUNC_LIB, only 152 credible, 2 of those provably wrong); recall 54/152 credible
IDA names (35.5%), limited by toolset skew (targets link the 14.16 CRT; 14.41 → 32, 14.44 → 22).
haloreach.dll: 49 named, 31/32 identical to existing project names (+1 alias), **17 new**;
OpenSSL/FMOD/Havok stay unnamed (no libraries on disk).
**2026-10-14 (`msvc16`): the 14.16 toolset is installed** and its sets (`msvc14.16-*`, docs/SIGS.md) double the
recall: reach_tag_test.exe 99/152 credible IDA names (65.1%, was 48/152 for the 14.29 sets alone), no wrong
name; haloreach.dll 65 named by the 14.16 sets alone (18 new, 0 wrong), 63 with every set loaded.

Not done here: R1/R5/R8/R13 (dc engine, another agent), R7(b) dc rendering of record pointers,
R11 local renames / comments / types (a larger feature), `--where class:X`.

### R10 leftovers (branch `stubfix`, 2026-10-10)

Same method (our starts vs IDA 9.3 starts on a copy of the `.i64`; IDA chunks from `idautils.Chunks`).
The discovery cache version is 8 and the index extract version 5, so old caches rebuild.

| Item | Before | After | How |
|---|---|---|---|
| The 4 functions R3 listed (`0x768830`, `0x12E31E0`, `0x139B0C0`, `0x139B4F0`) | present since `fixidx` | present, extents equal IDA's (12,397 / 44,400 / 1,070 / 947 b) | nothing to fix: they were `--where` misses, not function-model misses |
| One IDA body split in two | 11 | **1** | code reached only by a jump to the exact end of one function is a continuation of it (`jmp short $+2; jmp rax` at `0x11E6015` etc.). The one left, `0xBDE970`, is a shared tail two functions jump to |
| IDA far tail chunks listed as functions | 87 | 66 | out-of-line blocks reached only by one function's `jcc`, and SEH `__except` filter/handler funclets named by a `__C_specific_handler` scope table, are chunks of that function. The 66 left are `jmp` (tail-call) targets: 13 IDA lists under several parents (shared), 53 have one referrer and are kept functions on purpose (a tail call, often with their own `.pdata`) |
| Shared model | | `Report.chunks`, `FunctionChunks()`; `FindContainingFunction` maps a chunk to its owner (cached sorted index); dc's `Image` takes the same chunks as fragments of the owner | every verb and dc see one function set |
| Recall / precision vs IDA starts | 0.9993 / 0.9578 (102,288 fns) | 0.9993 / **0.9582** (102,251 fns) | |
| haloreach.dll | 33,568 fns | 33,550 (18 chunks attached) | |

Discovery's descent now follows rva32 jump tables (any image-base register, bounded tables kept
when an arm lies past the descent limit, an arm that decodes into a neighbour no longer rejects the
function), and pieces never cut another function: a jcc target inside another function's body is
dropped instead of splitting it (this had cut `sub_1807E3BD0` from 98 to 30 bytes). Against main
the function lists differ only by the attached pieces plus `sub_1401B7B00` (129 -> 114 b, an arm at
`0x1B7B76` that something else references stays a start; IDA has neither).

Not done: two jump tables sharing case bodies (`0xFEF170`, 15 gotos, unchanged) and
`0x8E0320` (2 gotos) stay as in DECOMPILER.md Known gaps.
