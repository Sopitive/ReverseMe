# ReverseMe GUI (`reverseme-gui`)

The GUI uses the `reverseme` CLI for native analysis and managed method signatures.
It also reads source files, JVM classes, JARs and Python cache headers locally.
Open those files with **Ctrl+O** or drag them into the window to browse the
[language outline](../LANGUAGE_SUPPORT.md#common-languages-in-the-desktop-gui).

Launch it with `reverseme gui [file]` (needs `reverseme-gui` next to `reverseme` or on PATH),
or run `reverseme-gui [file]` directly. You can also drop a .exe/.dll on the window.

## First minutes

1. Open a file (button, drag-and-drop, recent list, or "Open sample"). The first open builds
   the analysis index (progress bar); later opens are instant.
2. The **Start** page lists good places to begin: exports, the most-called unnamed helpers,
   notable strings, imported DLLs. For a Unity game (its `global-metadata.dat` is next to it) also
   **Load C# names**: classes, methods, fields and texts by name ([IL2CPP.md](IL2CPP.md)).
3. Press **Ctrl+Shift+F**, type in the function filter, use the arrow keys and press Enter. The centre shows readable C.
   Click any coloured name to jump to it; Alt+Left goes back.
4. Press **N** on a name to rename it. Names are saved through `reverseme names/tag`.

## Layout

The toolbar keeps navigation, **Functions**, **Context**, **Focus**, **Aa** and search close to the code.
On smaller windows, look under **Browse** for additional lists. Panels share space or float as the
window narrows or text grows. **F11** hides the panels and restores them on a second press.

**Move things around** as in Visual Studio: drag any tab (a function, a list, Functions, Context, Console, the hex
editor) and drop it on one of the targets that appear, to split a pane, stack it with other tabs, or let it float in a
window of its own. Right-click a tab for the same moves without dragging. Drag the borders to resize. **Open to the
side** (right-click a function in the list, or its name in the code) puts a second function next to the current one. The
arrangement is remembered for new modules and the next start; **View > Reset window layout** goes back to the standard
one. A panel you hide comes back where it was.

Info, Calls, Xrefs, Strings, Types and Notes are panels of their own: put Xrefs under the code, float Notes, hide what
you do not use. Right-click a panel's tab, or open the View menu, to pick which ones show. **Context** in the toolbar
shows or hides all of them.

**References**: every *Xrefs to* you ask for is a list of its own in the References panel and stays there while you follow its places, open
other functions or ask about something else. A click goes to a place (the ones you have been to are dimmed), F4 and Shift+F4 go to the
next and the previous one from anywhere, and the list can be narrowed to reads, writes, calls or pointers. The name above the list
goes back to the item itself. `XREF[n]` in the data listing and the Xrefs column of Strings and Imports open a list too.

**Find in a function** (Ctrl+F): every match is marked, Enter and Shift+Enter (or F3 and Shift+F3) go through them, and
the other view follows. Selected text is filled in. **Aa** matches case, **Word** finds `v1` but not `v10`. Folded blocks
are searched too, and open when a match is inside. In Split it searches the side you last clicked and says how many
matches the other side has.

**Split** keeps both sides where you put them. Click a C line and the assembly moves to its instructions, click an
instruction and the C moves to its line, each only when the place is not on screen already. Every function keeps its
place when you go away and come back, and Code, Assembly and Split open at the same place.

**Assembly scrolls on past the function.** The functions before and after it follow in address order, each under a line
with its name, as in Ghidra's listing. Bytes between two functions are one row that says whether they are padding. Click an
instruction in another function and the C, the graph and the side panels go to that function, while the assembly stays
where it is. **Back** returns. Selecting and copying work across functions; Ctrl+A and Ctrl+F stay within the current one.

Use **Ctrl+F** to find text in the function you are reading, **Ctrl+Shift+F** for the function list, even when hidden. **Ctrl+K** or **Ctrl+P** opens global search.
Start a query with `>` to show only commands. A function tab groups **Code**, **Assembly**, **Split**
and **Graph** beside the representation selector. Use **Inputs** to review assumptions and **Options**
for additional view and copy actions.

Open **Aa** to adjust text and contrast, or **View > Appearance** for themes and colours. **Ctrl+0** resets text size. **Ctrl+Shift+U** opens a
selectable text snapshot of the focused code or assembly. Press Escape to close the reader.
See the [design notes and screenshots](../GUI_RESEARCH.md) for examples.

The interface font is Noto Sans (bundled, `gui/assets/fonts`); code stays in a monospace font.

| Pane | Contents |
|---|---|
| Left | Function list (virtualised, 100k rows). Every row carries a thin colour bar at its left edge naming its library - the exact same colour as that library's legend swatch in the Libraries tab and its chip on the Start page (one shared mapping, `ui/sdk.rs::lib_color`); game code (not attributed to any SDK) draws no bar at all, so it reads as the code you're actually here for against a list full of library colour. Under the filter box, one row: **Filters** (a menu of chips: Named / Unnamed / Game code / Library / Has xrefs / Big, **Hide library code**, one chip per detected library with its colour dot (one library at a time), and **In a class / No class / Group by class**), **Sort**, and an arrow that flips the order. Every filter in effect shows as a chip under that row; click it to remove it. Sort by address, size, name, callers, or **Library**, which clusters the WHOLE list into collapsible sections (game code first, then libraries alphabetically, each with its colour swatch and function count; click a header to collapse/expand it - remembered for the session, not saved); Hide library code uses `sdk residual`; an unnamed library function with a pending proposal shows `EVP_CipherInit_ex (proposed)` in the muted accent colour (the text filter finds proposed names too); the class of a function is written at the right of its row. Ctrl+click / Shift+click select several functions, in either sort mode. |
| Centre | Tabs. A function tab has views **C code**, **Disassembly**, **Side by side** and **Graph** (control-flow graph with zoom, pan, minimap). Other tabs below. |
| Right | Six panels: Info (with the function's class and a collapsible **Methods of this class** list), Calls (callers/callees), Xrefs, Strings used, Types, Notes for the current function. |
| Bottom | Optional console (results and activity; the server log). |
| Status bar | Running jobs (with Cancel), the key hints for the current view, and where names are saved (real or scratch store). |

Tabs: Start, Strings, Imports, Exports, Classes (see below), Types, Segments, Names, Hex (with data
inspector), SQL console (examples, saved queries, history), Libraries (see below),
Inlines, Devirt, Templates, ETW, Driver, RPC, Resources, Hermes (only if the CLI has the verb),
Call graph, Bookmarks, Help.

## Hex editor

**File > Hex editor** opens any file, or the file of the module on screen, also when no module is open. It is a dockable
window, so it can sit beside the code. Click a byte and type: hex digits in the hex columns, characters in the text
column (**Tab** changes over). Typing replaces bytes; **Ins** switches to inserting. Changed bytes are red until saved.
Nothing is written before **Save** (Ctrl+S), which keeps the first version of the file as `<name>.bak` and asks when
another program has changed the file meanwhile. Undo and redo have no limit. Files up to 1 GB.

Go to takes a hex offset, or `+10` / `-10` from the caret. Find takes bytes (`48 8B ?? 05`, `??` = any) or text and goes
round at the end. The bottom line shows the bytes at the caret as numbers and, for a PE file, their section and RVA.

**Structure** lays a structure over the bytes at the caret: pick one of the module's types, or type C
(`struct Header { char magic[4]; u32 count; float scale[3]; };`; nested structures, arrays and unions work,
`#pragma pack(1)` packs, bit fields do not work). Its fields are outlined in the bytes and listed with offset, value and
type; click a field to find its bytes, or a byte to find its field.

## Classes

The **Classes** tab (View > Classes) is the class association layer of the CLI (`class`, `classes --members`;
[CLASSES.md](CLASSES.md)). It lists every class the program has (RTTI, found by its constructors, named `Class::method`,
or defined by you) with member and virtual counts and where it came from (chips: RTTI, Found by constructor, From names,
Yours, has constructor, has virtual). Select one to see:

* the header: bases (links), derived classes, vtable, size, and the buttons **Go to constructor** and **Go to
  destructor**. With several candidates a small chooser lists them best first; with none a message says how to set one.
* **Methods**: name, address, role, virtual slot, size and source/confidence; sortable and filterable by text and role.
  Virtual slots come in slot order with `override` / `new` marked; double-click opens the function. Right-click: assign to
  another class, remove from this class, copy address. Yours show in the accent colour.
* **Layout**: the fields the members touch by offset, with which functions read and write them.
* **Hierarchy**: bases above, every derived class below.

Beside code: a function tab shows `Class: c_foo (ctor, rtti/high)  [Change...] [Unassign]` under its name (or
`none known  [Assign to class...]`), and the Info panel has the same plus a collapsible list of the class's other methods.

**Assign to class...** (key **A**, the right-click menu of the function list, the function tab, the Info panel, Edit menu)
opens a dialog: type to search the existing classes or write a new name (then bases, vtable and size are asked), pick a
role (a virtual role takes a slot), optionally rename to `Class::method`, and read what will happen before Apply. Select
several functions with Ctrl+click / Shift+click first to assign them all in one go. It is written through `class assign`
(and `class define` for a new class); **Ctrl+Z** undoes it (the newest of renames and class changes), **Ctrl+Y** redoes it.
**Unassign** rejects an automatic guess for good. **Infer classes...** (in the Classes tab) runs `class infer` and lists
the proposals; Accept makes one your own decision, Reject says it is wrong, Store all saves the lot as automatic guesses.
Your choices always win over the inference.

## Libraries

The **Libraries** tab (View > Libraries, the Start page strip, right-click a library function > Show in the Libraries tab)
is the SDK layer of the CLI (`sdk detect | members | names`; [SDK.md](SDK.md)) as a work surface for naming the library
code a program carries (Havok, OpenSSL, zlib, libjpeg, FMOD, the MSVC CRT/STL ...).

* **Map and list.** The coloured bar is the address space by library; clicking a stripe selects that library and filters the
  function list to it. Below, one row per detected library: version (from `sdk detect`, else read out of the evidence), kind,
  functions, KB, **% named**, **% code** (its share of the program's code bytes) and the number of address stretches.
* **Member table** of the selected library: address, current name (real or `sub_`), **proposed name** (muted italic accent),
  tier chip, confidence, size, status (**named / proposed / unnamed / rejected**) and **Callers** (fan-in, same count the
  main function list sorts by). Sort by any column header; filter by text (name, address, class), by status (all / unnamed /
  proposed / named) and by `confidence >=`; the checkbox groups the table and relabels itself to whatever it is actually
  grouping by for the selected library, so it is never a lie: **Group by class** (class index from the Classes tab, else a
  real or proposed name's own prefix - `hkpWorld::step`, `EVP_...`) when either of those reaches a row; for a library with
  neither (most of OpenSSL/zlib/FMOD before names are proposed) it falls further, automatically, to **Group by object file**
  (the source file its `sdk members` evidence names) or, failing that, **Group by region** (a plain address-range bucket) -
  so every library gets some structure instead of one flat table. Double-click opens the function. Ctrl/Shift+click selects
  several.
* **Who calls this (low friction).** A member row carries its caller count as a visible, clickable badge in the Callers
  column (not just a right-click menu): click it, or right-click the row and pick **Show callers**, or open the row's
  evidence panel and click **Show callers (N)** -- any of the three opens the function and switches the right panel
  straight to **Calls**, in one action instead of open-then-switch-tab. Works the same on proposed and unnamed rows: those
  are exactly the ones worth investigating before you have a name for them.
* **Propose names** runs `sdk names <module> <library> --json` in the background (the status bar shows it with Cancel; nothing
  is written). **Reference build** is optional: a module that embeds the same library with names, passed to `sdk names`
  (`--ref` when the CLI has name transfer from reference builds, `--from` otherwise).
* **Evidence panel** (click a row): the proposed name, tier, confidence, the matched reference function (library and symbol),
  every line of why (reference tier, error-string table code, neighbour propagation ...), and why the function is in the
  library at all (membership confidence and its evidence, plus the source file when the evidence names one).
* **Accept / Reject / Edit** per row, **Accept selection**, **Reject selection**, **Restore** (takes a rejection back) and
  **Accept all >= confidence**. Accepting writes `tag <module> <rva> --name N --by sdk:<library> --confidence ... --evidence ...`
  as one background job and **one undo step per batch** (Ctrl+Z / Ctrl+Y or the Undo / Redo buttons; undo takes the names back
  with `untag --all`, so a function you had only annotated by hand loses that record too). The toolbar says which store receives
  the names (scratch or real). A function that already has a real name (yours, an export, an earlier batch) is **never
  overwritten**: its row is marked locked and the proposal struck through.
* **Function tab header.** For a library function the header line reads
  `// openssl 1.1.1c  crypto/evp/evp_enc.c  (proposed: EVP_CipherInit_ex, tier T3, conf 0.90)  [Accept] [Library]`; version and
  source file appear when the evidence has them.
* **Start page**: `8,662 library functions (1,204 named); 24,897 game code (3,100 named)` with the biggest libraries as links.

## Shared names (pool)

File > **Shared names (pool)...** (also in Ctrl+K) is the `pool` verb (docs/POOL.md) in a window:

* **Pool folder**: any folder; share it through git or a network drive. Empty = the project store's `.reverseme/pool`.
  The folder and your name are remembered.
* **Push** adds this module's named functions to the pool as code-hash keys (no code). *with tags and notes* shares
  those too; *with IR fingerprints* lets differently compiled builds match them (fingerprints contain the binary's
  strings and constants).
* **Find names** looks every function up and lists what the pool would name: **New**, **Named differently** (Apply
  keeps the existing name; worth a look) and **All**, with a filter. Click an address to go to the function.
  *also fuzzy matches* adds fingerprint matches as guesses (shown with `?`).
* **Apply** writes the new names (`by=pool:<source>`) and reloads the module. `reverseme pool <module> clear` removes
  them again.

## Call graph

Callers above, callees below (merged into one tree, to the depth you set with the Depth field -
`X` on a function, or the Calls panel's Call graph button, opens it). Each node is coloured by the
same library mapping as everywhere else in the GUI (`ui/sdk.rs::lib_color` - the function list's
row bar, the Libraries tab's swatches, the Start page's chips): a library function gets a thin
colour bar on its left edge; game code (not attributed to any SDK) draws no bar, the same
"absence of colour" convention the function list uses. An edge between two differently-coloured
nodes - library into game code, game code into a library, or one library into a different one -
is the boundary layer itself: it is drawn thicker and in a distinct colour (the same `lib` tone
the function tab's "library:" badge uses) with a small marker at its midpoint, and both of its end
nodes get their border tinted the same way, so a crossing reads at a glance without having to
trace every edge's colour individually - at any depth, in both directions. The node the graph is
centred on (what you were just looking at) keeps its usual selection fill and a thicker accent
border, plus a small triangle marker and a "you are here" label above it, so it stays obvious even
when that function is itself a library function and would otherwise share its colouring with
every other node from the same library. A legend above the graph lists only the libraries
actually present in the current view (never the whole module's library list), plus the boundary
and "current function" entries.

## Types and the struct editor

The **Types** table lists every type the analysis inferred and every struct, union, enum and typedef an import (or
you) put in the user type store; click one for its members. To change one:

* **Edit...** on an imported (user) type opens the editor: name, struct / union, size, and one row per field
  (offset, C type, name, array dimensions), or the name / value rows of an enum. Add, remove and sort rows.
* **Edit as user type...** on an inferred or RTTI type starts a user type from that layout (the `field_XX` names
  the analysis gave), ready to name.
* **New > struct / union / enum** starts an empty one.
* **Check** lays the draft out with the rest of the user types (`types import --dry-run`) and shows the counts and
  any notes (a field past the end, an assert that disagrees) without writing anything. **Save** writes it; open
  functions decompile again and print it wherever it is applied (`Y` applies a type to a variable or argument).
* Renaming a type also renames its uses in other types' fields and in typedefs. **Delete type** asks once.
* Ctrl+Z / Ctrl+Y undo and redo a save (the store is put back exactly as it was), in order with your other edits.

The editor reads the store fresh for each save (`types <module> user-header --json`), changes one record, and imports
the document back; keys it does not show (an import's original names, for example) are kept.

## Decompile view

Syntax colours; clickable functions, globals and address constants; hover tooltips (size,
callers, library, string preview); fold `{}` blocks with the gutter `-`/`+`; click a local to
highlight all its uses; **Set type** (Y, or right-click > Set type of ...) on a local, an argument, the function
name (its return) or a global writes `types <m> set-local | set-arg | set-ret | set-global` and decompiles again
(scalars and pointers need nothing first; a struct must be imported: `types import file.h`); the decompiler's grey notes (`// inlined:`, `/* devirt: ... */`) are
shown muted and can be hidden. Options: Types (`--types`), Collapse inlines, Devirt level.

### Comments

`;` comments the address at the caret: the instruction in the disassembly, or the first instruction of the C line
(its primary one in the line map). The comment shows as `; text` after the instruction and `// text` at the end of
the C line, in the accent colour; comments imported from IDA / Ghidra (`import`) show the same way in a quieter
colour, and yours win where both exist. Right-click > *Comment...* does the same; *Remove* in the dialog, or an
empty text, deletes yours; Ctrl+Z / Ctrl+Y undo and redo. They are stored per build by the CLI's `comment` verb
(`comments <module> [fn]` lists them), apart from the function's note (the Notes panel, the `;` key with no caret).

### Number formats

IDA's number keys work on the number under the pointer, in either view: **H** toggles hex / decimal, **_** shows it
signed (`-1`, not `0xFFFFFFFF`), **R** as characters (`'ABCD'`; not printable stays hex), **B** in binary. The
same key again (or right-click > *Number ... as > Default*) goes back to how the decompiler printed it. A format is
kept per instruction and value (CLI `numfmt`, listed by `numfmts`): it changes that instruction's operand and the
same value on the C lines the instruction maps to, and copying copies what you see. `-1`, `0xFFFFFFFF` and
`0xFFFFFFFFFFFFFFFF` count as one value. `func` text output from the CLI is not affected.

### Selecting text

The C view, the disassembly, the hex view, the tables and the side panels are real text:

| Gesture | Effect |
|---|---|
| click | place the caret (also highlights the instructions that line maps to) |
| drag | select across lines and tokens (a drag past the top or bottom edge scrolls on) |
| double-click | select the word - or, on a function / global / address, **follow it** |
| Alt+double-click | select the word even on a name |
| triple-click | select the line (drag on to select whole lines) |
| Shift+click, Shift+arrows | extend the selection |
| Ctrl+click | follow the name or address under the pointer (never starts a selection) |
| Ctrl+A | select the whole function text (or all bytes in the hex view) |
| arrows, Home / End, PgUp / PgDn | move the caret by character, line, line edge, page |
| Ctrl+Left / Ctrl+Right | by word; Ctrl+Home / Ctrl+End: start / end of the function |
| Esc | clear the selection (a second Esc goes back) |

A plain click never navigates, so dragging to select never jumps; navigation is Ctrl+click or
double-click on a name (N, the header and the context menu still rename). The selection is text
of the painted columns only: the gutter, line numbers, fold buttons and jump arrows are not
part of it. It survives scrolling (rows are virtualised, the selection is not), syntax colours
and the Notes toggle. Folded blocks copy as they look; **Copy including folded lines** takes the
hidden lines too.

### Copy and Copy special

Ctrl+C copies the selection as plain text and shows a toast (`Copied 24 bytes`). Right-click
in either view for **Copy** and **Copy special**; Edit > Copy special lists the same entries.
Ctrl+Shift+C opens a chooser with a live preview of exactly what would be copied; Ctrl+Alt+C
repeats the last special copy. Settings > "Ctrl+C in the disassembly / C code copies" picks the
default format (also settable from the chooser: *Use this for Ctrl+C*). With nothing selected a
special copy takes the whole function.

Disassembly (selected instructions; any row the selection touches counts):

| Entry | Result |
|---|---|
| Copy bytes (hex, spaced) | `48 89 5C 24 08` |
| Copy bytes (hex, compact) | `48895C2408` |
| Copy bytes as C array | `{0x48,0x89,0x5C,0x24,0x08}` |
| Copy bytes as Python bytes | `b"\x48\x89\x5c\x24\x08"` |
| Copy bytes as escaped C string | `"H\x89\x5c$\x08"` (a hex digit after an escape is escaped too) |
| Copy addresses | one per instruction: RVA, VA, module+rva, or file offset (looked up with `readstatic`) |
| Copy instructions only | `mov rax, qword ptr [rsp + 8]` per line, no addresses or bytes |
| Copy with addresses and bytes | `180001000  40 53  push rbx   ; comment` (bytes padded) |
| Copy as assembler text | `loc_` labels, branch targets written as labels or function names, no bytes |
| Copy byte pattern / signature | wildcarded bytes, three spellings: IDA / x64dbg `48 8B ?? ?? ?? ??`; braced `{ 48 8B ?? ?? }` (YARA, Ghidra, ImHex); C bytes + mask `"\x48\x8B\x00" "xx?"` |
| Copy as YARA rule skeleton | a `rule` with the pattern, module, range and fixed-byte count |

Patterns come in two strengths. *Displacements only* wildcards what changes between builds and
base addresses: base-relocated fields (`.reloc`), RIP-relative displacements and relative
call / jump targets. *Displacements + immediates* also wildcards every other displacement and
every immediate (frame offsets, constants). Bytes come from `reverseme func <m> <fn> --raw --json`
(encoding facts from capstone: disp / imm offsets, RIP-relative flag, relocated bytes), so
nothing is parsed out of text.

C code: Copy / Copy including folded lines / Copy as plain C (comments, notes and `/*@ip*/`
marks removed, strings kept) / Copy with line numbers (original numbers) / Copy function
signature / Copy function name / Copy function address (RVA, VA, module+rva) / Copy whole
function / Copy as Markdown code block / Copy the instructions behind the selection (the
listing of what the selected lines map to).

Tokens and addresses (right-click a name, number or string; right-click a disassembly row):
Copy RVA, VA, module+rva, file offset, name, demangled / compact name (template arguments
elided, namespaces cut to two components), string literal value (unescaped). Hex view:
select bytes by dragging (Shift+click extends); Copy bytes in every format above, as ASCII, or
the address. Tables: Copy cell, Copy row, Copy as table.

## Linked selection (C <-> disassembly)

Selecting in one view highlights what it maps to in the other and scrolls there when the target
is out of view. Side by side it happens in both panes at once; in a single pane press **Tab**
(or the *Show in disassembly / Show in decompile* button) to switch views at the mapped place.
The highlight (amber, strong = primary, faint = also feeds this) is separate from the text
selection. Hovering a line or instruction shows a faint preview in the other pane. The status
bar names the mapped range (`C line 21 -> 0x18000F242 (1 instruction)`). A click on a graph
block selects its instruction range in the disassembly and highlights the C lines. None of this
adds history entries: back / forward only record changes of function.

The map is `reverseme func <m> <fn> --linemap`: the decompiler records, while it prints, which
instructions each line was derived from (expression propagation merges instructions into the
statement that uses their value, loop tests get their compare and branch, `return` its `ret`
and the instruction that set rax, `switch` its jump-table dispatch, loops their back-edge
`jmp`, labels and `case` lines their block start). It is provenance, not debug information.
Accuracy, honestly:

* A **filled dot** in the gutter = the line is exactly one instruction. A **hollow ring** =
  merged (several instructions were folded into the line), synthesised (a copy the out-of-SSA
  pass inserted, or the signature) - the mapping is approximate and a click goes to the
  nearest of them.
* A folded instruction may feed several lines; the line it mainly belongs to is emphasised.
* Instructions that produce no value of their own (stack frame, register saves, stack-cookie
  checks, dead moves) are attached to the **nearest** line ("near"): the prologue to the
  signature, an epilogue to its `return`. On 200 functions of `haloreach.dll`: 100% of code
  lines name at least one instruction, 82.9% of instructions are named by a line, the other
  17.1% are placed by proximity (`reach_tag_test.exe`: 99.9% / 80.6%).
* Declarations and braces map to no instruction; `}` / `else` borrow the nearest statement.
* With `--types`, devirtualisation or inline collapsing the map is recorded for that exact text.
* A command line without `--linemap` still works: the views fall back to plain C and the old
  highlight (lines that call the same target).

## Several open modules

Open as many files as you work with (File > Open, Ctrl+O, the **+** after the module tabs, drag and drop, the recent list).
Each one gets a tab in the top bar, right after the menus: its name (`(PPC)` for an Xbox 360 .xex), a hover with its
path and function count, and a **×** to close it (middle-click closes too). A second file opens *next to* the first: the module on screen stays
usable and the bar shows `opening <file> (Ns)` until the new one is ready, then switches to it.

Switching is instant and keeps everything: each module keeps its open tabs, the selected function and view mode
(C / disassembly / side by side / graph), scroll positions, history, filters, tables and every decompile it already
loaded. Nothing is re-indexed or re-decompiled when you come back. Results that finish while a module is in the
background land in that module and are ready when you return. All modules share one warm backend process, which
keeps each binary cached by path, so its decompiles stay fast after a switch.

| Key | Action |
|---|---|
| Ctrl+Tab / Ctrl+Shift+Tab | Next / previous open module |
| Alt+1 ... Alt+9 | The first ... ninth module on the bar |
| Ctrl+O | Open another file (one already open just switches to it) |
| Ctrl+R | Reload the module on screen from the store (it keeps its place in the bar) |

**Compare** > *Switch to ...* lists the open modules with their keys. File > **Close this module** closes the one on
screen; its neighbour on the bar takes its place.

## Recompile (stable recompile and review)

View > Recompile (or *Recompile* on the Start page) answers: how much of this module recompiles to a **stable** function, and
which functions need a person. A function's recompile is stable when it is

- **byte-exact** with the original (relocated addresses aside),
- **registers only**: the same instructions, only the registers chosen differently (`reverseme bytecmp` `regs_only`),
- **behaves the same**: different instructions, but run beside the original on seeded inputs (`reverseme behavecmp`) it
  returns the same value, makes the same calls with the same arguments and writes the same memory, with at least half of
  the original's instructions run (less is *partial* and stays in review), or
- **verified by you**: you read it against the original and graded it *Verified*.

Everything else is in the **review queue**: different code, code that does not compile, functions still kept as the original
machine code (`emit --bytes`), or ones you flagged *Needs fix*. Compiling and loading is not enough to count. The headline
tile is the stable share of all decompiled functions (its hover gives the share of code bytes too); the bar under the tiles
breaks every function down by result, and its chips filter the list to one result.

**Run check** builds and compares the module for you: decompile every function, emit the C (`emit --target msvc`, or clang),
compile it (`reverseme msvcbuild` with MSVC, also under wine, with the tree's calibrated flags; or clang per source file),
compare each compiled function with the original (`reverseme bytecmp`), and run every function that is not byte-exact
against the original (`reverseme behavecmp`). No Python is needed. A progress panel shows the whole run (percent, time so far, time left) and each
step: functions decompiled out of the module's total, source files compiled out of all of them (and the build's
`round N: K files failed` when it drops functions MSVC rejects), elapsed time for emit and compare, what the step is doing now,
and *Show output* for the live log. **Cancel** stops the running step and every process it started. When it finishes, the
results load and the folder is remembered for the module. **Build settings** (next to Run check): the compiler (MSVC is the only
way to byte-exact against an MSVC original; clang always works), the cl to run (a wine wrapper such as `~/tools/msvc/cl.sh`,
found automatically), the toolset version (match the original's: 14.16 for Reach and Halo Wars), cl flags, parallel jobs, and where results go (default: the app's data folder,
`recompile/<module>`). It lists anything missing before you can run.

**Editing and building**: edit the recovered source in your own IDE: *Open project* (Visual Studio) or *Open folder* (any editor; `compile_commands.json`
is there for clangd). A function you change in `src/` is yours from then on: the next *Run check* keeps it (emit saves it to
`edits/<RVA>.c` and writes it in place of the decompiler's text; when the decompiler's output for it changes, emit marks it
stale). *Rebuild & check* compiles the source as it is now, compares it, and runs the behaviour check only for what changed
(no decompile, no emit: seconds instead of minutes). *Build DLL* compiles and links `build/rebuilt/<module>`;
*Show DLL in folder* when it is done.

**Auto-fix**: *Quick auto-fix* tries other ways to write the C of every function that is not byte-exact, the
likely wins first. A better version goes into `src/` as soon as it is found, once it is byte-exact, or closer and still
behaves the same, and the tiles and the list move with it. The version it replaced stays in `edits/`. A function you edit
while it runs is left as you wrote it. *Cancel* keeps what was found.

*Super quick: review queue only* skips everything that is already right. It takes the functions in the review queue, checks each
one again first, and searches it only until a version behaves the same as the original, even if fewer of its bytes match. From a terminal: `reverseme autofix`.

**Library source**: much of a program can be libraries whose real source exists. *Library source...* lists the libraries found
in the module. *Match* compiles their source with the compilers the original was built with (its Rich header names them),
tries the usual flags on a sample, builds the rest with the best, and looks for every function in the module. One counts as
byte-exact when every byte outside its relocated addresses is the same and what it calls agrees with the other matches; its
details then name the library, file and function. Where several functions of a library have the very same code, all are named.

* *Published source* is downloaded from the project's own site, for 56 libraries and versions: OpenSSL (needs `perl`; 1.0.2 also
  `make`), zlib, zstd, LZ4, libpng, libjpeg-turbo, libcurl, SQLite, Lua, SDL2 and SDL3, Dear ImGui, FreeType, HarfBuzz, Bullet,
  Opus, FLAC, Vorbis, protobuf, mbedTLS and others (`tools/sdk/recipes` has one file for each). The program's own version text
  says which release; where it has none (OpenSSL, Ogg, Vorbis), releases are compiled until the best fitting one is found.
* Any other library shows where its source is: a link for an open one (download the version the program uses and choose its
  folder), the `.lib` that comes with Visual C++ for the C and C++ runtime, or that it is commercial.
* **Your own copy**, for a library that is not public or a version you have: *Choose folder...* takes a folder with source,
  `.lib` / `.obj` files or both, *Choose .lib...* one built library. Built files are used as they are, so they need no
  compiler. For source, the include folders are worked out; give `/D`, `/I` or other cl flags if it needs them. x64 code
  only, and not built with `/GL`. Your files are only read: nothing is copied into the results folder or sent anywhere.
* *Another library* adds one that was not detected.

A match says what a function is and that its source gives the same bytes. The rebuilt DLL still compiles the decompiled C for
it. The results are in `library/matches.jsonl`. From a terminal:
`reverseme sdk match <image> --tree <results folder> --own havok=<folder>`.
A library matches best with the very compiler build it was made with. *Match* says which one is missing;
`tools/msvc/get_exact_cl.sh` installs it on Linux (`31104 14.31` for a Visual Studio 2022 one), `tools/msvc/get_vs2015.sh`
Visual Studio 2015's.

**Folder and project**: *Open folder* opens the results folder in the file manager; *Make project* writes a Visual Studio
solution for it (`reverseme project`: the same build as its Makefile, plus `compile_commands.json` for clangd editors) and
opens it, *Open project* once it exists (an MSVC emit writes it itself). The selected function's *Open C file* opens its
decompiled C (`fn/<RVA>.c`) and *Show in folder* shows it in the file manager.

**Results folder**: or choose an existing decompile / emit folder of the module once (it holds `fn/`, `status.jsonl`, `src/`); the tab
remembers it per module. It reads `status.jsonl` (every function), `rows.json` from `reverseme bytecmp` (in the folder or
its `build/`; *Byte comparison...* picks another), `bytes.json` / `externs.h` (kept as bytes, left out), `compile.jsonl` /
`build/excluded.txt` (compile failures). *Load equiv.py results...* in Build settings adds older `tools/emit/equiv.py` rows: a function whose compiled C
behaved differently on a test input goes to the top of the queue (passing those tests alone does not make it stable). With no
folder chosen the tab shows the commands that make one.

**Grading**: select a row (the arrow keys move), read it (Enter or double-click opens the function side by side), then
**V** *Verified* or **F** *Needs fix* (each moves on to the next row), **U** clears. A function tab shows the same result and
grade buttons under its title while the results are loaded, so you can grade where you read. Notes go with the grade. Grades
are saved at once in `recompile_grades.json` in the results folder, each tied to the C it was given for: when a new decompile
changes that function's C, its grade turns **stale** and stops counting until you look again.

## Compare (version differences)

**Compare** (menu, the top bar's *Compare* button, Ctrl+Shift+D) shows what changed between two versions of the
same program, for example the x64 tool build `reach_tag_test.exe` against the retail `haloreach.dll`, or the Xbox 360
`halo3_tag_test.xex` against the tool build. Pick **A (old)** and **B (new)** from the open modules; the swap button
exchanges them (names are ported from A to B).

**Which function is which.** Two sources:

* **Match with builddiff** runs `reverseme builddiff B --a <A file> --b <B file> --json` (x64 builds). Tiers: N names,
  S unique strings, H structure, P propagated along the call graph, C callee tuple, T thunk. CHANGED = the instruction
  structure differs, SUSPECT = the body size differs more than 2x.
* **Load match file...** reads the cross-architecture `tools/xmatch` output (JSONL rows `{a, b, a_name, b_name, tier,
  score}`, tiers S strings, P propagated, K constants) or a saved `builddiff --json`. A match file does not say which
  module is which, so its addresses are checked against both function tables: a file that is the other way round is
  turned around automatically, and a file that fits neither is flagged with a warning.

**The changed-functions list** (left): most changed first (instruction or size delta; CHANGED and SUSPECT first). The
filter picks *Changed*, *All matched*, *Suspect*, *Behaviour differs*, *Only in B (added)*, *Only in A (removed)* or
*Everything*; a tier filter; *named in A*; and a text box (a name or an address on either side). Each row shows the
tier letter coloured by confidence, A's name (and B's when it differs), the size delta and a dot when there is
behavioural evidence. Up / Down move, Enter (or a double-click) opens the function in its module, Ctrl+click / Shift+click
select several rows (for porting).

**The selected pair** (right) has a header with both names (click one to open it in its module), tier, confidence,
CHANGED / SUSPECT and evidence badges, and four views (keys 1-4):

* **C code**: both decompiles side by side, aligned line by line (a real line diff: removed lines red on the left,
  added green on the right, replaced amber on both, filler where the other side has nothing). Calls compare through the
  match: B's `sub_1801A2B30` and A's `player_update` are the same line when the match says they are the same function.
  *ignore addresses* (on by default) also treats moved globals and long hex constants as equal. **[** / **]** (or the
  buttons, F8) step through the changes; the strip on the right maps every difference in the function and jumps on click.
* **Calls**: callees and callers of both sides. `=` on both sides, `-` called in A but not by B's counterpart
  (removed in B), `+` added in B, `?` no counterpart known. The differences are listed first; click a name to open it.
* **Shape**: bytes, instructions, basic blocks, calls made, strings used, distinct large constants and lines of C, A
  against B with the change and percentage.
* **Evidence**: behavioural evidence for the pair.
  * *Rebuild equivalence* (**Load equivalence results...**, the JSONL `tools/emit/equiv.py` writes for an original
    against a rebuilt DLL): the row is attached to the module whose addresses it uses (checked automatically) and shown
    as a badge (eq, `~` = equivalent except return bits nobody reads, a red class such as `ret`, `mem`, `call-arg-r8`
    when a tested input behaved differently) with the per-input counts and the example input's return values and calls,
    original against rebuilt, differing lines in red.
  * *symeq*: **Prove equivalence** runs `reverseme symeq A fnA B fnB` (with optional `--dllA` / `--dllB` / `--map` /
    `--effects`) and shows EQUIVALENT / DIVERGENT / INCONCLUSIVE with the first differing path.

**Port names A -> B** (button, key P, Compare menu): copies A's real names onto their matches in B. The window previews
every row (B's address, its current name, the new name, the confidence, and whether it is *new*, *kept* because B already
has a real name, *same*, *A unnamed* or a *suspect* match that is skipped). Options: the selected rows or every matched
row the list shows, include SUSPECT matches, overwrite names B already has (off by default; on = `--force`), and the
confidence (per match from tier / score / flags, or fixed). **Check with the CLI** runs the store's own dry run; **Port**
writes with `reverseme names B import --from file ... --by diff:A --confidence high|med|low` (one run per confidence) and
re-reads B's names in place (tabs and caches stay, decompiles of B refresh). For a builddiff match, **builddiff --port**
copies every annotation record (names, tags, notes) by builddiff's own rules.

## Shortcuts

| Key | Action |
|---|---|
| Ctrl+K | Search everywhere (functions, addresses, strings, commands, help) |
| Ctrl+O | Open file (next to the ones already open) |
| Ctrl+Tab / Ctrl+Shift+Tab, Alt+1..9 | Next / previous / Nth open module |
| Ctrl+Shift+D | Compare view on / off |
| *(Compare)* Up/Down, Enter, [ ], 1-4, P | Move in the changed list, open in its module, previous / next change, C / Calls / Shape / Evidence, port names |
| G | Go to address or name |
| N | Rename (function under the pointer, else current) |
| Y | Set type of the local / argument / return (the function's own name) / global under the pointer, else at the caret (C view; empty clears it, Ctrl+Z undoes) |
| H / _ / R / B | Show the number under the pointer as hex <-> decimal / signed / character / binary (the same key again: the default; right-click > *Number ... as*; Ctrl+Z undoes) |
| ; | Comment the instruction or C line at the caret (no caret: the function's note); shown in both views, Ctrl+Z undoes |
| X | Call graph of the current function (IDA / Ghidra keys: Ctrl+Shift+X) |
| Shift+X | **Xrefs to** the name, global, string, data row or local under the pointer (else at the caret, else this function): every call / read / write / pointer site with its function+offset, in the References panel (IDA keys: X; Ghidra keys: Ctrl+Shift+F) |
| Space | Toggle code / graph |
| Tab | Switch between the C and disassembly views at the mapped place (side by side: move the keyboard to the other pane) |
| Alt+Left / Alt+Right | Back / forward |
| Esc | Clear the selection, else close a menu, else back |
| F5 | Re-decompile |
| Ctrl+C | Copy the selection (default format: Settings) |
| Ctrl+Shift+C | Copy special chooser with preview |
| Ctrl+Alt+C | Repeat the last special copy |
| Ctrl+A | Select all in the focused view |
| Arrows, Home, End, PgUp, PgDn | Move the caret / selected line or instruction (Shift extends) |
| Ctrl+Left / Ctrl+Right | Caret by word |
| A | Assign the function (or the Ctrl/Shift-selected ones) to a class |
| Ctrl+Z / Ctrl+Y | Undo / redo the last rename or class change |
| Ctrl+D | Bookmark |
| Ctrl+F | Find in the function on screen, code or assembly (in the function list: its filter) |
| F3 / Shift+F3 | Next / previous match |
| F4 / Shift+F4 | Next / previous place in the References list |
| Ctrl+Shift+F | Focus the function filter (not with the Ghidra keys, where it is Xrefs to) |
| *(Hex editor)* Tab, Ins, Ctrl+G, Ctrl+F, F3 / Shift+F3, Ctrl+S, Ctrl+Shift+S, Ctrl+W | Hex / text column, insert mode, go to, find, next / previous, save, save as, close the file |
| Ctrl+wheel, Ctrl+Plus/Minus | Text size |
| F1 | Help (searchable `reverseme help` topics and recipes) |
| *(mouse, Libraries tab)* | A member row's Callers badge, its right-click **Show callers**, or the evidence panel's **Show callers (N)** -- opens the function and switches the right panel to Calls in one click. No key is bound: **X** is already the function's own call graph, so this stays click-only rather than collide with it. |

## Settings

**Keys** (Settings > Keys): *ReverseMe*, *IDA Pro* or *Ghidra*. Only the keys that differ move: Xrefs (Shift+X / X /
Ctrl+Shift+F), Call graph (X / Ctrl+Shift+X / Ctrl+Shift+X), Rename (N / N / L), Set type (Y / Y / Ctrl+L). G, ;, Esc,
Tab and Space are the same in all three.

Everything is a visible setting (no environment variables): path of `reverseme`, project
folder (holds `.reverseme`: file list, index, annotations), where names go (project store or a
scratch folder), look, text size, command timeout. Settings and the last
session are stored as JSON in the OS config dir (`reverseme-gui/settings.json`), written
atomically. If `reverseme` cannot be found a dialog lists where it looked and lets you pick it.

**Look** (View > Appearance): pick a dark and a light theme (Visual Studio, One Dark, Nord, Dracula, Gruvbox, Solarized,
GitHub and the standard ones), and change any colour of the interface or the code; "Undo" next to a colour brings the
theme's own back. Corners go from square to rounder, panels stand apart or share a line, and *Compact* fits more on the
screen. Changes show at once. **Save as a theme file** writes the colours to a small JSON file that others can open with
**Open a theme file**. `reverseme-live` uses the same look the next time it starts; light or dark is its own setting.

## Testing without a window

* `reverseme-gui --self-test [--sample FILE] [--reverseme PATH]` exercises the client and the
  view-model logic against the real CLI using a scratch store.
* `reverseme-gui --screenshots DIR` renders the real UI with a software rasteriser to PNG files;
  `--screenshots-select DIR` renders selection, the Copy special menus and the linked highlight.
  `--scratch DIR` moves the throw-away state of these runs (default `~/.cache/reverseme-gui`).
  The self-test's second part drives the real UI code offscreen (scripted egui input events,
  never the desktop) against the real CLI: line map, linked selection, drag + Ctrl+C,
  Copy special bytes compared with `readstatic`.
* `reverseme-gui --class-shots DIR --sample FILE --class NAME` renders the class views (list, methods, layout, hierarchy, a function with its
  class, the assign dialog, the inference list) offscreen; `--self-test` also runs the class checks against the CLI.
* `reverseme-gui --screenshots DIR` renders the real UI with a software rasteriser to PNG files.
* `reverseme-gui --diff-shots DIR --modules A,B[,C] [--match XM.jsonl] [--equiv EQ.jsonl] [--project DIR] [--annot DIR]`
  opens the files one after another (the second in the background), checks that switching back is one frame and
  reuses the very same loaded decompile, drives Ctrl+Tab / Alt+1, then Compare: builddiff, the aligned C diff, calls,
  shape, equivalence rows + symeq, a port preview / dry run / real write into the `--annot` scratch store, and an xmatch
  file between the third module and the first. Prints PASS / FAIL and writes the screenshots.
* The self-test's pool part names 20 functions in a scratch store, pushes them, opens a copy of the sample one byte
  longer (another build of the same code) and runs Find names + Apply in the real dialog; it writes `pool-dialog.png`.
* `reverseme-gui --perf FILE` prints timings (open, list filter/sort, function open, frame time).

Library tab tests: `cargo test --profile quick lib` (table filter / sort / group, proposal accept / reject / undo, function list
chips and proposed names, on a stub module and a stub `sdk names` JSON) and `reverseme-gui --self-test` (detect / members /
names against the real CLI, a real `sdk:` write and its undo, the reference-transfer JSON shape from a stub).
`reverseme-gui --lib-shots DIR [--library NAME] --sample FILE` renders the Libraries tab offscreen (a clearly marked stub
proposal set is merged in only when the library has fewer than 12 real proposals); its `l04-grouped-by-class` shot is the
member table's "Group by..." fallback for whichever `--library` you pass (class, object file or region, see above).
`reverseme-gui --libgroup-shots DIR --sample FILE` renders the main function list's per-row library colour bar (`g1`,
scrolled to a library/game-code boundary so the colours are visible across a mix of rows) and "Group by library" mode
(`g2`, every section collapsed but one) offscreen against the real CLI.
`reverseme-gui --cg-shots DIR --sample FILE --function NAME_OR_RVA [--depth N]` renders a function's
call graph offscreen (`--function` is an exact name match first, then a bare rva such as
`0x86c2d0` - most library members have no real name yet) and prints the exact node/edge ground
truth the UI paints from (rva, resolved `lib`, `up`/`root`, each edge's crossing flag), then
pixel-samples the actual rendered frame and compares it against `lib_color`/`pal_for().lib`
directly (`PASS`/`FAIL  colour check '...': got rgb(...) want rgb(...)`) - a real rendered-pixel
check, not a re-derivation of the same formula.

## Building

`gui/build.sh [quick|release]` (jobs capped at 4; target dir `~/.cache/reverseme-gui/target`).
The CLI's `build.sh` never builds the GUI. Windows: the crates used are portable (eframe/glow,
rfd, serde); cross-compile with `cargo build --release --target x86_64-pc-windows-gnu` (needs
the mingw toolchain) - not required.
