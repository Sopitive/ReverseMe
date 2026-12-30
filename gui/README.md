# reverseme-gui

A friendly graphical front-end for the `reverseme` command line (egui/eframe, glow backend).
It drives `reverseme` through one long-lived `reverseme mcp` process (decompile, disassemble,
callers, names, `run` for any verb) and short `--json`/SQL CLI calls for bulk tables; all jobs
run on worker threads with cancel and timeout, so the UI never blocks.

Full user guide and shortcut list: [`docs/release/GUI.md`](../docs/release/GUI.md) (shipped as `docs/GUI.md`).

## Crash dumps

Open **File → Crash dumps → Watch folder** to monitor new or updated Windows minidumps while the GUI is running. **Analyze dump** opens an existing capture in its own report tab. Manual results and errors appear in that tab. Watched dumps produce notifications and leave the active tab selected. Both use Python 3 and the configured ReverseMe CLI locally. **Choose module folder** supplies the game's executables and DLLs. For x64 images the analyzer checks the PE timestamp and image size before mapping the fault instruction to decompiled C. **Open latest watched dump** opens its report. Each report shows the failed operation, available register and address evidence, recovered stack, and decompiled function. Linux also supports desktop notifications through `notify-send`.

For MCC captures, open `UE4Minidump.dmp` in its original crash folder so the analyzer can read the accompanying Unreal report. The report quotes the engine’s fatal error when present. If unwinding stops at the fault, a matching engine stack can supply the immediate caller.

The activity model checks function names, protocol strings, and diagnostic messages against labeled examples. The report follows the unwound callers and shows the evidence for each inferred role. It uses the selected project’s annotations and verifies each module file before decompiling. A second model can use confirmed diagnoses from your project. Record a labeled case, then select the resulting JSONL under **Use known crash cases**. A match is reported as a previous diagnosis.

```sh
python3 tools/crash/describe.py --rm ./build/reverseme --dump confirmed.dmp --label "Frame count was zero during startup" >> cases.jsonl
python3 tools/crash/describe.py --rm ./build/reverseme --watch ./CrashDumps --modules ./bin --cases cases.jsonl --notify
```

## Build

```sh
gui/build.sh quick      # fast to build, fast enough to use
gui/build.sh            # release (thin LTO)
```

`build.sh` caps cargo at 4 jobs and builds into `~/.cache/reverseme-gui/target`. It is
independent of the CLI's `build.sh`. Set `GUI_INSTALL_DIR=dir` to copy the binary there
atomically (temp file + rename). The program is found by `reverseme gui` when it sits next to
`reverseme` or on PATH.

Windows: all crates are portable. Cross-compile with
`cargo build --release --target x86_64-pc-windows-gnu` (mingw toolchain); not required.

## Layout of the source

| Path | Purpose |
|---|---|
| `src/rm/` | locate the CLI, MCP stdio client, CLI runner, cancellable `Backend` |
| `src/model/` | plain data and logic: `libs/` (library members, name proposals incl. both JSON shapes, per-library stats, member-table filter / sort / group with an automatic class -> object-file -> region fallback (`GroupKind`), hints); function table + filter (`filter.rs`'s `group_by_library` clusters the main list by library for `Sort::Library`), C lexer, disassembly parser, CFG + auto-layout, history, loaders; text selection (`textsel*`), the decompiler line map (`linemap`), instruction encodings (`insnjson`), disassembly rows (`asmrow`), Copy special formatters (`copy_bytes`, `copy_asm`, `copy_code`) |
| `src/app/` | `lib_state` / `libs` / `lib_apply` (the Libraries tab: proposals, accept / reject, batch writes with one undo step per batch), state (`Core`), jobs, navigation, rename/undo, table sources; `copy*` (what each copy puts on the clipboard), `link` (linked C <-> disassembly selection), `seldocs` (the views as selectable documents) |
| `src/ui/` | all drawing: `libs/` (Libraries tab: list, member table, toolbar, evidence panel, function-tab header -- the member table's Callers column badge and its "Show callers" row menu / evidence-panel button are the low-friction path to a row's callers, `Action::ShowCallers` in apply.rs + the one-frame `mem.side_tab` switch in `ui/layout.rs`), `sdk.rs` (the coloured library map bar + colours -- `lib_color` is the one shared per-library palette: the map, the Libraries-tab legend, the Start-page chips and the main function list's per-row colour bar all read it); `funclist.rs` (the function list: flat or, under `Sort::Library`, collapsible per-library sections sharing one row-painting function so neither mode regresses the other); code, asm, graph; `callgraph.rs` (callers above/callees below, merged into one tree by `app/misc.rs::build_cg`; each node's library is resolved in `load_callgraph`'s completion callback, where `ModuleData` is available -- `build_cg` itself only sees the raw `calltree` JSON; nodes/edges are coloured by the same `lib_color` mapping, a boundary-crossing edge gets a distinct stroke + midpoint marker and both its nodes a tinted border, and the root/"current function" node gets its own shape-and-text marker independent of any library colour); side panel, tables, the Data tab (`listing.rs`: the default Ghidra-style data listing over `model/listing.rs::build_rows` -- pointers named + clickable, strings, zero runs collapsed, XREF counts, grown on scroll; `hex.rs`: the raw-hex toggle), SQL, palette, dialogs; `seltext*` is the reusable selection widget (one pointer surface over virtualised rows + keys + painting) used by the C and disassembly views |
| `src/app/modules.rs`, `ui/modbar.rs` | several open modules: `Core::parked` holds every module not on screen with its whole `Loaded` state, so a switch is a box swap; job completions route by module name (`Core::module`), never by "whatever is active" |
| `src/model/diff.rs`, `app/diff.rs`, `app/diff_jobs.rs`, `ui/diff.rs` | the Compare view: correspondence parsing (builddiff --json, xmatch JSONL), changed-list rows + filters, aligned line diff, call marks, equiv.py rows, symeq parsing, name-port planning; its state / jobs; its drawing |
| `src/headless/` | software rasteriser, screenshot harness with scripted input (`input.rs`), a synthetic module (`fixture.rs`), `--self-test`, `--perf`, layout and selection tests |

## Testing (no window is ever opened)

```sh
cargo test --profile quick                         # unit + layout tests
reverseme-gui --self-test [--sample FILE]          # client + view-model vs the real CLI (scratch store)
reverseme-gui --screenshots DIR                    # offscreen renders of the real UI as PNG
reverseme-gui --screenshots-select DIR             # selection, Copy special menu, linked highlight
reverseme-gui --lib-shots DIR --library NAME [--lib-ref REFDIR]  # Libraries tab renders (real CLI; stub
                                                 # proposals only when few are real; --lib-ref types a
                                                 # `sdk refbuild` reference dir into the toolbar field
                                                 # before Propose names, exercising the real --ref path)
reverseme-gui --libgroup-shots DIR                 # main list's per-row library colour + Group by library
reverseme-gui --cg-shots DIR --function NAME_OR_RVA [--depth N]  # a function's call graph: prints
                                                 # every node's resolved lib/up/root and every
                                                 # edge's crossing flag, then pixel-samples the
                                                 # actual rendered frame against lib_color/pal_for
reverseme-gui --scratch DIR ...                    # where these runs keep their throw-away state
reverseme-gui --diff-shots DIR --modules A,B[,C] [--match XM.jsonl] [--equiv EQ.jsonl] [--project DIR] [--annot DIR]
                                                 # several modules + Compare, PASS/FAIL checks + PNGs
reverseme-gui --perf big.exe                       # timings on a large module
```

The self-test and screenshots use a scratch annotation folder, never the real store.

## Text selection, Copy special, linked selection

See `docs/release/GUI.md` (shipped as `docs/GUI.md`) for the user-facing reference. For
developers: the C and disassembly views draw rows themselves, so selection is a model
(`model/textsel.rs`: positions are (line, char column), click / drag / word / line / extend /
keyboard) plus `ui/seltext.rs`, which claims one pointer surface over the whole viewport before
any row widget is drawn and maps the pointer to (line, column) from the rows drawn that frame.
Each view exposes its painted text as a `SelDoc` (`app/seldocs.rs`), so what is selected and
copied is exactly what is on screen. The C view's line map comes from `func --linemap`, the
instruction encodings for patterns from `func --raw --json`; both are plain CLI calls.
`headless/tests_select.rs` drives the real UI code with egui input events on a synthetic module.
