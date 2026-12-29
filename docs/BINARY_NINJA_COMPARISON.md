# ReverseMe and Binary Ninja

Review of the ReverseMe working tree at a32523b plus local changes, December 2026. Binary Ninja features come from vendor documentation. No Binary Ninja outputs were available to score. The comparisons below describe public interfaces, so an undocumented internal capability may exist.

## Try the new features

Open an x64 PE function in **C** or **Side by side**. The View selector switches between pseudo-C and seven snapshots of the same SSA pipeline. In split view, selecting a mapped row highlights its contributing instructions. Synthetic or unmapped rows can have no matching instruction. The snapshots expose ReverseMe's own optimization stages.

Enter `a1=7,a2=0x4` under **Assume** and click **Apply**. The comment at the top records the inputs. **Clear** restores ordinary analysis. The numbers refer to one-based parameter positions even when the names have been edited. Use unsigned integer bit patterns that fit the inferred widths. Only C and final SSA support assumptions. Switching to an earlier stage clears them. Assumptions are scoped to the function view and do not train the summary cache. Arbitrary local variables, ranges and sets are outside this version.

```sh
build/reverseme func example.dll 0x1000 --ir=ssa --linemap
build/reverseme func example.dll 0x1000 --assume=a1=7
build/reverseme func example.dll 0x1000 --workflow=ssa,calls,final
```

Use `--dll /path/to/example.dll` for an unregistered module. The workflow command emits one JSON object per selected stage, in pipeline order. Each object includes the entry block and live blocks with successors, statement, phi and call counts. For example, to compare the number of surviving statements, pipe the last command to `jq '[.stage, ([.blocks[].statements] | add)]'`.

### Native analysis activities

[Inspection.h](../src/dc/Inspection.h) exposes synchronous C++ observers. A caller that already owns a decompiler can register multiple callbacks per stage. They run in registration order at that stage and see the top function only. Treat the IR as borrowed, read-only data. Callbacks must return normally and must not retain IR references. The command-line graph exporter uses this API.

```cpp
dc::Inspection view;
std::vector<size_t> counts;
for (auto phase : {"ssa", "final"}) {
    view.workflow.push_back({phase, [&](const dc::Function& fn) {
        size_t phis = 0;
        for (const auto& block : fn.b) if (!block.dead)
            for (const auto& s : block.st) phis += s.k == dc::SK::Phi;
        counts.push_back(phis);
    }});
}
dc::DecompileOptions options;
options.inspect = &view;
bool ok = dec.decompile(rva, text, error, options);
```

Available stages in order are `ssa`, `calls`, `opt1`, `cookie`, `narrow1`, `signature` and `final`. The final observer sees ordinary analysis before display specialization. This API does not replace built-in passes or load third-party code from a project.

### Shared type archives

Run from the project root or set `REVERSEME_ROOT` or `REVERSEME_ANNOT_DIR` to the intended store. A SQLite file holds versioned user type definitions and tracks the last synchronized revision by store path and binary hash. Applied function and global bindings stay local.

```sh
python3 tools/type_archive.py push shared.sqlite /path/to/buildA.dll --apply
python3 tools/type_archive.py pull shared.sqlite /path/to/buildB.dll
python3 tools/type_archive.py pull shared.sqlite /path/to/buildB.dll --apply
python3 tools/type_archive.py log shared.sqlite
```

Omit `--apply` to preview either direction. Pull before pushing over a newer revision. Pull performs a three-way merge by named type, and treats assertions and virtual method records as whole lists. Conflicting edits to the same type stop the import. Resolve them in the user types and retry. Before changing the local store, the tool checks the proposed import and saves the previous JSON under `archive-backups` in the annotations directory. Reopen the module to refresh a running GUI.

### Optional Binary Ninja benchmark

```sh
BINJA_PY=python3 bash tools/truthbench/run.sh --engines dc,ida,ghidra,binja --json scores.json
```

Use a Python interpreter configured for the [Binary Ninja headless API](https://api.binary.ninja/binaryninja.lineardisassembly-module.html). The default three-engine run is unchanged. Use `--force binja` after upgrading Binary Ninja. Only the source-backed truthbench corpus supports this adapter. The exporter records native starts, requests missing functions and writes Pseudo C, a symbol table and a manifest listing failures, version and binary hash. A separate `binja/` worklist compares ReverseMe with Binary Ninja. The compilation and equivalence columns exclude Binary Ninja. The exporter still needs validation against an installed Binary Ninja runtime. Local tests use a stand-in for the analysis API.

Run `python3 tests/inspection.py` with Clang and lld-link available to test the CLI, archive and scorecard.

## Original comparison before these changes

| Task | ReverseMe today | Binary Ninja reference | Test worth running |
|---|---|---|---|
| Explain a surprising line of C | [func](COMMANDS.md#func) exposes SSA with `--ir`. The [GUI](../gui/src/model/loaders.rs) already loads `--linemap` for C and assembly. It distinguishes exact, merged, synthetic and approximate mappings. | The [user guide](https://docs.binary.ninja/guide/) exposes low, medium and high level IL. [Pseudo-C](https://docs.binary.ninja/dev/bnil-modifying.html) renders HLIL. | Select a folded expression, inspect the contributing SSA definitions, then return to the same line. Check whether all contributing instructions stay highlighted. |
| Test an assumption | ReverseMe shows inferred facts and accepts [user types](COMMANDS.md#import-your-own-struct-header-and-apply-it-to-functions-globals-tls-howto-user-types). I found no documented equivalent for constraining one variable definition to a set of values. | [User-Informed Data Flow](https://docs.binary.ninja/dev/uidf.html) propagates user-supplied values through a function. | In a small switch fixture, constrain a variable to two cases. Check the resulting branches, the visible source of the assumption and whether clearing it restores the original view. |
| Reuse a structure across projects | [Types](TYPES.md) exports layouts and signatures. [Pool](COMMANDS.md#pool) shares function names and optional signatures. | [Type Archives](https://docs.binary.ninja/guide/types/typearchives.html) let multiple analyses attach to a shared archive and exchange updates. | Attach two builds, rename a nested field in one, then preview the change in the other while preserving a local edit. |
| Extend analysis | [PluginHost](../src/PluginHost.h) declares a text hook. It does not establish a public API for inserting analysis passes. | [Workflows](https://docs.binary.ninja/dev/workflows.html) lets plugins insert and order analysis activities. | Have an extension count loops before and after simplification without parsing rendered C. |

**First product experiment** — Add a read-only SSA view beside C and assembly. Start with one selected expression and show its definitions. Preserve multiple origins and label approximate matches. The existing line map links C to machine instructions. A reliable SSA selection also needs an instruction-to-IR mapping for the same analysis revision. Measure how often selection round-trips correctly on folded expressions, loop conditions and synthesized copies.

## Benchmark methodology

Use the [ground-truth benchmark](DECOMP_SCORECARD.md#ground-truth-absolute). Keep the IDA/Ghidra text agreement gate unchanged. A different spelling of a correct expression should have no effect on that gate.

1. Use the same stripped Windows x64 O1 and O2 builds of Lua, zlib, cJSON and the local examples. The documented corpus contains 1,569 entries per build. Match binary hashes, record engine versions and settings, and keep symbols and prior annotations out of analysis.
2. Record discovered function starts before supplying missing entries. Track discovery, successful rendering and failures separately. Export Pseudo-C for the text metrics. Keep HLIL for inspecting disagreements.
3. Pilot on the local examples. Check the parser against hand-counted signatures, call arguments, loops and switches. A rendering that the parser misreads needs a parser fix before comparing engines.
4. [bench.py](../tools/truthbench/bench.py) already accepts a named engine directory with `text/%08X.c` keyed by RVA, `syms.json` and a separate `--native` file of 0x-prefixed starts. [run.sh](../tools/truthbench/run.sh) invokes [binja_export.py](../tools/truthbench/binja_export.py) when explicitly requested. Report coverage over all entries alongside accuracy on commonly rendered functions. Missing text currently skips text metrics, which can inflate averages.
5. Report compilation and behavioral agreement only after validating declarations, type shims and the execution harness. Track uncheckable cases separately. The [scorecard](DECOMP_SCORECARD.md) documents cases where sampled execution missed differences. Review individual disagreements against source and native behavior.

[Edition support](https://binary.ninja/purchase/) matters for collecting results. Free supports manual inspection. Personal supports GUI plugins for eligible noncommercial use. Commercial and Ultimate support headless batch processing. An existing export would also allow offline scoring without a local headless installation.
