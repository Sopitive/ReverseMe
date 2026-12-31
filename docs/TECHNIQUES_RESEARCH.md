# Reverse-engineering techniques: what we have, what is missing

Research of December 2026: published tools and papers against what ReverseMe does today. Ordered by how much a user gains for
the work. "Checked" means against this source tree; claims about other tools are their authors'. Nothing here was measured on
their side by us.

## Added in this round

| What | Command | Checked by |
|---|---|---|
| Lua 5.2, 5.3, 5.4, 5.5 and LuaJIT 2.0 / 2.1 bytecode (was 5.1 only) | `lua` | line by line against each version's `luac -l`, `luajit -bl` |
| Go types, methods, interface tables, source lines; Mach-O; C header for the decompiler | `go --types --itabs --lines --c` | Go's own `reflect`, versions 1.17, 1.21, 1.27 |
| Go's register calling convention in the decompiler: arguments, several results, strings, stack and GC checks left out | `func`, `go --abi` | the debug information of programs of 1.17, 1.21, 1.27, for every function |
| Rust compiler release, crates and versions, panic positions traced to functions | `rust` | source and symbols of programs built by the test |
| Library functions found by compiling the library's source, without Python | `sdk match` | the former Python tool's output, identical |

## Next, in this order

| # | Technique | Why | Work | Sources |
|---|---|---|---|---|
| 1 | **Rust's calling conventions** in the decompiler: fat pointers (`&str`, slices), `Result` / `Option` returned in two registers, panics that never return | Names and types are known now, but the pseudocode still reads them as plain C | medium | [Oxidizer](https://adamdoupe.com/publications/oxidizer-oakland2026.md), [Rust binary analysis](https://research.checkpoint.com/2023/rust-binary-analysis-feature-by-feature/) |
| 2 | **Unity IL2CPP**: `global-metadata.dat` + the registration tables in `GameAssembly.dll` give every C# class, field offset and method name | Most Unity games; one file pair names everything. Some games encrypt the metadata: say so, do not break it | medium | [Il2CppInspectorRedux](https://github.com/LukeFZ/Il2CppInspectorRedux), [r2unity](https://github.com/radareorg/r2unity), [il2cpp_dumper](https://docs.rs/crate/il2cpp_dumper/0.6.1) |
| 3 | **Rust standard library signatures** per compiler release, built from the release the `rust` command identifies | A third or more of a Rust program is library code | medium: `sdk match` already does this for C and C++ | [RIFT](https://www.microsoft.com/en-us/security/blog/2025/06/27/unveiling-rift-enhancing-rust-malware-analysis-through-pattern-matching), [JPCERT study](https://blogs.jpcert.or.jp/en/2026/03/rust_research_en.html) |
| 4 | **Simplifying obfuscated arithmetic** (mixed boolean-arithmetic such as `(x ^ y) + 2*(x & y)` = `x + y`): evaluate small expressions on 0/1 inputs, rebuild the shortest linear form, prove it by testing | The decompiler has no rule set for these; the linear case is small and safe | small for linear, large beyond | [CoBRA](https://blog.trailofbits.com/2026/04/03/simplifying-mba-obfuscation-with-cobra/), [gooMBA](https://docs.hex-rays.com/user-guide/decompiler/goomba) |
| 5 | **Control-flow unflattening and opaque branches** | Needed for protected code; without a solver only the common dispatcher shape is realistic | medium | same as 4 |
| 6 | **.NET NativeAOT**: type tables and frozen strings of ahead-of-time compiled C# | Growing; such files look like C++ without names | medium | [ghidra-nativeaot](https://www.github.com/Washi1337/ghidra-nativeaot), [write-up](https://migeel.sk/blog/2023/09/15/reverse-engineering-natively-compiled-dotnet-apps) |
| 7 | **Delphi**: class tables, published methods, forms (DFM) with their event handlers | Complete names for a language nothing else here covers | medium; no compiler at hand to test with | [DelphiHelper](https://github.com/eset/delphihelper), [Pythia](https://github.com/nccgroup/pythia), [dhrake](https://github.com/huettenhain/dhrake) |
| 8 | **Python programs**: unpack PyInstaller, bytecode listing for 3.8 to 3.15 (now 3.14 expressions only) | Common in tools and malware | medium | the matching [`dis`](https://docs.python.org/3/library/dis.html) |
| 9 | **Android DEX** | A class and method browser first | medium | see [LANGUAGE_SUPPORT.md](LANGUAGE_SUPPORT.md) |
| 10 | **Function search across compilers** by learned or structural similarity | We match by exact bytes and by structure; published results on other compilers and flags are better | large, needs a model | [SightHouse](https://blog.quarkslab.com/sighthouse-automated-function-identification.html), [Karta](https://research.checkpoint.com/2019/karta-matching-open-sources-in-binaries/), [survey](https://arxiv.org/html/2511.01180v1) |
| 11 | **Recovering types with a model** | Improves names and struct guesses, never correctness; must stay marked as a guess | large | [XTRIDE](https://arxiv.org/abs/2603.08225), [Idioms](https://arxiv.org/abs/2502.04536v1), [survey](https://arxiv.org/pdf/2608.24955) |

Smaller formats worth a reader when someone asks: Luau, BEAM (Erlang / Elixir), Dart AOT snapshots, Nim and Zig names.

## Python that is left

Removed in this round because the engine does the same: the library matcher, the reference builder, the hybrid toolkit, the
MSVC build loop, the byte comparison and the three rebuild checks. Of what ships, a user still needs Python for:

| Script | Used for | Plan |
|---|---|---|
| `tools/edit_model/autovar.py`, `localfix.py`, `tools/permute/region.py` | auto-fix in the desktop app | next to move: it is the last feature that needs Python |
| `tools/crash/describe.py` | explaining a game crash in the desktop app | small; move with it |
| `tools/import/ida_export.py` | exporting from inside IDA | stays: IDA runs Python |
| `tools/emit/equiv.py`, `machfacts.py`, `argaudit.py`, `fnlist.py`, `fndiff.py`, `tools/devirt/check_cha.py`, `tools/ppc/roundtrip.py`, `tools/driver/gen_wdf_names.py` | independent checks and generators for developers | stay: a check in another language, sharing no code, is worth more |

The training and benchmark scripts under `tools/truthbench`, `tools/edit_model` and `tools/corpus` are not shipped.
