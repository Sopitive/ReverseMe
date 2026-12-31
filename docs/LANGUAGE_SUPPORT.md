# Language support in ReverseMe

December 2026 review of the working tree based on a32523b and the local CLI. The comparison counts a module shipped with a product as built in. A community extension is listed separately. An undocumented capability remains unconfirmed. Vendor documentation describes the other tools. No competitor binaries were tested.

## Common languages in the desktop GUI

Use **Ctrl+O** or drop a file to open the [language outline](gui-research/language-outline.png). Start typing to filter, use the arrow keys in the filter to move between matches and press Escape to return. **Ctrl+F** focuses the filter. **Copy matches** copies all visible results, including those outside the scroll area.

| Input | What the outline shows |
|---|---|
| Python, JavaScript/JSX, TypeScript/TSX, C, C++, C#, Java, Go and Rust source | Tree-sitter declarations with line numbers. Select a declaration to preview up to 32 lines, with up to 512 characters per line. The outline marks partial parses. |
| JVM .class and .jar | Class versions, fields and JVM method descriptors. Java, Kotlin/JVM and Scala can share this format. Select a method in a standalone .class and choose **Decompile** for a Java-style expression. JAR entries remain metadata only. |
| Managed .dll and .exe | Method signatures via the configured ReverseMe CLI. Select a method in an IL-only assembly and choose **Decompile** for a C#-style expression. Choose **Open native view** for the regular module view. |
| CPython .pyc | For CPython 3.14, type the function name and choose **Decompile**. Other versions have header metadata only. Known [CPython magic numbers](https://github.com/python/cpython/blob/3.15/Include/internal/pycore_magic_number.h) identify final releases from 3.7 through 3.15. Unknown versions show the magic number only. |

The GUI reads UTF-8 source and individual classes up to 8 MiB. JAR processing reads up to 64 MiB of expanded class data and reports skipped classes. The outline displays up to 25,000 entries of 512 characters each. The CLI also accepts `build/reverseme func Sample.class discount`, `build/reverseme func Sample.dll discount` and `build/reverseme func sample.pyc discount`. See the [test cases](../tests/language_roundtrip/README.md).

Use one unique ASCII method name. This first version handles integer arguments and constants, addition, subtraction, multiplication and forward conditional expressions. JVM and IL methods must be static, take only 32-bit integers and return a 32-bit integer. Python output uses positional placeholder names and omits defaults and annotations. Calls, loops, exception handling and general object operations are outside this subset. The CLI returns an error on unsupported instructions. It reads bytecode without importing the Python module or loading a class into a VM.

## Where coverage differs

| Target | Evidence from other tools | ReverseMe today | First useful addition |
|---|---|---|---|
| JVM class files | [IDA](https://docs.hex-rays.com/user-guide/disassembler/supported-processors) and [Ghidra](https://github.com/NationalSecurityAgency/ghidra/wiki/Frequently-asked-questions) list JVM or Java bytecode. Binary Ninja has a [community JVM plugin](https://github.com/Pusty/BinaryNinjaPlugins). | The GUI lists class members in individual files and JARs. | Bytecode listings and Kotlin-specific metadata remain open. |
| Android DEX | [IDA](https://docs.hex-rays.com/user-guide/disassembler/supported-processors) and [Ghidra](https://github.com/NationalSecurityAgency/ghidra/wiki/Frequently-asked-questions) list DEX. Bundled Binary Ninja coverage unconfirmed. | A DEX module in the YARA help concerns file matching. No method viewer found. | Browse a single DEX first. Keep APK packaging and multiple DEX files separate from method support. |
| Rust | [IDA ships Rust string analysis](https://docs.hex-rays.com/8.5/user-guide/plugins/plugins-shipped-with-ida/rust-plugin). [Binary Ninja offers Pseudo Rust](https://binary.ninja/faq/). | [Rust symbol handling](../src/rm_demangle.h) and compiler hints. The [function view](../gui/src/ui/fnview.rs) offers pseudo-C and SSA stages. [`rust`](release/RUST.md) recovers compiler, crates and source positions. | Track string recognition and Rust-style rendering as independent features. A rendering choice cannot establish source language. |
| Objective-C | [Binary Ninja documents a built-in Objective-C view](https://docs.binary.ninja/guide/objectivec.html). | [Mach-O metadata and calls](../README.md#discovering-swift-types-and-objective-c-calls) already exist. | Offer message syntax where receiver and selector are known. |
| .NET CIL | [IDA lists CLI bytecode](https://docs.hex-rays.com/user-guide/disassembler/supported-processors). | [CIL reader](../src/winapp/Cil.cpp) resolves method bodies and tokens. | The GUI can show simple integer methods. Full IL listings remain in the CLI. |

Android DEX remains a separate gap. JVM member listings do not provide Android support.

## Opportunities beyond the documented defaults

I found no confirmed bundled readers across the three products for the following targets in the sources reviewed. These are candidates for differentiation, with no claim of exclusivity.

1. **Newer Lua versions** are done: [`lua`](release/LUA.md) reads 5.1 to 5.5 and LuaJIT 2.0 / 2.1, each checked against its own compiler's listing. [Luau](https://github.com/luau-lang/luau/blob/master/Common/include/Luau/Bytecode.h) is a different format and still open.
2. **CPython bytecode** now has initial 3.14 expression support. For additional versions, compare nested functions, names and line numbers against [the matching dis module](https://docs.python.org/3/library/dis.html). Keep the viewer read-only and never import a file to inspect it.
3. **BEAM modules** would cover Erlang and Elixir. A first release could show module names, imports, exports and optional debug information. Compare the inventory with [OTP beam_lib](https://www.erlang.org/doc/apps/stdlib/beam_lib.html).

## Make existing capabilities visible

The local CLI advertises `go`, `cil`, `wasm`, `lua` and `hermes`. The [Go reader](../src/golang/GoPcln.h) exposes build information, function names with source lines, types and interface tables, and the decompiler follows Go's calling convention in 64-bit Windows programs; [`rust`](release/RUST.md) shows the compiler, crates and panic positions. The [WebAssembly reader](../src/wasm/WasmDis.cpp) handles core instructions with limits on SIMD and atomics. The [Hermes table](../gui/src/app/sources.rs) already has a desktop entry. I found no equivalent dedicated Lua or WebAssembly tables. A local CIL check listed methods from the repository's compiled .NET 8 test assembly.

Prioritize a shared file overview with a detected format, version, available views and an explanation for unavailable views. Preserve keyboard search and the text reader across formats. Show the precise level of support, for example **Lua 5.5 · recognized only**, **CIL · method listing** or **Hermes · pseudo-JS**. Do not infer the source language from a shared runtime alone.
