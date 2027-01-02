# ReverseMe

A reverse-engineering tool for compiled programs: a command line and a desktop app over the same engine.
It decompiles to C, follows cross-references, explains how code is reached, names library code, reads crash
dumps and can attach to a running process. It needs no IDA or Ghidra, though it imports from both.

**Fast:** in our tests it took a program from nothing to C for every function at least 3 times faster than Ghidra and
IDA. How much faster depends on your PC and on the program. (`7z.dll` and `notepad++.exe`, each tool starting
from nothing on the same 16 cores; the tools do not find exactly the same functions.)

![The desktop app](docs/images/gui.png)

- **Decompiles to C:** Windows PE (x64, ARM64, ARMNT), Linux and Android ELF (x86-64, ARM, AArch64), ARM64 Mach-O (with Swift and Objective-C), Xbox 360 XEX (PowerPC)
- **Reads and disassembles only:** Intel Mach-O
- **Other formats:** .NET, JVM, WebAssembly, Lua, Hermes, Go and Unity (IL2CPP) metadata, Delphi classes and forms, protobuf messages
- **Names:** signature sets, shared name pools, PDB / DWARF / IDA / Ghidra import, RTTI, a bundled pool of common libraries, and matching by what functions do
- **Takes your work elsewhere:** exports to PDB, C headers and, for Unreal games, `.usmap`
- **Queries:** the whole analysis as SQL, plus `--json` on most commands
- **Live:** memory, hooks and breakpoints on Linux, Wine/Proton and Windows
- **Automation:** an MCP server for coding agents ([docs/MCP.md](docs/MCP.md); `mcp --lean` for small models), JavaScript scripts, YARA

Everything runs on your computer. The AI features are optional and off until you turn them on.

ReverseMe is free and open source. If it's useful to you, [donations on Patreon](https://www.patreon.com/Sopitive) are appreciated.

## Build

You need clang with C++20 and, for the desktop app, a Rust toolchain. `build.sh` builds the libraries too, and
downloads the Capstone source the first time.

    bash build.sh                              # build/reverseme
    cd gui && cargo build --release            # gui/target/release/reverseme-gui

For Windows, cross-build with `RM_TARGET=windows bash build.sh`. Release packages: [docs/RELEASING.md](docs/RELEASING.md).

## First steps

    build/reverseme                                       # a one-screen overview
    build/reverseme funcs mylib.dll --dll /path/mylib.dll # register a module and list its functions
    build/reverseme func mylib.dll SomeExport             # decompile one, by name or address
    build/reverseme xref mylib.dll SomeExport             # who uses it
    build/reverseme pool mylib.dll pull --list            # library names it recognises
    build/reverseme gui mylib.dll                         # open the desktop app

To decompile a whole DLL into C you can compile, and see which functions already behave like the original:

    build/reverseme rebuild mylib.dll work/mylib          # decompile, compile, check; run again after your edits
    build/reverseme todo work/mylib                       # what to fix next

The program documents itself: `help`, `help <verb>`, `howto` for recipes and `apropos <words>` to search.

## AI (optional)

Bring your own Anthropic key, or point it at any OpenAI-compatible server, including one on your own computer.
Requests go straight from your computer to that provider.

    reverseme ai enable
    reverseme ai key                                      # stores an Anthropic key, or set ANTHROPIC_API_KEY
    reverseme ai explain mylib.dll SomeExport --dry-run   # shows the cost and sends nothing

An administrator can turn it off for a machine with `{"ai": false}` in `/etc/reverseme/policy.json`.

## Documentation

- [docs/release/USAGE.md](docs/release/USAGE.md): the guide
- [docs/COMMANDS.md](docs/COMMANDS.md): every command
- [docs/release/GUI.md](docs/release/GUI.md): the desktop app
- [docs/release/REBUILD.md](docs/release/REBUILD.md): decompiling a whole binary
- [docs/NAMES.md](docs/NAMES.md): where names live and how commands use them
- [docs/LIVE.md](docs/LIVE.md): running processes
- [docs/DECOMPILER.md](docs/DECOMPILER.md): how the decompiler works, with a [scorecard](docs/DECOMP_SCORECARD.md)
- [docs/ARM_MACHO.md](docs/ARM_MACHO.md): ARM, Mach-O and Swift
- [docs/MCP.md](docs/MCP.md): use from a coding agent
- [CONTRIBUTING.md](CONTRIBUTING.md): how the code is laid out, tests

## Getting help

Questions: [Discussions](https://github.com/Sopitive/ReverseMe/discussions). Bugs and feature requests:
[Issues](https://github.com/Sopitive/ReverseMe/issues). Security problems: [SECURITY.md](SECURITY.md).

## Support

Donations are appreciated and help keep development going: [patreon.com/Sopitive](https://www.patreon.com/Sopitive).

## Licence

[Apache License 2.0](LICENSE). Versions up to 0.2.24 were released under the MIT license. Bundled libraries keep their own licences, which are in `third_party/` and `win/ReverseMeDll/thirdparty/`.

Use it on software you are allowed to analyse.
