# Contributing

Bug reports, fixes and ideas are welcome. Questions go in [Discussions](https://github.com/Sopitive/ReverseMe/discussions), bugs and
feature requests in [Issues](https://github.com/Sopitive/ReverseMe/issues). For a large change, open an issue first, so nobody builds
something that cannot be merged. Issues labelled `good first issue` are a good place to start.

## Layout

| Path | What is there |
|---|---|
| `src/` | the engine and the command line; `src/dc` is the decompiler, `src/help` the built-in help |
| `gui/` | the desktop app (Rust, egui); it runs the command line and reads its JSON |
| `win/` | the Windows live agent |
| `sigs/` | signature sets, and `sigs/pool` with the bundled names |
| `tests/` | one shell script per area |
| `tools/` | packaging, signature and pool generation, benchmarks |

## Build and test

You need clang (C++20), git and python3; the tests also use lld, llvm and mingw-w64. On Ubuntu 24.04:

    sudo apt install clang lld llvm python3 gcc-mingw-w64-x86-64

The first build downloads the Capstone source (a fixed version) into `vendor/capstone`.

    bash build.sh
    bash tests/ci.sh          # what every pull request has to pass
    cd gui && cargo test      # the desktop app, needs Rust

Most test scripts take the binary to test as their first argument and use `build/reverseme` without one. The AI tests talk to a mock server
and need no key. Several tests need programs that cannot be shared here; those look in `bins/` or say what is missing.

## Changing a command

Help lives in `src/help/HelpVerbs*.cpp`. After a change, regenerate the reference:

    build/reverseme help --markdown > docs/COMMANDS.md
    build/reverseme help --man > docs/reverseme.1

## Pull requests

- One topic per pull request. Small ones are reviewed sooner.
- Say what was wrong and how you checked the fix. Add a test where one is practical.
- Do not add binaries, dumps or decompiled code that you have no right to publish.
- Contributions are under the Apache License 2.0.
