# Contributing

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

    bash build.sh
    bash tests/help_selfcheck.sh
    bash tests/ai.sh
    cd gui && cargo test

Most test scripts take the binary to test as their first argument and use `build/reverseme` without one. The AI tests talk to a mock server
and need no key. Several tests need programs that cannot be shared here; those look in `bins/` or say what is missing.

## Changing a command

Help lives in `src/help/HelpVerbs*.cpp`. After a change, regenerate the reference:

    build/reverseme help --markdown > docs/COMMANDS.md
    build/reverseme help --man > docs/reverseme.1

## Pull requests

- Say what was wrong and how you checked the fix. Add a test where one is practical.
- Do not add binaries, dumps or decompiled code that you have no right to publish.
- Contributions are under the MIT licence.
