# ReverseMe language round-trip results

The local Windows x64 experiment used MinGW GCC/G++ 16.2, rustc 1.98, Wine and the working tree's build/reverseme. Three exported functions test arithmetic with two inputs, a discount threshold at 50 and a loop summing a repeating four-day pattern. The C++ template and Rust iterator test what survives optimization. All three languages use a C ABI and named exports, so this does not measure support for arbitrary C++ classes, Rust traits, stripped names or other platforms.

| Original | Arithmetic | Threshold | Loop |
|---|---|---|---|
| C, O1 and O2 | Pass | Pass | Pass |
| C++, O1 and O2 | Pass | Pass | Pass |
| Rust, O1 | Pass | Pass | Pass |
| Rust, O2 | Pass | Pass | Pass |
| Rust, O2, loop vectorization disabled | — | — | Pass |

All 18 primary native cases passed all 137 inputs each (2,466 matching comparisons). Each original also matched an independent Python calculation. Inputs ranged from −8 through 128 inclusive, with the fee set to the square of the input modulo 17. These are sample checks, not equivalence proofs.

The [C threshold](output/c2-discount.c) compares against 0x31 (49) and reverses the branch. The [C++ price](output/cpp2-price.c) replaces multiplication by three with addition and doubling. Both preserved the tested behavior.

The [Rust O2 loop](output/rust2-points.c) now takes one argument. The earlier four-argument result arose because a packed integer comparison against the same register appeared to need an incoming argument. The harness supplies the original read-only vector constants via a generated header and compiles the unmodified recovered body. The [scalar control](output/rust2scalar-points.c) also passed all 137 checks.

## Bytecode round trips

Java 27, .NET 11 and CPython 3.14 each passed 411 comparisons across three functions. The harness checks the original against a Python reference, checks the two CLI invocation forms agree, then runs the recovered functions in new programs. It also checks truncated files and a deliberately unsupported method that calls another function.

| Input | Recovered output | Coverage |
|---|---|---|
| Java class | [Java methods](output/Sample.class.txt) | Static integer arithmetic and forward branches |
| C# assembly | [C# methods](output/Sample.dll.txt), [IL](output/discount.il) | IL-only static integer functions |
| Python cache | [Python functions](output/sample.pyc.txt) | CPython 3.14 arithmetic and conditionals |

The 27 primary cases produced 3,699 matching comparisons. The extra scalar control brings the total to 3,836.

## Reproduce

From the repository root run `python3 tests/language_roundtrip/run.py`. Install the above toolchains, the Rust x86_64-pc-windows-gnu target, JDK, .NET SDK and Python 3.14 as python3. The script compiles and runs only its local fixtures and recovered scalar functions. It uses a temporary Wine prefix. The printed artifact directory retains generated code, compiler diagnostics and observed outputs.

The harness returns nonzero on failed or unverified cases. To test the GUI worker against the same fixtures, run `RM_ROUNDTRIP=/path/to/artifacts cargo test --manifest-path gui/Cargo.toml --lib language_preview_decompiles -- --ignored`.
