# ARM binaries, Mach-O and Swift

## ARM binaries and macOS executables

Pass the file path directly. The CLI detects Windows ARM64 and ARMNT PE,
linked little-endian ARM, Thumb and AArch64 ELF, and 64-bit Mach-O files.
Universal Mac binaries default to the ARM64 slice. For an app bundle, the
CLI looks for the matching executable or a single Mach-O in `Contents/MacOS`.
If several executables are present, give the path to the one you want.
Intel Mach-O supports image inspection, disassembly and direct call graphs.
C reconstruction is available for ARM.

    build/reverseme funcs Demo.app --json
    build/reverseme func ./Demo main
    build/reverseme func ./Demo 0x100000310 --asm
    build/reverseme func ./Demo 0x100000310 --json
    build/reverseme entry sample.dll+0x1010
    build/reverseme xref sample.dll MyExport --json
    build/reverseme calltree ./Demo _main --depth 2
    build/reverseme callpath libsample.so Start MyFunction

Mach-O uses executable sections, LC_MAIN, LC_FUNCTION_STARTS and symbols.
Both `main` and `_main` resolve the usual Darwin symbol. Sizes inferred from
adjacent starts can include padding. PE uses the entry point, executable
exports and unwind records. ELF uses defined function symbols and the entry
point. `funcs --json` reports zero when the length is unknown. In that case
`func` previews up to 256 bytes bounded by section end and known starts.

### CLI, desktop and MCP integration

Mach-O and linked ARM ELF files use the same loader for navigation,
image tables and indexing. The registered module name in a project profile
also works. Use a path when two modules share a name.

    build/reverseme triage Demo.app --json
    build/reverseme sections Demo.app --json
    build/reverseme imports Demo.app --json
    build/reverseme exports Demo.app --json
    build/reverseme strings Demo.app --min 6 --json
    build/reverseme explain Demo.app main --json
    build/reverseme readstatic Demo.app main 16
    build/reverseme index Demo.app
    build/reverseme sql Demo.app "SELECT display,size FROM functions ORDER BY size DESC LIMIT 10" --json
    build/reverseme gui Demo.app

The index is a content-keyed SQLite file. Use `index --force` to refresh it.
Without an index, `sql` builds the needed tables in memory. Supported tables
are `meta`, `sections`, `functions`, `names`, `imports`, `exports`, `strings`,
`string_refs`, `import_refs` and `xrefs`. Queries are read-only. Function and
reference addresses use RVAs. Import addresses are known stub RVAs or null.
String references cover adjacent ARM64 ADRP and ADD pairs. String scanning
covers printable ASCII and its UTF-16LE representation. `readstatic` requires
the requested bytes to fit in one file-backed section.

### Discovering Swift types and Objective-C calls

For Mach-O, search `funcs` by Swift type name, then use the qualified name
with the `swift:` prefix to select a unique metadata accessor. For example,

    build/reverseme funcs Demo.app Point --json
    build/reverseme explain Demo.app swift:Demo.Point --json
    build/reverseme callers Demo.app swift:Demo.Point

`explain` shows the type and its named fields or enum cases for a descriptor,
its accessor or a direct caller. It also lists verified Objective-C selector
stubs called by the function. Assembly and JSON annotations identify calls
to known Swift metadata accessors even when C reconstruction fails.

Four additional SQL tables support discovery. Addresses are RVAs.

    SELECT t.qualified, t.kind, f.ordinal, f.name, f.byte_offset, tohex(t.accessor_rva)
    FROM swift_types t JOIN swift_fields f ON f.type_rva = t.rva
    WHERE f.name LIKE '%point%' ORDER BY t.qualified, f.ordinal;

    SELECT t.qualified, w.role, tohex(w.func_rva), w.shared
    FROM swift_witnesses w JOIN swift_types t ON t.rva = w.type_rva
    WHERE w.role = 'initializeWithCopy';

    SELECT s.name, tohex(x.src_func), tohex(x.src_rva)
    FROM objc_selectors s JOIN xrefs x ON x.dst = s.stub_rva
    WHERE s.name LIKE 'setObject%';

Run `index` once to persist these tables when upgrading an older index.
Without a current index the CLI reads the image directly. Type lookup
uses direct entries in `__swift5_types`. Missing reflection data and indirect
parent contexts can leave names incomplete. Field ordinals describe record
order only. They do not establish byte offsets. Selector names identify
messages and leave the receiver class unresolved.

### Swift struct offsets

For fixed-layout Swift structs, `swift_types.metadata_rva` identifies the
metadata record and `byte_size` gives the value size. `swift_fields.byte_offset`
and the corresponding field in `explain --json` give the byte displacement.
Unknown values remain null. Recovery requires a non-generic struct in a
data segment's `__const` section, a local value witness table, matching
field counts and a strictly increasing offset vector within the value size.

On ARM64, `func --types` uses Swift value witness tables to identify
arguments to routines that copy, move or destroy a value or handle its
single-payload enum tag. The `swift_witnesses` table lists local functions
associated with known struct layouts. A function seen in multiple roles
or for different descriptors has `shared = 1` and supplies no automatic
argument hint. Buffer copies are also excluded from inference.

For a direct call or tail call to a recognized witness, ReverseMe traces
each value pointer back to the caller's incoming registers. A single hop
is supported. The origin must agree across incoming paths and have no
remaining displacement. Conflicting type evidence leaves the argument
untyped. JSON `swift_arguments` records the argument, type, metadata RVA
and source of each inference, even for assembly output. The generated C
uses an opaque struct pointer for a forwarded argument with no observed
member accesses. Static analysis can miss sharing through external tables.

When you know an argument points to a particular struct, use the following
syntax. The second example selects a descriptor by hexadecimal RVA when
several types share the same qualified name.

    build/reverseme func Demo.app sum --swift-type a0=Demo.Point --json
    build/reverseme func Demo.app sum --swift-type a0=@0x1234 --asm

The option enables `--types` and accepts one hint per argument from `a0`
through `a7`. It labels fixed accesses that start at a named field and fit
before the next offset or the end of the struct. Padding can be present in
that interval. The instruction supplies the access width. An explicit hint
overrides automatic inference for that argument. JSON `field_types` includes `swift_type`, `swift_field`
and `metadata_rva` for matching accesses.

Triage reports the selected image, entry, section permissions and symbol
counts. It does not verify code signatures. Symbol lists depend on available
symbol tables and can be incomplete for stripped binaries. `explain` reports
section and file offsets, direct calls, callers and recognized strings.
PE-specific views, whole-program type recovery and global writer analysis
remain limited to the backends that implement them.

The desktop GUI opens these images through the same profile and index.
`func --raw` prints instruction offsets and bytes. Adding `--json` produces
GUI instruction records as JSON Lines. For a single JSON object with
annotations, use `func --asm --json`. A successful `func --linemap` emits
sparse line and reverse mappings. Ambiguous statements can be unmapped.
`func --types` infers ARM64 argument layouts from loads and stores. It
tracks register copies and constant displacements across branches, keeping
an alias at a join only when all paths agree. Reconstructed C uses packed
pointer parameters with explicit padding. Overlapping fields share byte
storage. The body retains integer addresses and byte copies to preserve
unaligned accesses. Layouts describe the observed bytes in one function.
They do not establish source names, signedness or the full object size.

With `--json --types`, `signature` contains the recovered C declaration
or null. Each `field_types` entry gives the base argument, byte offset,
width in bytes, inferred type, access mode and overlap flag. The text
summary remains available in `inferred_fields`. For register-indexed loads
and stores, `indexed_accesses` reports the instruction VA, argument base,
constant byte displacement, index register, extension, scale, width and
access mode. A runtime index does not establish a fixed field offset.
For MCP, register the image by filename for tools such as `triage` that
require a module name.

### Reading ARM results

`func` accepts one name, hexadecimal RVA or VA. Without a target it uses
the entry point. The integer lifter supports fixed stack slots, paired
register saves, selected loads and stores, simple forward conditionals,
and direct calls with inferable signatures. For ARM64, it can resolve a
`blr` when the register holds a known function address built by `adr` or
`adrp`, optionally followed by immediate additions and register copies.
The disassembly keeps the original `blr`. This inference is local to C
reconstruction and does not add edges to the direct call graph.

For ARM64 integer functions without calls, the lifter can also emit labels
and conditional jumps for loops and multiple return paths. Check inferred argument types
and return widths against the assembly, especially for multi-register returns.
For selected Swift runtime calls the recovered C names external
`rm_swift_*` helpers. They model register effects for analysis. Supply
implementations for these helpers to run the C in a test harness.

| Exit | `func --json` status | Meaning |
|---|---|---|
| 0 | `reconstructed_c` | C with an inferred signature |
| 0 | `assembly` | Explicit `--asm` request succeeded |
| 2 | `decode_error` or CLI error | Invalid input or incomplete decoding |
| 3 | `assembly_fallback` | C unavailable, see `reason` and `failing_va` |
| 0 or 3 | `jump_table` | Indexed data, exit 0 with `--asm` and 3 otherwise |
| 4 | `unknown_signature` | No reliable signature, including untyped bare returns |

Use `--json` for batch analysis. The `instructions` array is present even on
successful C reconstruction. Fallbacks have `c: null`. Complex control flow,
indirect calls and unresolved Swift runtime signatures still limit recovery.
When a callee blocks reconstruction, `failure_calls` lists each direct
call from the requested function to the failing callee. Each entry contains
the call instruction VA in `site` and the destination VA in `callee`.
`failing_va` can therefore be outside the requested function. The list
is empty for a local failure, a successful lift or an assembly request.

`xref` lists direct call sites and known tail branches. `callers` and
`callees` group by function. `calltree` expands callees or, with `--in`,
callers. `callpath` searches up to `--max-depth` hops (default 12).
Missing boundaries, indirect calls and data references leave gaps.
ARM64EC and live ARM debugging are unsupported.

Some Mach-O function starts point to embedded jump tables. When the dispatch
pattern and all target offsets agree, `funcs --json` keeps the address and
marks it with `"kind":"jump_table"`. Inspect it with `func --asm --json` for
the owner, dispatch address and ordered targets. The owner's indirect branch
also includes `switch_targets`. Repeated destinations retain their indices.
ARM64 also recognizes bounded unsigned halfword tables in read-only
Mach-O sections. The decoder checks the table extent and every destination
against the owning function, even when C reconstruction fails. If the
bounds check and all arms can be lifted, the C output uses a `switch`.
Indices with a common destination share a case body.

### Swift calling conventions

A bare ARM64 `ret` normally leaves the signature unknown. ReverseMe can
identify a no-op Swift enum projection when the corresponding value-witness
table has valid function slots, size, stride, enum flags and a matching
metadata backpointer. Its C declaration includes the value and metadata
pointers. The original instruction remains visible in assembly mode.

On ARM64 Mach-O, `resultX8` models an indirect result pointer saved from
x8 and used as a store destination. A forwarding tail call can pass it
through. The normal C prototype makes this hidden input explicit.

For synchronous ARM64 Mach-O functions, `incomingX20` represents a value
read from x20 before the function assigns it. ReverseMe looks for a Swift
symbol or import, or evidence that a caller supplied a 64-bit value. A
stripped leaf may therefore have a signature when reached through a caller
and still fall back when inspected alone. A register save by itself does
not add a parameter. An Observation mutation call that supplies a known
closure address in x2 can also establish the closure’s x20 capture.
Tagged async frames keep their separate error input.

If a nested Swift observer cannot be lifted, ReverseMe can recover a
caller that uses the observer for side effects. It checks the observer’s
initial register reads and the caller’s supplied context. These calls
appear as external `rm_effect_*` helpers. The JSON `inferred_calls` array
records the call site, callee VA and model kind, including calls inside
dependencies. An inferred interface describes the inputs used by the
caller. It does not reconstruct the observer body. A caller that needs
an unresolved result still falls back to assembly.

The lifter tracks byte and halfword stack spills at their stored width.
A wider reload after an overlapping write falls back to assembly.
For fixed frames with address-taken locals, recovered C uses an aligned
buffer so a helper can update a slot before the caller reloads it.
Selected Swift metadata accessors return a two-word `struct rm_metadata`
that exposes the value in x0 and its state in x1. An explicit four-word
return sequence can produce `struct rm_words4` with fields x0 through x3.
These structures describe the register interface.

On ARM64 Mach-O, imports without code stubs can report their non-lazy
pointer slot. ReverseMe checks this slot for Darwin stack helpers before
modeling recognized dynamic allocations as aligned variable-length arrays.
Swift localization helpers model indirect results, copies and destruction.
Value-witness calls require matching metadata and a recognized table slot.

### Swift async code

`cancellation_sites` distinguishes the Swift throwing check (error in x21)
from the Boolean getter (result in w0). An immediately following recognized
branch supplies `branch_if` and `destination`. The inferred MainActor helpers
model metadata, shared instance lookup and the two-word executor result.

For a recognized lazy witness-table cache, the C output uses a relaxed
atomic load. On a miss, it uses a fixed metadata address, calls a recovered
local accessor or uses `rm_swift_requestMetadata` for an indirect accessor. The result of
`rm_swift_lookupWitness` is published with a release store. Fixed caches
require matching load and store addresses. Rebind those virtual addresses
to host storage before running recovered C. This model assumes a two-input
lookup without additional generic arguments. Other helpers model Observation
access, error extraction, string comparisons and bridge object ownership.

For ARM64 Mach-O, ReverseMe checks both the selector reference and the
`_objc_msgSend` import before labeling a selector stub in assembly and JSON.
The C output models `setBool:forKey:`, `setObject:forKey:` and
`removeObjectForKey:` as void calls. These signatures assume the usual
Foundation conventions. The receiver's class remains unknown.
For Swift JSON encoding, `rm_swift_encodeJSON` returns the two words of
Data from x0 and x1 and the error from x21. The generated C requires
host implementations of these helpers.

For a recognized Swift async closure dispatch, the C output uses
`rm_swift_invokeClosure(entry, context, capture)`. The entry comes from a
signed offset relative to a closure descriptor. The child context in x22
holds the parent and resume address, and x20 carries the capture. A return
through the second word of the current context can appear as
`rm_swift_resume(entry, context)`. These helpers model the transfer for
analysis and leave the destination body and additional arguments unresolved.

ARM64 reconstruction can follow nested branches with calls and stores,
including backward jumps into shared code. Each path keeps its own
registers and stack spills. Shared tails can appear more than once in
the C output. A counted scan with a single loop-carried counter can use
a backward jump, including scans that call selected Swift helpers. Other
cycles stop branch expansion. The limits are 512 splits and 32 pending
conditional branches per function. Unsupported paths and
incompatible return widths cause assembly fallback for the entire function.

Both `func --json` and `func --asm --json` report the same frame metadata.
For tagged ARM64 frames, `context_accesses` lists reads and writes through
the Swift context and its parent, with byte widths and inferred register
roles. `continuation_candidates` records code addresses used in a task
switch or saved beside the context. The condition, when available, refers
to the incoming x20 value. `other_code_references` retains unresolved code
addresses and possible synchronous call arguments. These are static
inferences and can miss paths, especially after indirect transfers.

`xref --json` reports incoming Swift references separately in
`continuations`. The site and use fields in that list are RVAs. Use
`--direct` to omit continuations. The call graph follows direct edges only.

For field and enum labels, pass `func ./Demo main --asm --annotations notes.json`.
Use a JSON array like the following. The addresses here are illustrative.

```json
[
  {"va":"0x100000330","label":"Color.blue","source":"debug symbols"},
  {"slot":"0x100004008","label":"View.title","source":"Objective-C ivar list"}
]
```

A `va` labels only the instruction at that virtual address. A `slot` labels
the use of an ivar offset slot in an adjacent ARM64 ADRP and load or ADD
pair, even if the stored offset is zero. Labels are supplied by the caller.
They appear with their sources in assembly and in each affected JSON
instruction's `annotations` array. They do not change C reconstruction.

Use `elf libsample.so --dis MyFunction` for standalone ELF disassembly,
including relocatable objects. Odd ARM addresses select Thumb mode.
Local builds use the release Capstone decoders when vendor sources are
present. Custom `RM_CAPSTONE_DIR` builds need ARM and AArch64 enabled.
Run `bash tests/arm.sh`, `bash tests/macho.sh`, `bash tests/arm_flow.sh`,
`bash tests/arm_indirect.sh`, `bash tests/arm_indexed.sh`, `bash tests/arm_types.sh`, `bash tests/swift_arm64.sh`,
`bash tests/swift_abi.sh`, `bash tests/swift_foundation.sh`, `bash tests/swift_discovery.sh`,
`bash tests/swift_witnesses.sh`, `bash tests/swift_closure.sh`, `bash tests/swift_branches.sh` and
`bash tests/swift_inputs.sh` with Clang, LLD, LLVM tools and Python 3.
These tests build fixtures without a macOS SDK. Run `bash tests/arm_integration.sh`
to exercise the CLI and MCP. To include the desktop loader and parsers,
build the GUI library and run the headless check.

    cargo build --release --manifest-path gui/Cargo.toml --lib --bin reverseme-gui
    bash tests/arm_integration.sh build/reverseme --gui
