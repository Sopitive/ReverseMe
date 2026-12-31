// HelpRecipes2.cpp -- task recipes (`reverseme howto <id>`): checking a decompile,
// constants, library functions, struct layouts, switch cases, trait queries. Every command
// was run against haloreach.dll / reach_tag_test.exe; mylib.dll is a placeholder.
#include "help/HelpData.h"

namespace rmhelp {

void AddRecipes2(std::vector<Recipe>& v) {
    v.push_back({"decompile-check", "Decompile a function and check the output is correct",
        "decompile verify check correct wrong trust semantic ida ghidra compare side-by-side "
        "disassembly assembly raw listing",
R"RM(Goal: read a function as C, and make sure the C says what the machine code does.

1. Decompile (the dc engine, Hex-Rays style):
     reverseme func mylib.dll CreateWidget
   Look for: `// [dc] ... (decompiler bug)` = a block the structurer could not place (never
   silently dropped); `__asm { ... }` = an instruction the lifter does not model; `name?` =
   a guessed name; `sub_<VA>` = a function with no name yet.
2. Semantic check: run the machine code (under Unicorn) and dc's IR on the same seeded
   inputs and compare return value, calls with their arguments and memory writes:
     reverseme func mylib.dll CreateWidget --check
   `0x<RVA>: ok  (8/8 seeds compared, 0 mismatched)` = they agree. MISMATCH prints the
   first difference (which call, which argument, which bytes). `uncheckable` = no seed
   could be compared. Needs libunicorn 2 (help environment: REVERSEME_UNICORN).
3. Lift audit: every decoded instruction must land in exactly one block (exit != 0 if not):
     reverseme func mylib.dll CreateWidget --verify
   `3 blocks, 16 insns (46 bytes), 16 lifted, 0 unsupported  OK`.
4. Look at the instructions themselves (annotated disassembly; --raw selects the legacy
   engine by itself):
     reverseme func mylib.dll CreateWidget --raw
   Each line: `+0x<offset>  <bytes>  <instruction>`; rip operands are annotated with
   `; -> +0x<RVA> <section> <name|"string">`. --around 0x<addr> --ctx 20 prints a window.
5. Side by side with IDA's and Ghidra's pseudocode (when their output is cached under
   .reverseme/ref or REVERSEME_REF_DIR), with a per-metric score:
     reverseme compare mylib.dll+0x1A30 --side-by-side --no-fetch
   Without a reference the IDA/Ghidra columns say `// (no reference)`.

Worked example (reach_tag_test.exe, the Halo: Reach tool build)
     reverseme func reach_tag_test.exe object_create
       __int64 __fastcall object_create(__int16 a1, int a2, char a3)
       { ... v1 = sub_1403D1F20(a1, a2, a3); if ( v1 == 0 ) return 0; ... }
     reverseme func reach_tag_test.exe object_create --check
       0x678780: ok  (8/8 seeds compared, 0 mismatched)
     reverseme func reach_tag_test.exe object_create --verify
       0x678780: 3 blocks, 16 insns (46 bytes), 16 lifted, 0 unsupported  OK
     reverseme compare reach_tag_test.exe+0x678780 --side-by-side --no-fetch
       // reach_tag_test.exe+0x678780  dc vs ida   composite  85.3 | callees R 1.00 ...
       == ReverseMe (dc) ===...  | == ida ===...  | == ghidra ===...

If it does not work
  - Different parameter counts or types than IDA are common and not necessarily wrong;
    --check is the ground truth for behaviour. `params DIFF` in compare's header is a
    prototype difference, not a behaviour difference.
  - Pointers print as __int64 and fields as *(T *)(a1 + 0x10): add --types to print
    struct types from the whole-program type database (howto struct-layout).
  - --verify is usually about a second, but a function that pulls in a big callee tree
    can take tens of seconds.
  - `--engine legacy|dc` may go anywhere on the line; --raw alone already selects legacy.

See also: help func, help compare, help decompiler, howto struct-layout
)RM"});

    v.push_back({"find-inlined-code", "Find code the compiler inlined (and who inlines a helper)",
        "inline inlined inlining helper template copy repeated expansion bitstream small function body macro",
R"RM(Goal: a function's body repeats the same dozen lines (a bitstream write, a refcount update, a
bounds check): that is a small function the compiler pasted in. Find which function, and every
other place it was pasted.

1. The inlined bodies inside one function:
     reverseme inlines mylib.dll 0x75508
   Rows: `<fn> +0x<start>..0x<end>  inlines <template> (M of L insns, S skipped; rcx<-rsi | rax->eax)`.
   <template> is a function of the module whose instructions the region repeats; the bindings show
   which of the caller's registers it reads and where its result went.
2. Who else inlines that helper (the callers it no longer has):
     reverseme callers mylib.dll 0x16EF8          (real callers first, then "likely inlined")
     reverseme inlines mylib.dll --of 0x16EF8
3. `func` marks the conf 2 regions in its output as `// inlined: sub_X (...)` above the first
   statement they produced; REVERSEME_DC_NO_INLINES=1 hides them.
   In a source tree (`emit`) the same blocks carry `/* RM:inlined sub_X ... */`, and copies that are plainly the
   helper's own statements are calls of one `sub_X__inl` (help emit, "Inlined helpers").
4. A body every caller inlined has no function to name; look for regions repeated across the module:
     reverseme inlines mylib.dll --clones
   Rows `repeats the region at <fn>+0x<rva>` name the first copy. Treat these as leads (about 45%
   are real inlines; the rest are repeated macros and idioms).
5. In SQL (every site, joinable with functions and xrefs):
     reverseme db mylib.dll --inlines
     reverseme sql mylib.dll "SELECT template_name, count(*) FROM inline_sites WHERE conf >= 1 GROUP BY template ORDER BY 2 DESC LIMIT 20"
Confidence: conf 2 was right 80-95% of the time against the PDB's own inline records, conf 1 65-90%
(best on link-time, LTCG, code). The scan misses regions the optimiser rewrote beyond recognition (about 70% of the real sites in
the test corpus; the larger and call-heavy the helper, the more likely it is found).

See also: help inlines, help func, help sql, howto find-by-constant
)RM"});

    v.push_back({"find-by-constant", "Find a function by a constant or magic value",
        "constant magic number immediate value fourcc hash crc tag signature bytes pattern "
        "search grep imm bytesearch dgrep",
R"RM(Goal: you know a number the code uses (a magic, a FourCC tag like 'weap' = 0x77656170,
a hash, a size, an error code) and want the functions that use it.

1. Functions whose instructions use that immediate (from the index, under a second):
     reverseme digest mylib.dll --where imm:0x77656170 --list
   Rows: `//   mylib.dll+0x<RVA>  <name>  <size> bytes`; the header says how many of all
   functions match. Write numbers with 0x; a bare word is read as a name.
2. Raw bytes anywhere in the file (code AND data; little-endian, so 0x77656170 is
   "70 61 65 77"; ?? = any byte, 4? = one nibble):
     reverseme bytesearch mylib.dll "70 61 65 77"
     reverseme bytesearch mylib.dll 0x180A28D00
   Rows: `rva 0x<RVA>  va 0x<VA>  (code|data)`. A single 0x<value> is ALWAYS searched as an
   8-byte value (a pointer, a vtable address): for a 4-byte constant give the bytes as in
   the first line. Turn a code hit into its function:  reverseme entry mylib.dll 0x<VA>
3. Search the decompiled text (slow on a whole binary: scope it with --name):
     reverseme dgrep mylib.dll "0x77656170" --name Widget --max 20 --jobs 16
   Prints each matching function, then `>` the matching pseudo-C lines.
4. Who passes it as an argument (and how often each value is passed):
     reverseme callsites mylib.dll CreateWidget --histogram

Worked example (reach_tag_test.exe, the Halo: Reach tool build; 'weap' = weapon tag)
     reverseme digest reach_tag_test.exe --where imm:0x77656170 --list
       // digest --where imm:0x77656170  ...:  287 of 102268 function(s) match ...
       //   reach_tag_test.exe+0x1A5FE0   player_set_respawn_weapon    400 bytes
     reverseme bytesearch reach_tag_test.exe "70 61 65 77"
       // bytesearch reach_tag_test.exe: 466 hit(s) for a 4-byte pattern
         rva 0x1A6029   va 0x1401A6029   (code)
     reverseme entry reach_tag_test.exe 0x1401A6029
       // Function : player_set_respawn_weapon ...  is +0x49 into it
     reverseme dgrep reach_tag_test.exe "0x77656170" --name player_ --max 3 --jobs 16
       player_set_respawn_weapon  (reach_tag_test.exe+0x1A5FE0)
         >     lVar6 = sub_1400EE120(0x77656170 /* 'weap' */, p3); ...

If it does not work
  - imm: matches instruction immediates only. A constant loaded from .rdata (floats,
    64-bit values, tables) is data: use bytesearch, then xrefdata on the data address.
  - Compilers rewrite constants: x * 8 becomes a shift, a range check becomes `lea eax,
    [rcx-N]`; a switch on N uses the case range, not N (howto switch-cases).
  - dgrep over a whole binary takes minutes; it says how many functions it scanned.

See also: help digest, help bytesearch, help dgrep, help callsites, howto find-by-traits
)RM"});

    v.push_back({"work-with-templates", "Work with C++ template instantiations (families, readable names, name transfer)",
        "template templates instantiation c++ stl std vector string map unique_ptr lambda scalar deleting destructor "
        "icf comdat folded family cluster transfer unnamed names compact",
R"RM(Goal: a binary has thousands of template instantiations (std::vector<T>::push_back,
c_static_array<s_item,64>::get, ...). Read them, group them as a family, and name the
unnamed ones from the named ones.

1. Names are already shorter: std::basic_string<char,std::char_traits<char>,std::allocator<char>>
   prints as std::string, std::vector<T,std::allocator<T>> as std::vector<T>, `class `/`struct `
   words are gone and a scalar deleting destructor reads `delete Foo<T>`. The stored spelling:
     reverseme names mylib.dll resolve "std::string::append"
   Look for: `// full: std::basic_string<char,...>::append` under the row (the stored name).
   Any verb prints stored names with --full-names (or REVERSEME_FULL_NAMES=1).
2. See the families (one row per template, with how many functions instantiate it):
     reverseme templates mylib.dll
   Rows: `c_static_array<…>  arity 2  41 inst  sizes 12-48  get(41) set(12) ...`. Instances
   come from names, library-signature hits (decorated names are demangled in-tool) and the
   virtual functions of RTTI template classes (they need no name).
3. All instantiations of one template or one member:
     reverseme templates mylib.dll --instances c_static_array::get
   Header `c_static_array::get: 41 instance(s), sizes 12-48 bytes`; rows give the rva, the
   code size, where the instance came from and its concrete arguments.
   names list --template std::vector lists the named members of a template.
4. Same code, different constants: find clusters with a name in them:
     reverseme templates mylib.dll clusters --template --names --top 10
   `N fn  I insns  K named  U unnamed  V varying const(s)`: the U unnamed functions are the
   same code as the named ones up to constants, registers and callees.
5. Name them (measure first; it never writes without --apply):
     reverseme templates mylib.dll transfer --holdout 50
     reverseme templates mylib.dll transfer --list
     reverseme templates mylib.dll transfer --apply --dry-run
     reverseme templates mylib.dll transfer --apply
   Proposals look like `c_static_array<?,64>::get`: the template and member are certain
   where the cluster is; an argument is filled only when the code shows it (a constant equal
   to the value, a struct size that one known type has, the same callee, the RTTI class).
   `?` slots stay unknown (confidence low, printed with a trailing ?). Struct sizes come from
   your user types (types import) and --type-sizes sizes.json.
6. Several names on one address (the linker folded identical instantiations):
     reverseme func mylib.dll "A<int>::f"
   A comment above the code lists `// also: A<unsigned>::f, ...`.
7. Query it: tables templates and template_instances:
     reverseme sql mylib.dll "SELECT name, arity, n_instances FROM templates ORDER BY 3 DESC LIMIT 10"

Worked example (a C++ test DLL built with MSVC; tests/templ/fixture/)
     reverseme templates tpl_fixture.dll --instances fx::Stack::push
       fx::Stack::push: 12 instance(s), sizes 40-101 bytes
     reverseme templates tpl_fixture.dll transfer --holdout 50
       template+member correct: 22 / 22, no argument wrong, 22 low-confidence proposals

See also: help templates, help names, help sigs, help classes, howto library-functions
)RM"});

    v.push_back({"library-functions", "Identify statically linked library functions (CRT, STL)",
        "library crt stl msvc runtime flirt signatures sigs memcpy memset identify libc "
        "statically linked unknown functions",
R"RM(Goal: name the C runtime / STL functions linked into the binary so you can skip them,
the way IDA's FLIRT does: byte signatures with relocations masked.

1. See which signature sets are available:
     reverseme sigs stats
   Rows: `<set>  N sig(s) ... toolset 14.29... from <lib>`. Sets are .sig files found in
   sigs/ next to the executable, .reverseme/sigs/ and REVERSEME_SIGDIR. `no .sig files
   found` = none of those folders exist; set REVERSEME_SIGDIR to the sigs/ folder.
2. Match them against the binary (read-only):
     reverseme sigs mylib.dll match --list
   Header: `N named; ... rejected by a reference, ... ambiguous (several names still fit),
   ... too weak`. Rows: `+0x<RVA>  <name>  <set>  len <bytes>  conf <n>`;
   `[has name: X by proj]` = the function already has a name (it is never overwritten).
   Ambiguous and short matches are left unnamed on purpose (precision first).
   --lib 'msvc14.29-*' restricts to some sets.
3. Store the names (by=sig:<set>, the weakest real name; any later import replaces it):
     reverseme sigs mylib.dll match --apply --dry-run
     reverseme sigs mylib.dll match --apply
   `--dry-run: nothing written (N record(s) would go to <store>/<sha16>.jsonl)`.
4. Check and undo:
     reverseme names mylib.dll list --by sig:msvc14.29-msvcrt
     reverseme sigs mylib.dll clear --dry-run
5. Names the binary carries itself (exports) and imported functions:
     reverseme exports mylib.dll
     reverseme imports mylib.dll

Worked example (haloreach.dll, Halo: Reach; sets from the release's sigs/ folder)
     reverseme sigs stats
       msvc14.29-msvcrt     901 sig(s) ... from msvcrt.lib
       // 7 set(s), 2605 signature(s)
     reverseme sigs haloreach.dll match --list
       //   63 named; 109 byte match(es) rejected by a reference ..., 580 ambiguous ...
         +0x10C9C    std::allocator<wchar_t>::deallocate   reach-crt   len 62    conf 1
     reverseme sigs haloreach.dll match --apply --dry-run
       // apply: 18 new, 0 re-signed, 0 unchanged, 33 kept (function already has a ...)
     reverseme names haloreach.dll resolve 0x10C9C        (after --apply)
       0x10C9C  -> +0x10C9C (VA 0x180010C9C)  std::allocator<wchar_t>::deallocate
                   [store:sig:reach-crt conf=med]

If it does not work
  - Few matches: signatures only fit the compiler version they were made from (the
    shipped sets are msvc14.16-* = VS 2017 15.9 and msvc14.29-*); a binary built with
    another toolset matches less. `reverseme resources <module> rich` shows which
    build linked it (27050 = 14.16). Make a set from the
    libraries the binary was linked with: `reverseme sigs make --lib <set> <x.lib>...`,
    or from a binary whose functions are named:
    `reverseme sigs make <module> --from-names --lib <set>`.
  - --by in `names list` is an exact match: give the full sig:<set> value.

See also: help sigs, help names, howto import-names, howto rename-and-tag
)RM"});

    v.push_back({"struct-layout", "Recover a struct layout and the types of a function",
        "struct layout type types fields members offsets class size recover typedef header "
        "prototype parameters object",
R"RM(Goal: turn `*(_DWORD *)(a1 + 0xB18)` into a struct with fields, and see which functions
take that struct.

1. The whole-program type database: a function's prototype, and the inferred struct type
   of each pointer parameter with its fields:
     reverseme types mylib.dll show CreateWidget
   Prototype line: `__int64 0x<RVA>(c_widget_2 * a1)`; then per type
   `<name>  [rtti <class>]  size 0x<n> exact, N field(s)`, `from param 1 of <fn>` (where the
   evidence came from) and rows `+0x<off>  <type> field_<off>  r<reads> w<writes>`.
   The first run on a binary builds the database (seconds to minutes; cached afterwards).
2. One type by name, the biggest types, or all of them as a C header:
     reverseme types mylib.dll show c_widget_2
     reverseme types mylib.dll list --max 20
     reverseme types mylib.dll header --out types.h
3. Decompile with those types (`a1->field_B18` instead of casts):
     reverseme func mylib.dll CreateWidget --types
4. Pool the field accesses of several functions that share the object (e.g. the methods
   of one class, from `class`), offset by offset:
     reverseme digest mylib.dll 0xBDD730 0xBDE5B0 0xBDDA00 --group-by field
   Per offset: size (b/w/d/q), `written by N fn(s)`, `read by`, `w:` / `r:` sites,
   `[BIT OPS SEEN -> likely a bitmask]`.
5. Every access to one field in one function, and what each read value is used for:
     reverseme fieldio mylib.dll 0xB18 --in CreateWidget

Worked example (reach_tag_test.exe, the Halo: Reach tool build)
     reverseme types reach_tag_test.exe show 0xBDDBE0
       __int64 0xBDDBE0(c_http_post_stream_2 * a1)
       c_http_post_stream_2  [rtti c_http_post_stream] size 0xDEC exact, 10 field(s)
         +0xB10   void * field_B10      r1 w2
         +0xB18   _DWORD field_B18      r3 w0
     reverseme func reach_tag_test.exe 0xBDDBE0 --types
       __int64 __fastcall sub_140BDDBE0(c_http_post_stream_2 *a1)
       { ... if ( a1->field_B18 != 2 ) { a1->field_B10 = 0; return 1; } ... }
     reverseme digest reach_tag_test.exe 0xBDD730 0xBDE5B0 0xBDDA00 0xBDDBE0 \
         --group-by field
       +0xB10    q  written by 2 fn(s)/3 site(s),  read by 1 fn(s)/3 site(s) ...

If it does not work
  - Field names are field_<offset>: the database infers layout, not names. Write your own
    struct from it and import it (howto user-types), and record findings with `tag --note`
    (howto rename-and-tag).
  - A type that merged unrelated objects shows a huge size and many fields; trust types
    marked [rtti ...] (anchored to a C++ class) most.
  - For engine tag structures in a tool build (Halo: tag groups), `tagdefs` prints the
    layout with real field names from the binary's own reflection data.

See also: help types, help digest, help fieldio, help tagdefs, howto field-access,
howto class-vtable
)RM"});

    v.push_back({"user-types", "Import your own struct header and apply it to functions, globals, TLS",
        "user types import header struct apply retype set-arg set-ret set-global set-local tls "
        "thread local check conflicts packed pragma pack static_assert my structs names fields",
R"RM(Goal: decompile with YOUR structs and field names (`a1->absolute_index`,
`tls->players->data[a1].unit_handle`) instead of offsets, and find where the code disagrees.

1. Write the structs as packed C (or the JSON form) and import them for this build:
     reverseme types mylib.dll import mytypes.h
   Look for: `N struct(s), N field(s) ...; N assert(s) checked, 0 mismatch(es)`. Accepted:
   #pragma pack(push, 1), `uint8_t _pad_<hex>[N]` gaps (never printed), stdint scalars, float,
   pointers (`struct s_x *`), 1-2D arrays, nested structs and arrays of them, anonymous
   unions/structs, `struct s_base base;` first (a derived type). #define NAME <number> works
   in array sizes; #include, comments and prototypes are skipped. Every _Static_assert(sizeof /
   offsetof ...), *_ASSERT_SIZE(T, N) and *_ASSERT_OFFSET(T, f, N) is checked; a mismatch
   refuses the import (--force stores anyway). Re-importing replaces only this build's types.
2. Apply them (one at a time, or a JSON / CSV file of many):
     reverseme types mylib.dll set-arg data_iterator_next a1 "struct s_data_iterator *"
     reverseme types mylib.dll set-ret data_iterator_next "void *"
     reverseme types mylib.dll set-global 0xC9FAE0 "struct s_render_window"
     reverseme types mylib.dll set-local data_iterator_next v4 "char *"
     reverseme types mylib.dll set-tls-block 0xC17B18 "struct s_tls *"
     reverseme types mylib.dll apply retype.csv
   CSV: a header row naming the columns kind,fn,arg,var,type (kind arg|ret|global|local|tls;
   arg is a1/a2 or 1-based). `types mylib.dll applied` lists everything; `unset` removes.
3. Decompile: user types print without --types (and win over inferred ones with it):
     reverseme func mylib.dll data_iterator_next
   Look for: field names, `p->arr[i]`, `base[i].field`, locals typed from fields and calls,
   `tls->field` for the TLS block. A raw `*(_DWORD *)((char *)a1 + 0x10)` on a typed pointer
   means the offset is not a member (padding / past the end): extend the struct.
4. Find accesses that disagree with your layout (wrong width, inside a member, past the end):
     reverseme types mylib.dll check --max 50
     reverseme types mylib.dll check data_iterator_next --undeclared
5. Whole binary: `decompile-all` + `emit` write the structs into types.h, type the
   prototypes and declare typed globals as a union of the raw bytes and your type.

Worked example (haloreach.dll, Halo: Reach)
     reverseme types haloreach.dll import haloreach_types.h
       // types haloreach.dll import haloreach_types.h: 20 struct(s), 105 field(s), 1 typedef(s);
       15 assert(s) checked, 0 mismatch(es)
     reverseme types haloreach.dll set-tls-block 0xC17B18 "struct s_tls *"
     reverseme func haloreach.dll 0x9F3F8
       a1->owner_thread_index = tls->thread_index;
     reverseme func haloreach.dll 0x5092C
       v1 = tls->players->data[a1].unit_handle;

If it does not work: a type name in set-* must be one you imported (`types <m> user-header`
prints them). Names are per build: another build of the binary does not see them. `func
--no-user-types` prints without them; `--no-name-locals` keeps vN for locals (they are named after the member
they are loaded from where user types apply); `--propagate-types` types the arguments of callees nobody typed. See docs/TYPES.md "User-supplied types".
See also: help types, howto struct-layout, help func
)RM"});

    v.push_back({"switch-cases", "Find where a tag, enum or message value is handled (switch cases)",
        "switch case jump table enum dispatcher handler message id opcode command value arm "
        "cases histogram tag",
R"RM(Goal: you have a value (an enum, a message id, a tag) and want the code that handles it:
the switch arm for that case, or the call sites that pass it.

1. A function's switches: case value -> arm address range -> what the arm does:
     reverseme cases mylib.dll HandleMessage
   Per dispatch: `switched value`, `bias` (case value = table index + N), `bound` (the
   `cmp` that limits it; `UNVERIFIED` when the compiler left it out), then rows
     case    index    arm                      exit
     0x5     5        +0x4835B..+0x48361       ret  (2 insns)     or calls the arm makes
   `N target(s) are shared by more than one case` lists arms used for several values.
   Exit status 3 = the function has no jump-table switch (a chain of cmp/je is a switch in
   the source but not in the machine code: read it with `func`).
2. Which values are passed to a handler, and how often (constants only; loads are named,
   never guessed):
     reverseme callsites mylib.dll HandleMessage --histogram
     reverseme callsites mylib.dll HandleMessage --arg 1=0x5 --limit 10
   Histogram rows: `411 x  0x77656170  'weap'` (count, value, as text when printable).
   --arg N=V keeps sites passing V in argument N (1=rcx 2=rdx 3=r8 4=r9) and says how many
   sites were UNDECIDABLE.
3. Functions that compare against or use the value at all:
     reverseme digest mylib.dll --where imm:0x5 --where calls:HandleMessage --list
4. Read the arm: `func` prints the switch with its cases; for one arm's instructions use
     reverseme func mylib.dll HandleMessage --raw --around 0x<arm address> --ctx 10

Worked example (reach_tag_test.exe and haloreach.dll, Halo: Reach)
     reverseme cases reach_tag_test.exe 0x48356
       === dispatch #1  `jmp rcx` @ 0x140048359 (+0x48359)   raw: FF E1
         bias           : case value = table index + 0   (from `movsxd rax, ecx` ...)
         0x1            1        +0x48379..+0x4837F       ret  (2 insns)
     reverseme cases haloreach.dll 0x2DFC80
         bias           : case value = table index - 1   (from `lea eax, [rbx + 1]` ...)
     reverseme callsites reach_tag_test.exe 0xEE120 --histogram
       // 4882 direct call/jmp site(s); 4882 analysed
       arg 1: 189 distinct value(s)
              411 x  0x77656170  'weap'
              377 x  0x6F626A65  'obje'
     reverseme callsites reach_tag_test.exe 0xEE120 --arg 1=0x77656170 --limit 3
       // filter: arg 1 == 2003132784  ->  411 match, 4366 carry a DIFFERENT constant,
       //   105 UNDECIDABLE

If it does not work
  - `UNRESOLVED: indirect jump through memory ...` is a function-pointer / vtable dispatch,
    not a switch: howto virtual-call.
  - Any address inside the function works (cases finds the containing function).
  - 0 direct call sites for callsites: the handler is called through a table; `reach`
    shows where its address is stored.

See also: help cases, help callsites, help func, howto find-by-constant,
howto call-arguments
)RM"});

    v.push_back({"find-by-traits", "Find functions by what they do (digest --where traits)",
        "where trait query filter search functions calls writes reads imm string name size "
        "tag vcall global negate and query index",
R"RM(Goal: list the functions that, e.g., call X AND write field +0x1CC AND mention a string,
without knowing any of their names. Answers come from the persistent index (< 1 s).

1. One trait, names only:
     reverseme digest mylib.dll --where calls:CreateWidget --list
   Header: `// digest --where <traits>  [how each trait was read]:  N of M function(s)
   match`; rows `//   mylib.dll+0x<RVA>  <name>  <size> bytes`.
2. AND several traits by repeating --where; negate one with ! (quote it for the shell):
     reverseme digest mylib.dll --where calls:CreateWidget --where writes:0x1CC --list
     reverseme digest mylib.dll --where 'string:~widget.cpp' --where '!name:~widget' --list
3. The traits:
     calls:<fn>                 calls that function (name or 0x address)
     touches:0xOFF  reads:0xOFF  writes:0xOFF   accesses that field offset
     imm:N                      uses that immediate        vcall:+0xNN   virtual call slot
     global:<rva|name>          references that global     tag:X         carries your tag
     string:~text  string:/re/  references a matching string (also via assert records)
     name:~text    name:/re/    has a matching name (~ = substring, /re/ = regex, no case)
     size:>N                    bigger than N bytes        indirect:>N   > N indirect calls
   Numbers need 0x (or are decimal); a bare word is resolved as a name first.
4. Without --list you get the full digest of every match (calls, fields, globals, strings);
   cap it with --max N or --budget N, or keep one kind of fact with --select fields.
   --json gives the matches machine-readable.

Worked example (reach_tag_test.exe and haloreach.dll, Halo: Reach)
     reverseme digest reach_tag_test.exe --where calls:datum_get --where writes:0x1CC --list
       // digest --where calls:datum_get writes:0x1CC   [calls datum_get -> +0x83E20]
       //   [writes == 460 = 0x1CC]:  15 of 102268 function(s) match ...
       //   reach_tag_test.exe+0x1A4C70   player_reset    1813 bytes
     reverseme digest reach_tag_test.exe --where 'string:~players.cpp' \
         --where '!name:~player' --list
       // ...:  72 of 102268 function(s) match ...
     reverseme digest haloreach.dll --where 'name:/^Player_/' --where 'size:>2000' --list
       //   haloreach.dll+0x4A9C8    Player_Respawn     2923 bytes ...
     reverseme digest haloreach.dll --where calls:Player_SetUnit --where 'size:>1000'
       === DIGEST  haloreach.dll  (4 functions) ===
       ## Player_ApplyLoadoutState  (haloreach.dll+0x440A4)  [1190b] ...

If it does not work
  - The first query with a newly built reverseme rebuilds the index once (a progress
    line on stderr, a few seconds); that is expected.
  - Small offsets (writes:0x8) match thousands of functions: add another trait.
  - `name:` and `tag:` see the names and tags in YOUR store: an empty store finds nothing
    (help naming).

See also: help digest, help index, howto find-by-constant, howto field-access
)RM"});
}

} // namespace rmhelp
