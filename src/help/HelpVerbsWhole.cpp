// HelpVerbsWhole.cpp -- help entries (category: whole): decompile-all, emit, index, cachegc.
#include "help/HelpData.h"

namespace rmhelp {

void AddVerbsWhole(std::vector<VerbDoc>& v) {
    v.push_back({"decompile-all", "decompall", "whole",
        "decompile every function of a binary into a folder",
        "reverseme decompile-all <module> --out <dir> [options]\n",
        "<module>   the binary's file name (decompile-all does not take --dll; make the module\n"
        "           findable first, see `reverseme help modules`)\n",
        "--out <dir>, -o <dir>   output DIRECTORY (required; here --out is not a stdout\n"
        "                  redirect: use --out-file FILE to save what it prints)\n"
        "--jobs N          worker processes (default min(12, cores/2)); alias -j\n"
        "--sample K        only every K-th function (quick trial runs)\n"
        "--range a-b       only functions whose start RVA (or VA) is in a..b (hex)\n"
        "--list <file>     only the RVAs/VAs listed in <file>, one per line (# comments)\n"
        "--resume          skip functions already ok/fail in <dir>/status.jsonl\n"
        "--timeout S       kill a worker stuck on one function after S seconds (default 120)\n"
        "--no-warm         skip the warm phase (callee summaries computed first, by one worker)\n"
        "--types           decompile with the whole-program type DB; also writes types.h\n"
        "--no-user-types   ignore the user-supplied types (`types <m> import`; used by default)\n"
        "--propagate-types type the arguments of callees nobody typed from the user pointers their\n"
        "                  callers pass (derived once from the functions you typed, stored beside\n"
        "                  the user types; `func --propagate-types` documents the rule)\n",
        "Decompiles with the dc engine in forked worker processes. A worker that crashes or runs\n"
        "past --timeout is replaced and that function is recorded as crash/timeout, so one bad\n"
        "function never stops the run. Output uses auto names (sub_, qword_, unk_) on purpose:\n"
        "`emit` applies the current names later without re-decompiling.\n"
        "Whole haloreach.dll (33,568 functions): about 30 s warm, a few minutes cold.\n"
        "Exit: 0 ok (per-function failures are in status.jsonl), 1 bad options / no functions\n"
        "selected, 2 module not found or <dir> not writable, 3 analysis failed.\n",
        "In <dir>:\n"
        "  fn/<RVA>.c      one decompiled function per file\n"
        "  status.jsonl    one line per function:\n"
        "    {\"rva\":\"0x329E00\",\"status\":\"ok\",\"ms\":1.0,\"bugs\":0,\"asm\":0,\"bytes\":658,\"err\":\"\"}\n"
        "    status ok | fail | timeout | crash; bugs = `// [dc]` markers; asm = __asm blocks\n"
        "  meta.json       module, PE path, image base, function count, options\n"
        "  types.h         with --types\n"
        "stderr shows progress: `[decompile] done/total  fn/s  eta`. At the end stdout prints the\n"
        "totals per status and the output paths.\n",
        "reverseme decompile-all mylib.dll --out out/mylib --jobs 8\n"
        "reverseme decompile-all reach_tag_test.exe --out work/rtt --sample 5000 --jobs 4\n"
        "    (example on reach_tag_test.exe) 21 functions, a 2-second smoke test\n"
        "reverseme decompile-all mylib.dll --out out/mylib --resume\n"
        "    continue an interrupted run\n",
        "emit func types howto:decompile-all",
        "all (Windows: workers are re-launched processes instead of forks; same output)"});

    v.push_back({"msvcbuild", "", "whole",
        "compile an emit --target msvc tree with MSVC, dropping the functions it rejects",
        "reverseme msvcbuild <emit dir> <work dir> [--jobs N] [--fresh] [--flags \"<cl flags>\"] [--cl <cl or wrapper>]\n"
        "                    [--msvc-ver V] [--lang c|cpp] [--no-file-flags] [--no-drop] [--link] [--files a.c,b.c]\n",
        "<emit dir>   a tree from `reverseme emit <module> --out <dir> --target msvc`\n"
        "<work dir>   where the build goes: tree/ (the sources as compiled), obj/, excluded.txt, errors.jsonl\n",
        "--jobs N        compilers at once (default 8; each MSVC under wine takes about 1 GB)\n"
        "--flags \"...\"   cl base flags (default: the tree Makefile's CFLAGS, /O1 /Gy /Oi /fp:precise /GF /GS /Ob1; /W0 and the language flags always)\n"
        "--cl <path>     the cl to run: cl.exe, or a wrapper that runs it under wine (default: RM_MSVC_CL, else\n"
        "                ~/tools/msvc/cl.sh, else cl on PATH)\n"
        "--msvc-ver V    the toolset a wine wrapper selects (RM_MSVC_VER; 14.16 = VS 2017, 14.29 = VS 2019)\n"
        "--lang c|cpp    every file's language (default: the Makefile's FILE_LANG, else C++)\n"
        "--no-file-flags leave out each file's FILE_FLAGS from the tree's Makefile (--flags-map regions, /Gs0, /EHa; added by default)\n"
        "--fresh         compile every file (default: a file whose source, headers, flags and compiler are unchanged keeps its object)\n"
        "--no-drop       one round: report every failing function, drop nothing\n"
        "--link          then link <work dir>/rebuilt/<module>: globals.S / rm_support.S by clang (RM_CLANG), rm_support.c by\n"
        "                cl, imports/*.def by lib.exe (RM_MSVC_LIB), link.exe @link.rsp (RM_MSVC_LINK; the wine wrapper with\n"
        "                RM_MSVC_TOOL when cl is one); __vectorcall names get their name@@N aliases from the objects\n"
        "--files a,b     only these source files\n",
        "Each round compiles the source\n"
        "files in parallel, maps every `src/<file>(<line>): error C....` to the function around that line, adds those\n"
        "functions to excluded.txt (their bodies go inside #if 0) and compiles the failed files again, up to 12 rounds.\n"
        "A changed file starts with nothing dropped (excluded.txt is made again; --files keeps it). Objects of sources the tree no\n"
        "longer has are removed. --link links only when every file compiled.\n",
        "stderr: `[build] round R: n/N files compiled` as each file ends, then `round R: K files failed, M functions\n"
        "dropped` per round. <work dir>/obj holds one .obj per source file; errors.jsonl lists each dropped function\n"
        "{va, file, error}.\n",
        "reverseme emit haloreach.dll --out out/hr --target msvc\n"
        "reverseme msvcbuild out/hr out/hr/build --msvc-ver 14.16 --jobs 8\n"
        "reverseme bytecmp haloreach.dll out/hr out/hr/build/obj\n",
        "emit bytecmp decompile-all",
        "all (MSVC itself: Windows, or Linux with a wine wrapper)"});

    v.push_back({"recomp1", "", "whole",
        "compile candidate C bodies of ONE function in one cl run and score each against the original's bytes",
        "reverseme recomp1 <module> <emit dir> <rva|va> [--cand F.c]... [--explain] [--lines] [--behave [--seeds N]] [--json] [--no-pch]\n"
        "reverseme recomp1 <module> --serve\n",
        "<emit dir>   an emit --target msvc tree that msvcbuild has built (build/tree/externs.h)\n"
        "<rva|va>     the function\n",
        "--cand F     a candidate body (the function's whole region: its RM_ lines and definition); repeatable.\n"
        "             None: the tree's current text (a self-check: it should score as bytecmp did)\n"
        "--explain    print the aligned listing of original vs rebuilt for each candidate\n"
        "--lines      compile with /Z7 (codegen unchanged) and split the difference into hunks, each tied to the candidate's C lines\n"
        "             through the object's line table; stack operands are labelled with the local they fall in\n"
        "             (`rsp+0x12C = v1+0x10C`, from the S_REGREL32 records). JSON adds hunks [{lo, hi, edits, listing}],\n"
        "             miss (offsets of original instructions not reproduced) and extra (where extra rebuilt ones sit)\n"
        "--behave     run each compiled candidate that is not byte-exact against the original (behavecmp's check: linked at\n"
        "             the original's address, seeded worlds, calls recorded): behave ok | partial | differs | uncheckable.\n"
        "             A candidate the structural compare settles (the original's bytes, or callee-saved registers renamed\n"
        "             one-to-one) is ok without the emulator. Otherwise the original's side is settled first (its callees\n"
        "             analysed: seconds per function) and each candidate then runs in its own forked child.\n"
        "             --seeds N: worlds per check (default 8)\n"
        "--serve      stay loaded and answer requests: one per stdin line (the arguments after <module>, tab-separated),\n"
        "             answered on stdout and closed by a line \\x1e<exit code> (stderr by a line \\x1e); \\x1eready once\n"
        "             loaded; ends at EOF. The original's analysis is kept, so a repeat check of a function takes about a\n"
        "             second instead of several (the GUI's Recheck uses this)\n"
        "--json       one JSON line per candidate (verdict, edits, shape, score, error; with --explain its listing) for search tools\n"
        "--no-pch     compile without the precompiled externs.h\n",
        "Each candidate is renamed <name>__c<k> and all of them go into one translation unit compiled with the\n"
        "file's own flags (Makefile CFLAGS + FILE_LANG / FILE_FLAGS, the tree's toolset) against a precompiled\n"
        "externs.h (built once per flag set under <emit dir>/build/r1, about 0.1 s a compile after that).\n"
        "Verdicts as bytecmp: exact, exact_reloc, regs_only, differs, or compile-error. edits = inserted + removed\n"
        "+ changed instructions of the aligned listing (RIP displacements and outside branch targets masked; a local\n"
        "branch matches when both targets are aligned instructions of each other);\n"
        "score = 1 - edits / (n_orig + n_new). Codegen inside the real grouped file can differ: accept a\n"
        "candidate only after msvcbuild + bytecmp / behavecmp of the tree. Exit 0 when a candidate matches.\n",
        "One line per candidate: verdict, edits, score, then the listing or hunks asked for.\n",
        "reverseme recomp1 reach_tag_test.exe out/rtt 0x141489010 --explain\n"
        "reverseme recomp1 reach_tag_test.exe out/rtt 0x141489010 --cand a.c --cand b.c --json\n"
        "reverseme recomp1 reach_tag_test.exe out/rtt 0x141489010 --cand fix.c --lines --behave\n",
        "bytecmp behavecmp msvcbuild",
        "all (needs the MSVC toolchain: cl under wine)"});
    v.push_back({"autofix", "", "whole",
        "change a function's C, edit by edit, until MSVC compiles it to the original's bytes",
        "reverseme autofix <module> <emit dir> <va>... [--quick | --review] [--jobs N] [--budget-s N]\n"
        "reverseme autofix <module> <emit dir> --rows rows.json [--quick | --review] [--resume] [--list]\n"
        "reverseme autofix <module> [<emit dir>] --show-edits F.c --lines a-b [--listing F]\n",
        "<emit dir>   an emit --target msvc tree that msvcbuild has built (as for recomp1)\n"
        "<va>         functions to work on\n",
        "--rows F       take the functions from bytecmp's / behavecmp's rows.json: those that are not byte-exact but behave like\n"
        "               the original, at least --min-sim similar (default 0.9) and at most --max-insns long (default 200).\n"
        "               With --quick every function that is not byte-exact. From 200 functions on, the whole module is first\n"
        "               built once under the other optimisation goal, and what that alone fixes comes first\n"
        "--quick        go by the number of matching bytes, and check behaviour once, on the result (normally: after every step).\n"
        "               Also puts back the C of earlier results that turned out not to behave like the original\n"
        "--review       only functions not shown to behave like the original (of --vas-file, when given), each until one\n"
        "               version does, however far its bytes are\n"
        "--vas-file F   addresses, one per line\n"
        "--resume       skip functions <out-dir>/summary.jsonl has a result for, unless their C changed since\n"
        "--limit N      at most N functions\n"
        "--list         print the functions it would take and stop\n"
        "--jobs N, -j   functions at once (default 1): each worker runs one cl at a time\n"
        "--budget-s N   stop searching a function after this many seconds (default 600)\n"
        "--no-pairs     single edits only; --pair-pool N (24) and --max-pairs N (200) size the search for two edits at once\n"
        "--no-behave    do not check behaviour at all\n"
        "--out-dir D    where the results go (default <emit dir>/autovar, with --quick or --review <emit dir>/autovar-quick)\n"
        "--show-edits F the edits it would try for lines a-b of the function in F, as diffs, without compiling. --listing: that\n"
        "               piece's instructions as recomp1 --lines prints them; some edits are only made when they ask for one\n",
        "Each function is recompiled and its difference from the original split into pieces, each tied to the C lines behind it\n"
        "(recomp1 --lines). For the first piece every known edit of those lines is made and compiled: return, local, parameter\n"
        "and call types, casts, operand and statement order, inverted branches, other spellings of stores, range checks, loops\n"
        "and returns, C++ scopes, the optimisation goal. The best one that makes progress stays, then the next piece; when no\n"
        "single edit helps, two at once. The tree's source is not changed: the desktop app applies results, or copy <VA>.c.\n",
        "Progress per function, and a line `[autofix-result] {json}` when one is finished.\n"
        "<out-dir>/<VA>.c        the best C, <VA>.start.c what the search started from\n"
        "<out-dir>/<VA>.json     verdict, edits and matching bytes before and after, each step taken, or the error\n"
        "<out-dir>/summary.jsonl every result, one line each\n",
        "reverseme autofix mylib.dll work/mylib 0x180012340\n"
        "reverseme autofix mylib.dll work/mylib --rows work/mylib/build/rows.json --quick --resume --jobs 8\n",
        "recomp1 bytecmp behavecmp rebuild",
        "all (needs the MSVC toolchain: cl under wine)"});
    v.push_back({"ptrfeat", "", "whole",
        "data-section pointer candidates with their features, the hand rule's decision and (with a .reloc) the true label",
        "reverseme ptrfeat <module> [--out F.tsv] [--rebase B]\n",
        "<module>     any PE; with a .reloc table every candidate is labelled (a DIR64 relocation = a pointer)\n",
        "--out F      write the rows to F (default stdout)\n"
        "--rebase B   (a relocated module) apply its relocations as if loaded at B: at an exe's 0x140000000 a DLL's\n"
        "             floats and ints that only look like pointers become candidates too -- the true negatives\n",
        "Every 8-aligned qword of a data section whose value lands in one of the image's sections is a candidate (the\n"
        "ones emit recovers as relocations of a /FIXED image, src/emit/PtrCands.h). One TSV row each: module, site,\n"
        "target, label (1 pointer / 0 not / -1 unknown), heuristic (the hand rule's decision), then the features of\n"
        "src/emit/PtrFeatures.h. stderr scores the hand rule against the labels. Training rows of tools/ptrmodel.\n",
        "A TSV with a header line, one row per candidate. The hand rule's score goes to stderr.\n",
        "reverseme ptrfeat haloreach.dll --out hr.tsv\n",
        "emit behavecmp",
        "all"});
    v.push_back({"rebuild", "", "whole",
        "the whole-binary decompile loop in one command: decompile, compile, compare, check behaviour",
        "reverseme rebuild <module> <dir> [--decompile] [--link] [--fresh] [--types] [--jobs N] [--dll PATH]\n"
        "                  [--cl <cl or wrapper>] [--msvc-ver V] [--flags \"<cl flags>\"]\n",
        "<module>     the original binary\n"
        "<dir>        the project folder: src/ holds the C you edit, build/ the objects and results\n",
        "--decompile  write the C again (after an update of reverseme, or new names); functions you edited are kept\n"
        "--link       also link build/rebuilt/<module>\n"
        "--fresh      compile every file, also unchanged ones\n"
        "--types      typed output (struct fields), as decompile-all --types\n"
        "--jobs N     processes for every step (default: per step, from the CPU)\n"
        "--dll PATH   the binary itself, when <module> is not registered (also for each of the steps' own verbs)\n"
        "--cl, --msvc-ver, --flags   passed to msvcbuild\n",
        "The first run decompiles every function, writes the C and builds it. Every later run starts from src/ as it is:\n"
        "only changed files compile, and only functions whose code changed are run against the original, so an edit is\n"
        "checked in seconds. It ends with the totals, the change since the last rebuild, and a REGRESSION line for each\n"
        "function that was right before and now differs (exit 4). An interrupted run goes on where it stopped.\n"
        "The steps are the verbs decompile-all, emit --target msvc, msvcbuild, bytecmp and behavecmp.\n",
        "Each step's own output, then how many functions are right: byte-exact, or other code that behaves the same.\n"
        "Results are in <dir>/build/rows.json; the previous ones in rows.prev.json.\n",
        "reverseme rebuild haloreach.dll work/hr\n"
        "reverseme todo work/hr\n"
        "reverseme rebuild haloreach.dll work/hr --link\n",
        "todo decompile-all emit msvcbuild bytecmp behavecmp recomp1",
        "all (needs MSVC's cl, see msvcbuild, and libunicorn 2)"});
    v.push_back({"todo", "", "whole",
        "what to fix next in a whole-binary decompile, most useful first",
        "reverseme todo <dir> [--kind differs|rejected|partial|unchecked|near] [--limit N] [--json]\n",
        "<dir>        a folder made by `reverseme rebuild` (or by emit, msvcbuild, bytecmp and behavecmp)\n",
        "--kind K     one list only: differs (the C does something else), rejected (the compiler refused it), partial\n"
        "             (too little of the original ran to tell), unchecked, near (right, at least 90% like the original)\n"
        "--limit N    functions shown per list (default 10)\n"
        "--json       every function of the lists, one JSON object per line\n",
        "Wrong functions come first, the smallest first; then what did not compile, what is not proven, and last the\n"
        "functions closest to byte-exact. The most common first differences and compiler errors are counted, since one\n"
        "cause often explains many functions.\n",
        "The totals, then each list: address, name, size, how much of the code is alike, and the first difference.\n",
        "reverseme todo work/hr\n"
        "reverseme todo work/hr --kind near --limit 50\n",
        "rebuild recomp1 behavecmp bytecmp",
        "all"});
    v.push_back({"behavecmp", "", "whole",
        "run each rebuilt function against the original on seeded inputs: does it behave the same?",
        "reverseme behavecmp <module> <emit dir> <obj dir> [--rows rows.json] [--jobs N] [--seeds N] [--max-steps N] [--all] [--missing] [--fresh] [--baseline OLD/rows.json]\n",
        "<module>     the original module\n"
        "<emit dir>   the emit --target msvc tree (syms.tsv, externs.h, link.rsp give each symbol its original address)\n"
        "<obj dir>    the compiled objects (msvcbuild's obj/); rows.json from bytecmp beside it\n",
        "--rows F     the bytecmp rows to read and extend (default <obj dir>/../rows.json)\n"
        "--jobs N     worker processes (default: three quarters of the CPU threads, fewer when memory is short)\n"
        "--max-steps N   instruction limit for the original, twice that for the rebuilt code (default 200000)\n"
        "--seeds N    seeds compared per function (default 8; up to 4x as many while parts of the original have not run)\n"
        "--all        also check functions whose raw bytes already match\n"
        "--missing    only rows with no behaviour result yet\n"
        "--fresh      run every function again, also code an earlier check has already run\n"
        "--baseline OLD/rows.json   the regression gate: a function OLD had byte-exact, exact but for relocations, or\n"
        "             behaving the same (ok / partial) that differs now is printed as REGRESSION and the run exits 4\n",
        "Functions with identical raw bytes are skipped by default. Other functions are linked at the original's address (their\n"
        "relocations resolved to the same functions, globals and imports) and run beside the original in dc's seeded\n"
        "machine world (the one func --check uses): same entry registers and memory, calls recorded instead of run.\n"
        "A function behaves the same when the outcome, the return value (at the signature's width; a value the original\n"
        "never set is not compared), every call (target, each argument the callee reads, all of them when the callee is\n"
        "unknown, and the contents of a local passed by address) and every byte written outside the frame agree on every\n"
        "seed. The stack cookie and what the original leaves uninitialized are not compared. Callees are not run (only\n"
        "small helpers in the same file that just read memory, which the compiler may have inlined), so\n"
        "each function is judged on what it does itself. A pass that ran less than half of the original's instructions\n"
        "is \"partial\" (still to review). Needs libunicorn 2 (REVERSEME_UNICORN, as func --check).\n"
        "Results are kept per binary by the content of the rebuilt code, so after an edit only the functions whose code\n"
        "changed run, in any folder, and an interrupted check goes on where it stopped. recomp1 --behave uses the same\n"
        "results. A new version of the checker starts over. The first check of a binary also analyses the functions it\n"
        "calls (minutes on a big one, unless decompile-all has already done it); that is saved too.\n",
        "rows.json rows gain \"behave\": ok | partial | differs | uncheckable and \"behave_why\" (the first difference, or\n"
        "\"N seeds, P% of the original's instructions run, K callee(s) stubbed\"; db --import-bytecmp puts P, N, K in bytecmp.behave_cov, behave_seeds, behave_stubs). stderr: `[behave] n/N functions checked`, with the time left.\n",
        "reverseme bytecmp haloreach.dll out/hr out/hr/build/obj\n"
        "reverseme behavecmp haloreach.dll out/hr out/hr/build/obj --jobs 8\n",
        "bytecmp msvcbuild func",
        "all (needs libunicorn 2)"});

    v.push_back({"project", "", "whole",
        "write a Visual Studio solution (and compile_commands.json) for an emit --target msvc tree",
        "reverseme project <emit dir>\n",
        "<emit dir>   a tree from `reverseme emit <module> --out <dir> --target msvc`\n",
        "",
        "Reads the finished tree (Makefile, link.rsp, imports/) and writes the same build for Visual Studio:\n"
        "<stem>.sln; <stem>.vcxproj (the DLL: the C++ sources with each file's FILE_FLAGS, the .S data image and\n"
        "rm_support as clang / cl custom build steps, imports/*.def through lib.exe, link.rsp's options);\n"
        "<stem>_c.vcxproj (the C11 sources of a --flags-map `lang c` region as a static library: C11 needs v142);\n"
        "rm.props (the toolsets: v141 = MSVC 14.16 for the engine, v142 for C11, and clang); compile_commands.json.\n"
        "emit --target msvc writes these itself; this regenerates them for an older tree.\n",
        "one line naming what was written.\n",
        "reverseme project out/hr\n",
        "emit msvcbuild",
        "all"});

    v.push_back({"bytecmp", "", "whole",
        "compare every recompiled function with the original: byte-exact, registers only, similarity",
        "reverseme bytecmp <module> <emit dir> <obj dir> [--rows rows.json]\n",
        "<module>     the original binary (the module the emit tree was made from)\n"
        "<emit dir>   the emit tree (its src/*.c name each function by the `/* 0x18... */` comment)\n"
        "<obj dir>    the compiled objects, one section per function (cl /Gy, clang -ffunction-sections)\n",
        "--rows F     where rows.json goes (default: next to <obj dir>)\n",
        "Per function: exact (byte-\n"
        "identical), exact_reloc (identical once the fields the object's relocations patch are zeroed), regs_only (the\n"
        "same instructions operand for operand once registers are reduced to their size class and branch targets /\n"
        "RIP-relative displacements masked), sim (2*LCS/(n+m) of the mnemonic sequences). The GUI's Recompile tab counts\n"
        "exact_reloc + regs_only + user-verified functions as a stable recompile.\n",
        "rows.json: [{va, name, orig, new, exact, exact_reloc, regs_only, sim, ni_orig, ni_new}, ...]; stdout: the\n"
        "counts; stderr: `[bytecmp] a/b objects compared`. Exit 3 when no compiled function matched the tree.\n",
        "reverseme bytecmp haloreach.dll out/hr out/hr/build/obj\n"
        "reverseme db haloreach.dll --import-bytecmp out/hr/build/rows.json\n",
        "msvcbuild emit db",
        "all"});

    v.push_back({"relocverify", "", "whole",
        "check a relinked emit tree against the original without running it: pointers, data bytes, sections",
        "reverseme relocverify <original.dll> <tree dir> <rebuilt.dll> <rebuilt.map> [--verbose]\n",
        "<original.dll>  the original image (a file path)\n"
        "<tree dir>      the emit --link tree (externs.h names every object; holes.txt the linker-owned ranges)\n"
        "<rebuilt.dll>   the DLL linked from it at the original's preferred base\n"
        "<rebuilt.map>   lld-link's /lldmap output for it (`lld-link @link.rsp ... /lldmap:x.map`)\n",
        "",
        "For every base-relocated 8-byte value in the original's data sections: finds the same place in the rebuilt\n"
        "DLL (the data object that holds it, by name, at the same offset, else its section block from globals.S),\n"
        "reads the pointer there and checks it points at the symbol the original's target corresponds to (the same\n"
        "function / data object, same offset). Then compares the bytes of every data object that holds no pointer,\n"
        "and prints the two section tables side by side. \n",
        "`pointer sites in data: N (+M ... skipped)`, `match / mismatch / holder not found / ...` counts, up to 40\n"
        "MISMATCH lines, up to 10 `BYTES differ` lines, the pointer-free object count, the section tables.\n"
        "Exit 0 when nothing mismatched, 1 otherwise, 2 on a usage or read error.\n",
        "reverseme relocverify mylib.dll work/ml work/ml/rebuilt/mylib.dll work/ml/rebuilt/mylib.dll.map\n",
        "emit initcmp bytesverify",
        "all"});

    v.push_back({"initcmp", "", "whole",
        "compare the writable data after DllMain: did the rebuilt DLL's start-up do what the original's did",
        "reverseme initcmp <original.dll> <tree dir> <rebuilt.map> <orig.dump> <rebuilt.dump> [--verbose] [--status FILE]\n",
        "<original.dll>  the original image (a file path)\n"
        "<tree dir>      the emit --link tree (externs.h: every data object's name, original address and size)\n"
        "<rebuilt.map>   lld-link's /lldmap output for the rebuilt DLL\n"
        "<orig.dump>, <rebuilt.dump>   the writable sections right after LoadLibrary, from\n"
        "                tools/emit/loadhost.c --dump (records: u32 rva, u32 size, bytes)\n",
        "--verbose       print up to 400 DIFF lines (default 30)\n"
        "--status FILE   one line per object: name, rva, size, verdict (same / address / other /\n"
        "                unchanged-equal / unchanged-differ / skipped)\n",
        "For every data object in a writable section that holds no relocated pointer and no linker table: compares\n"
        "the original's bytes after attach with the rebuilt object's. Objects the original's start-up CHANGED (they\n"
        "differ from the file's initial bytes): how many the rebuilt DLL changed the same way; objects nothing\n"
        "changed: how many are still equal. 8-byte cells holding an address in both runs are counted apart\n"
        "(`address`). \n",
        "three summary lines and up to 30 DIFF lines (orig / rebuilt / initial, first 16 bytes). Exit 0 (2 on a\n"
        "usage or read error).\n",
        "reverseme initcmp mylib.dll work/ml work/ml/rebuilt/mylib.dll.map orig.dump rebuilt.dump\n",
        "relocverify emit",
        "all"});

    v.push_back({"bytesverify", "", "whole",
        "check a hybrid image's original-bytes blobs (emit --bytes*) after the link",
        "reverseme bytesverify <emit dir> <original pe> <linked pe> <link map> [--json out.json] [--map pieces.tsv]\n"
        "                      [--skip-imports] [-v]\n",
        "<emit dir>     the tree: bytes.json, bytes_fixups.jsonl and bytes_syms.tsv from `emit --bytes*`\n"
        "<original pe>  the original image (a file path)\n"
        "<linked pe>    the DLL/EXE linked from bytes.obj and the C objects\n"
        "<link map>     its `lld-link /MAP` (link.exe-style) map\n",
        "--json FILE     the counts as one JSON object\n"
        "--map FILE      orig_rva, linked_rva, size, has_pdata, symbol for every code piece\n"
        "--skip-imports  the image was linked with /force:unresolved: only check that each __imp_ field names\n"
        "                an import slot of the original\n"
        "-v              print up to 200 problems (default 40)\n",
        "For every code piece of every blob: (1) its bytes in the linked image equal the original's once the fixed\n"
        "fields are zeroed on both sides; (2) each fixed field points where the symbol expression of\n"
        "bytes_fixups.jsonl says, and that is the original target's symbol (a field into another piece -- a jump\n"
        "table, an EH table, a sibling chunk -- is checked by walking into that piece; an import slot must hold the\n"
        "same import); (3) the piece has a RUNTIME_FUNCTION with the same extent whose UNWIND_INFO is identical\n"
        "outside its fixups, and the table is sorted; (4) every 64-bit absolute fixup has a base relocation. A\n"
        "linear decode of the original's code pieces must find no RIP-relative field or rel32 branch leaving the\n"
        "piece without a fixup. \n",
        "`blobs N  code+data pieces N  fixed fields N  (abs64 N, imports N)  pdata entries N  sorted True`, then\n"
        "PASS or `FAIL: N problems` and the problems. Exit 0 on PASS, 1 on FAIL, 2 on a usage or read error.\n",
        "reverseme bytesverify work/m mylib.dll work/m/rebuilt/mylib.dll work/m/link.map --map work/m/pieces.tsv\n",
        "emit relocverify",
        "all"});

    v.push_back({"emit", "", "whole",
        "turn a decompile-all folder into C source that compiles",
        "reverseme emit <module> --out <dir> [--target clang|msvc] [--flags-map <csv>] [--compile | --fix] [options]\n",
        "<module>   the binary decompile-all was run on\n",
        "--out <dir>, -o <dir>   the decompile-all folder (required; read and written in place;\n"
        "                     --out-file FILE saves what it prints)\n"
        "--compile            compile every function with clang and record the result\n"
        "--fix                --compile, then repair what does not compile and retry\n"
        "--fix-rounds N       repair rounds (default 6)\n"
        "--jobs N             parallel clang processes (default min(12, cores/2)); alias -j\n"
        "--clang <path>       the clang to use (default: clang on PATH)\n"
        "--only rva,rva,...   compile only these functions (debugging)\n"
        "--seed-groups <tsv>  rva<TAB>group<TAB>evidence: force functions into source files\n"
        "--types              use the type DB for prototypes; writes types.h\n"
        "--no-user-types      ignore the user-supplied types (by default they go into types.h,\n"
        "                     the prototypes and typed globals); also with --types\n"
        "--propagate-types    type the arguments of callees nobody typed from the user pointers their\n"
        "                     callers pass (derived once, stored beside the user types)\n"
        "--tls-index-global <rva|va>  (msvc) the global that holds the thread-local index, for\n"
        "                     texts where no data object carries its name; the typed block\n"
        "                     (`*(t_tls **)(gs + idx * 8)`) and raw offsets from it become the\n"
        "                     rm_tls_<cell> struct variable (docs/EMIT.md)\n"
        "--link               also fix the C text that breaks a linked DLL (the `--link` rewrites, docs/EMIT.md\n"
        "                     \"Linking the tree\"): a char shifted by 32 in dc's xgetbv expression (clang drops the\n"
        "                     rest of the function), import thunks that must pass their argument registers on,\n"
        "                     16-byte globals that are not 16-aligned in the image (no movaps), a bare -1 passed to an import. Without it the\n"
        "                     src/ files, externs.h and prelude.h are the same as before the link recipe existed.\n"
        "                     The recipe itself (globals.S, link.rsp, exports.def, imports/, `make dll`) is always written\n"
        "--target clang|msvc  clang (default): the tree clang compiles. msvc: the tree plain MSVC\n"
        "                     compiles, as C++ (cl /TP, 19.16 and later) or C11 (/TC /std:c11):\n"
        "                     MSVC prelude, its text changes, a cl Makefile; functions MSVC x64\n"
        "                     cannot compile (__asm, __int128) are left out and listed in externs.h.\n"
        "                     Thread-local reads (gs:[0x58][index] + offset) become extern\n"
        "                     __declspec(thread) rm_tls_* variables; /GS references resolve to the\n"
        "                     tree's own cookie and check; /EHa files are flagged.\n"
        "                     --compile/--fix are clang only\n"
        "--no-share-inlined   leave the copies of a helper the original's compiler or linker pasted into its callers as they\n"
        "                     are, only labelled. By default a copy that is provably the helper's own statements\n"
        "                     becomes a call of <helper>__inl, one always-inlined definition in externs.h\n"
        "--flags-map <csv>    start,end,flags[,lang[,tag]] per address region (RVAs or VAs, end\n"
        "                     exclusive; the smallest region wins): manifest.jsonl \"opt\" and the msvc\n"
        "                     Makefile's per-file flags. lang = c | c++ (msvc: a file holds one\n"
        "                     language; c regions build with MSVC_LANG_C = /TC /std:c11), tag = free\n"
        "                     text (manifest \"region_tag\"; the Makefile's MSVC_CL_<tag> picks the cl\n"
        "                     for the file). Example: tools/msvc/regions.example.csv (docs/EMIT.md).\n"
        "                     Without it, --target msvc uses tools/msvc/<module stem>_regions.csv when\n"
        "                     its `# image: timestamp=0x.. size=0x..` line names this exact PE\n"
        "--bytes <list|all|none>  keep these functions as their ORIGINAL machine code in bytes.S\n"
        "                     (a comma list of rvas / VAs / names, a file of them, or `all`; repeatable).\n"
        "                     Any --bytes* option also keeps the functions emit leaves out (delay-load\n"
        "                     thunks, __chkstk, assembly-only; msvc: __asm / __int128) and the callees\n"
        "                     the C side needs and nothing defines (failed decompiles, helpers without\n"
        "                     .pdata) as bytes. Every field naming something outside the blob is a\n"
        "                     symbolic fixup, the unwind data is copied with relocations\n"
        "--bytes-from-equiv <jsonl>   tools/emit/equiv.py rows: select by --bytes-class (default\n"
        "                     differs,fault); repeatable\n"
        "--bytes-ledger <file>        a ledger_v export (jsonl, csv or tsv with an rva column)\n"
        "--bytes-class <c,c,..>       verdicts (equivalent equivalent-soft uncheckable not-run fault\n"
        "                     differs), raw equiv classes (call-count ...) or ledger status values\n"
        "--bytes-eh catch|all|none    also take functions with C++ catch / SEH __except handlers\n"
        "                     (catch) or any C++ / SEH language handler (all); default none. The EH\n"
        "                     census (counts and code bytes per policy) prints with any --bytes*\n"
        "--bytes-primitives <file>    more library primitives to keep as bytes (rva / VA / name per line).\n"
        "                     With --link or any --bytes*, libc/CRT primitives are bytes by default: memcpy,\n"
        "                     memset, strlen & co (store and signature names, rep movs/stos/cmps/scas and\n"
        "                     SSE2/AVX compare loops in small functions, AVX copy loops), the CRT start-up\n"
        "                     chain (entry and its callees), stack probes, vector ctor/dtor iterators, and a\n"
        "                     function that is only `jmp reg` (the CFG dispatch stub)\n"
        "--no-bytes-primitives        turn that default off\n",
        "Groups functions into recovered source files, applies the current names (sub_X becomes\n"
        "the provider's name), declares every import, data object and prototype, and writes the\n"
        "image's initial data twice: globals.c (C definitions; a relocated pointer in a scalar or array\n"
        "is the address of its target, `(_QWORD)(&sub_X)`) and globals.S (every data section in\n"
        "order, original names, spacing and attributes, with every base-relocated pointer symbolic,\n"
        "so a link moves it with its target: what `make dll` uses). With --compile/--fix each function is compiled on its own\n"
        "(clang -fsyntax-only, x86_64-pc-windows-msvc), so one error never hides another.\n"
        "Hand edits: a function changed in src/<group>.c (in Visual Studio through <stem>.sln, or any editor) since emit\n"
        "wrote it is kept: emit compares src/ with its own copy (.rm/generated/), saves the changed definition to\n"
        "edits/<RVA>.c (what it had written to edits/<RVA>.base.c) and writes the edit in place of dc's text from then on,\n"
        "marked `/* RM:edited ... */`. When dc's output for an edited function changes, the edit is merged with the new output;\n"
        "an edit auto-fix made that cannot be merged gives way to it (kept in edits/<RVA>.old.c), one of yours is kept and\n"
        "listed as STALE (edits/stale.txt).\n"
        "Delete edits/<RVA>.c (and .base.c) to go back to dc's version.\n"
        "Inlined helpers: where the original's compiler or linker (LTCG) pasted a small function into another, the source says\n"
        "`/* RM:inlined <helper> (13 of 14 instructions) */` above the block (RM:inlined? = less certain), and the helper\n"
        "lists its copies (RM:pasted-into). Many copies are written as a call, `<helper>__inl(...)`: edit the helper, run\n"
        "emit again, and these follow. A labelled copy has to be edited by hand.\n"
        "Run decompile-all first. Exit: 0 ok, 1 bad options, 2 no fn/ in <dir>, 3 externs.h\n"
        "does not compile (typed text, `unknown type name 't_..'`: pass --types to emit; a folder\n"
        "made by `decompile-all --types` is recognised from its meta.json and needs no flag).\n",
        "stdout:\n"
        "  emit <module>: N functions -> M files in <dir>/src  (T s)\n"
        "    grouping:  <how> <count> ...      how functions were assigned to files\n"
        "    data objects: N (scalar, array, bytes)   imports used: N   prototypes: N\n"
        "  before fixes: X/N functions compile (P%)   then a table: fns, errors, first-error class\n"
        "  fix round K: N functions rewritten, M improved     (with --fix)\n"
        "  relocations: N (n in code, n in data, n in linker tables, n padding): function N, function interior N,\n"
        "               data object N, data interior N, anchor N, import N, unresolved N; globals.c symbolic initialisers N\n"
        "  link recipe: exports N, import libraries N, delay-loaded DLLs N, /alternatename N, N trap stubs, entry <sub>\n"
        "  globals.S: N sections, N labels, N bytes of data + N bss (N bytes of linker tables zeroed), X MB\n"
        "Files added to <dir>: prelude.h, externs.h, globals.c, globals.S (+ holes.txt), link.rsp, exports.def,\n"
        "imports/<dll>.def, rm_support.S / rm_support.c, src/<group>.c, groups.json, bytes.S + bytes.json +\n"
        "bytes_fixups.jsonl + bytes_syms.tsv (--bytes*),\n"
        "compile.jsonl ({\"rva\",\"ok\",\"errors\",\"class\",\"first\"} per function), .build/,\n"
        "manifest.jsonl (every target; one line per function: probe, frame, callee_regs,\n"
        "callee_sites, opt, lang, region_tag, eha (a /EHa frame: the prologue stores -2), gs (a /GS\n"
        "cookie; gs_cookie, gs_check), helpers (direct callees only it calls), tls (msvc),\n"
        "ret_type, ret_width, ret_void / ret_void_reason, ret_narrowed (+ _from, _reason), params_narrowed,\n"
        "tail, tail_to, emitted, why; docs/EMIT.md). The msvc sources carry `/* RM:probe N */`,\n"
        "`/* RM:eha */`, `/* RM:gs cookie check */` lines and RM_PROBE / RM_EHA / RM_GS macros.\n"
        "  manifest.jsonl: N functions, stack probe N, callee_regs N, tail jump N, opt hint N\n"
        "                  /EHa frame N, /GS cookie N\n"
        "  original bytes: N functions, B code bytes in bytes.S      (with --bytes*; per reason, fixups)\n"
        "  exception handling (N functions, B code bytes): handler kinds, per --bytes-eh policy size\n"
        "  target msvc: N functions left out (externs.h lists why)        (with --target msvc)\n"
        "               thread-local variables: N functions rewritten, M reads\n",
        "reverseme emit mylib.dll --out out/mylib --fix --jobs 16\n"
        "reverseme emit reach_tag_test.exe --out work/rtt --compile --jobs 4\n"
        "    (example on reach_tag_test.exe, after the sampled decompile-all) 21/21 compile\n"
        "reverseme emit haloreach.dll --out work/hr --link && make -C work/hr -j16 && make -C work/hr dll\n"
        "    link the tree into a DLL (howto link-dll): work/hr/rebuilt/haloreach.dll\n"
        "reverseme emit mylib.dll --out work/mix --bytes-from-equiv rows.jsonl --bytes-eh catch\n"
        "    then `clang -c --target=x86_64-pc-windows-msvc work/mix/bytes.S` and link it with the C objects\n"
        "reverseme emit haloreach.dll --out work/hr --target msvc --flags-map regions.csv\n"
        "    then `make -C work/hr MSVC_CL=cl` (C++) or MSVC_LANG=\"/TC /std:c11\"\n",
        "decompile-all types topic:decompiler howto:decompile-all howto:msvc-rebuild howto:link-dll",
        "all (needs clang for --compile/--fix; MSVC to build an msvc tree)"});

    v.push_back({"index", "reindex", "whole",
        "build or check the persistent analysis index",
        "reverseme index <module> [--force] [--verify] [--jobs N] [--quiet]\n",
        "<module>   the binary's file name\n",
        "--force          rebuild even when the index is up to date (alias --rebuild)\n"
        "--verify         re-scan every function live and compare with the index field by field\n"
        "--jobs N         scan threads (default cores-2)\n"
        "--quiet          less progress output\n"
        "--dll <path>     analyse this file under the module name. WARNING: also records the\n"
        "                 path in .reverseme/dllpaths.txt, replacing what that module name\n"
        "                 means for later runs\n",
        "The index (.reverseme/cache/<sha16>.idx, or $REVERSEME_CACHE_DIR) holds per-function\n"
        "facts and the call graph (direct and indirect edges). callers, callees, xref,\n"
        "`digest --where` and many others read it memory-mapped. It is keyed by the binary's\n"
        "SHA-256 AND the tool build, and is rebuilt automatically (with a note on stderr) the first\n"
        "time a new build of reverseme touches a module, so you rarely need this verb. Use it to\n"
        "pre-build, to see where the index is, or to check it.\n"
        "Exit: 0 ok, 2 module not found / not hashable, 3 analysis failed, 4 a scan failed (no\n"
        "partial index is written), 5 cannot write the index, 6 --verify found differences.\n",
        "  index <module>\n"
        "    binary     <path of the file used>\n"
        "    sha256     <first 16 hex>... (<size> bytes)\n"
        "    index      <path of the .idx file>\n"
        "then either `UP TO DATE ... N function(s), built <time>` or the rebuild: `scanning ...`,\n"
        "`indirect  N edge(s): N vtable slot, N vcall (exact), N vcall candidate, N fn-ptr table,\n"
        "N address-taken`, `WROTE N function(s)` and a timing line. --verify ends with\n"
        "`PASS -- the index reproduces the live scan exactly` or DIFF lines.\n",
        "reverseme index mylib.dll\n"
        "reverseme index haloreach.dll\n"
        "    (example on haloreach.dll) UP TO DATE ... 33559 function(s)\n"
        "reverseme index mylib.dll --verify\n",
        "digest callers cachegc topic:store",
        "all"});

    v.push_back({"cachegc", "", "whole",
        "delete decompile-cache folders left by other tool builds",
        "reverseme cachegc [--dry-run]\n",
        "",
        "--dry-run   list what would be deleted; delete nothing\n",
        "The per-user decompile cache ($XDG_CACHE_HOME/ReverseMe/cache, else\n"
        "~/.cache/ReverseMe/cache; %LOCALAPPDATA%\\ReverseMe on Windows) keeps one folder per\n"
        "(binary, tool build). Every rebuild of reverseme strands the previous build's folders;\n"
        "cachegc removes every folder whose build stamp differs from the running binary's. If\n"
        "you go back to an older reverseme it simply decompiles cold again. The analysis index\n"
        "(.reverseme/cache) is not touched. Exit: 0.\n",
        "  cachegc: <cache folder>\n"
        "  cachegc: this build's stamp = _g<stamp>   [DRY RUN - nothing will be deleted]\n"
        "    dead  <binary>_<size>_<hash>_g<stamp>      N file(s)      one line per folder to remove\n"
        "  cachegc: kept N live bucket(s) / N file(s); <removed|would remove> N dead\n"
        "           bucket(s) / N file(s)\n",
        "reverseme cachegc --dry-run\n"
        "reverseme cachegc\n",
        "index topic:store",
        "all"});
}

} // namespace rmhelp
