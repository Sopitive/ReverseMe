// HelpVerbsFlow.cpp -- help entries (category: flow): reach, diffreach, guards, whyreached,
// callsites, cases.
#include "help/HelpData.h"

namespace rmhelp {

void AddVerbsFlow(std::vector<VerbDoc>& v) {
    v.push_back({"reach", "", "flow",
        "is a function reachable? direct, indirect or no references",
        "reverseme reach <module> <fn>\n"
        "reverseme reach <module> --batch <file>\n"
        "reverseme reach <module> --batch-args <fn>,<fn>,...\n",
        "<module>   the binary, by file name (mylib.dll); `<module>+0xRVA` also works\n"
        "<fn>       a function: name, RVA (0x45814), VA (0x180045814) or sub_<VA>\n",
        "--batch <file>        one target per line (# comments allowed); prints a table\n"
        "--batch-args a,b,c    the same, targets given comma-separated\n"
        "--json                one JSON object (batch: {module,count,results:[...]})\n"
        "--dll <path>          analyse this file under the module name. WARNING: also records the\n"
        "                      path in .reverseme/dllpaths.txt, replacing what that module name\n"
        "                      means for later runs\n",
        "Decides whether code can run, from three independent kinds of static evidence:\n"
        "  1. direct call/jmp sites to the function;\n"
        "  2. its address stored in data (vtables, dispatch tables, fn-pointer arrays), the table\n"
        "     that holds it, and whether any code loads that table;\n"
        "  3. tail-jump / thunk aliases that land on it, and their callers.\n"
        "`ripxref` printing 0 sites does NOT mean dead code: a vtable slot has no direct callers\n"
        "and still runs every frame. reach never calls a function dead on direct-xref evidence\n"
        "alone. Calls through heap pointers or run-time registration leave no static trace, so\n"
        "NO-STATIC-REFERENCES is a strong hint, not a proof.\n"
        "\n"
        "Exit status = the verdict: 0 REACHABLE-DIRECT, 2 REACHABLE-INDIRECT, 3 ADDRESS-TAKEN-ONLY,\n"
        "4 NO-STATIC-REFERENCES, 1 error. Batch mode exits 0 unless a target failed to resolve.\n",
        "Single target:\n"
        "  // reach <module> +0xRVA (VA 0x...)  <name>      header\n"
        "  direct call/jmp xrefs: N      then one line per site:\n"
        "    call @ +0xRVA   in <caller>+0xOFF   <instruction>\n"
        "  address-taken in data: N occurrence(s)      then per occurrence:\n"
        "    qword @ +0xRVA (.rdata)  table base +0x...  slot vt+0x28 of 6 slot(s)  [base from: rtti]\n"
        "        table referenced by N code site(s):   the code that loads that table\n"
        "  VERDICT: <verdict>   (confidence: high|med|low)\n"
        "  //   one line saying why\n"
        "Verdicts: REACHABLE-DIRECT (real callers) / REACHABLE-INDIRECT (no callers, but in a table\n"
        "that code loads) / ADDRESS-TAKEN-ONLY (in a table nothing references: inconclusive) /\n"
        "NO-STATIC-REFERENCES (likely cut, not proven).\n"
        "Batch: a table with columns target, rva, direct (site count), in-tbl (data occurrences),\n"
        "verdict, evidence (the single most decisive fact), then a legend.\n"
        "Names ending in `?` are guesses; sub_<VA> = no name known.\n",
        "reverseme reach mylib.dll CreateWidget\n"
        "reverseme reach haloreach.dll Player_SetUnit\n"
        "    (example on haloreach.dll, Halo: Reach) 13 direct call sites ->\n"
        "    VERDICT: REACHABLE-DIRECT, exit 0\n"
        "reverseme reach reach_tag_test.exe 0xBDDBE0\n"
        "    (example on a Halo tool build) 0 callers, but slot vt+0x28 of the\n"
        "    c_http_post_stream vtable, which 2 code sites load -> REACHABLE-INDIRECT, exit 2\n"
        "reverseme reach haloreach.dll --batch-args Player_SetUnit,Player_Respawn\n"
        "    one table row per target\n",
        "callers xref guards whyreached diffreach howto:reachability",
        "all"});

    v.push_back({"diffreach", "", "flow",
        "compare reachability of functions between two builds",
        "reverseme diffreach <moduleA> <moduleB> --batch <file> [--json]\n"
        "reverseme diffreach <moduleA> <moduleB> --batch-args <t>,<t>,... [--json]\n",
        "<moduleA>  the reference build (file name)\n"
        "<moduleB>  the build to check (file name)\n"
        "<t>        a function NAME (resolved in each build separately), or an RVA pair\n"
        "           0xA:0xB (A's RVA : B's RVA; `=` or a space also separate) when code moved\n",
        "--batch <file>        targets, one per line (# comments allowed)\n"
        "--batch-args a,b      targets, comma-separated (one of the two is required)\n"
        "--json                {module_a, module_b, results:[{target,status,a,b}]}; a and b are\n"
        "                      the `reach --json` objects for each side\n"
        "--dll-a <path>, --dll-b <path>   analyse these files under the module names, for this\n"
        "                      run only: unlike --dll they are NOT recorded in dllpaths.txt\n",
        "Runs the `reach` analysis on each target in both builds and classifies the pair. Use it\n"
        "to answer \"what did the release build strip out?\" against a debug/tool build. Exits 0\n"
        "unless a build fails to load.\n",
        "  // diffreach  A=<moduleA>  B=<moduleB>  (N target(s))\n"
        "  target   verdict in A   verdict in B   status\n"
        "Verdict columns are reach verdicts (REACHABLE-DIRECT, REACHABLE-INDIRECT,\n"
        "ADDRESS-TAKEN-ONLY, NO-STATIC-REFERENCES) or ABSENT (the name/RVA did not resolve).\n"
        "status: STRIPPED-IN-B (reachable in A, not in B), ADDED-IN-B, REACHABLE-IN-BOTH,\n"
        "UNREFERENCED-IN-BOTH, ABSENT-IN-B (also printed when absent from both), ABSENT-IN-A.\n"
        "\"Reachable\" = direct or indirect; a STRIPPED row is a static verdict, verify it live.\n",
        "reverseme diffreach mylib_debug.dll mylib.dll --batch fns.txt\n"
        "reverseme diffreach reach_tag_test.exe haloreach.dll --batch-args 0xBDDBE0:0x45814\n"
        "    (example on two Halo builds; the pair only shows the A:B form) REACHABLE-INDIRECT in A,\n"
        "    REACHABLE-DIRECT in B -> REACHABLE-IN-BOTH\n"
        "reverseme diffreach reach_tag_test.exe haloreach.dll --batch-args object_create\n"
        "    the name resolves in both builds: UNREFERENCED-IN-BOTH\n",
        "reach builddiff howto:compare-builds",
        "all"});

    v.push_back({"guards", "whynot guard", "flow",
        "conditions that must hold for a function to be called",
        "reverseme guards <module> <fn> [--max N] [--no-noop | --only-noop] [--json]\n"
        "reverseme guards <module> <fn> --from <ancestor> [--depth N] [--max N] [--json]\n",
        "<module>   the binary (file name); `<module>+0xRVA` also works\n"
        "<fn>       the target function: name, RVA, VA or sub_<VA>\n",
        "--from <fn>     compose the preconditions along every call path <fn> -> ... -> target,\n"
        "                one block per path\n"
        "--depth N       maximum path length for --from (default 6)\n"
        "--max N         call sites shown, paths searched with --from, and no-op paths shown\n"
        "                (default 12); truncation is always stated with counts\n"
        "--no-noop       skip the silent no-op / early-out analysis of the target itself\n"
        "--only-noop     only that analysis (no call-site preconditions)\n"
        "--json          one object: module, target, target_va, target_name, image_base, mode,\n"
        "                call_sites[] (or paths[] with --from), silent_noop{...}\n"
        "--dll <path>    analyse this file under the module name. WARNING: also records the\n"
        "                path in .reverseme/dllpaths.txt, replacing what that module name means\n"
        "                for later runs\n",
        "Answers \"F is reachable, it ran, nothing happened: what quiet predicate stopped it?\".\n"
        "  1. CALL-SITE PRECONDITIONS: for each direct call site of F, every conditional branch\n"
        "     that DOMINATES the call (it lies on every path to the call, so it MUST hold).\n"
        "  2. SILENT NO-OP PATHS: paths through F from entry to a return that make no store and\n"
        "     no call, with the predicates that select them; plus EARLY-OUT GUARD CLAUSES\n"
        "     (a branch that jumps to the epilogue, skipping the work).\n"
        "Everything is decoded from raw bytes; a predicate that cannot be determined says\n"
        "`approximate`/`unknown` and why. Field offsets and globals are printed so they pivot\n"
        "into fieldwrite / fieldread / readstatic.\n"
        "Exit status: 0 ok, 1 error, 3 resolved but no call sites and no no-op paths.\n",
        "  call site 0x4437C in <caller>+0x2D8 (call) requires:\n"
        "    0x180044248 ecx >= 0x2        (cmp ecx, r13d / jge TAKEN)\n"
        "                raw: 41 3B CD  |  7D 0D   -> branch target 0x180044257\n"
        "                reads FIELD [rcx+0x11] ... cross-check: fieldwrite/fieldread offset 0x11\n"
        "Each predicate: the branch VA, the condition that must be true, the compare/branch\n"
        "instructions and whether the branch must be TAKEN or NOT taken, then the raw compare |\n"
        "branch bytes so the polarity can be checked by hand. `approximate:` notes say where an\n"
        "operand came from when it is not a simple load. Listed innermost last.\n"
        "`(nothing)` = the call is unconditional inside its caller. `non-constraining` branches\n"
        "reach the call on both edges; `MAY-hold` counts branches on some paths only: neither is a\n"
        "precondition. `// decode audit` = instruction/branch counts, so gaps are visible.\n"
        "`// TRUNCATED: showing 2 of 13` = raise --max. Then `=== SILENT NO-OP PATHS ===` and\n"
        "`--- EARLY-OUT GUARD CLAUSES ---` (NONE when every path does work).\n",
        "reverseme guards mylib.dll ApplyWidget\n"
        "reverseme guards haloreach.dll Player_SetUnit --max 2\n"
        "    (example on haloreach.dll, Halo: Reach) preconditions at the first 2 of 13 call\n"
        "    sites, then the no-op analysis of Player_SetUnit\n"
        "reverseme guards haloreach.dll Player_SetUnit --from Player_Respawn --no-noop\n"
        "    the predicates composed along each path Player_Respawn -> Player_SetUnit\n",
        "whyreached reach callsites fieldread howto:reachability",
        "all"});

    v.push_back({"slice", "", "flow",
        "only the lines of a decompiled function that matter for one of them",
        "reverseme slice <module> <fn> --at <address> | --to <callee> | --line N [--json]\n"
        "reverseme slice <module> <fn> --var <name> [--at <address> | --line N] [--json]\n"
        "reverseme slice <module> <fn> ... --forward [--json]\n",
        "<module>   the binary (file name); `<module>+0xRVA` also works\n"
        "<fn>       the function: name, RVA, VA or sub_<VA> (may be left out with --at)\n",
        "--at <address>   the line an instruction belongs to: RVA, VA or +offset into the function\n"
        "--line N         line N as `func --linemap` counts them\n"
        "--to <callee>    every call of this function: name, RVA or import name\n"
        "--var <name>     a variable as the C names it (v5, a1): every line that sets it. With --at or\n"
        "                 --line: its value when that line starts\n"
        "--forward        what the line or value affects, instead of what leads to it\n"
        "--json           one object: direction, target, target_lines[], shown, total, uncertain,\n"
        "                 inputs[], notes[], lines[] {n, role, text, primary, insns[]}. n is the line\n"
        "                 number of `func --linemap`; role is target, kept, uncertain, context (only\n"
        "                 encloses a kept line) or frame (brace, label, declaration)\n"
        "--no-class --no-user-types --no-project   as for `func`\n"
        "--dll <path>     analyse this file under the module name\n",
        "Backwards (the default) keeps every statement that can change what the target line computes\n"
        "or whether and how often it runs: values through variables, the stack, memory and loops, the\n"
        "conditions around it, and each return, break, goto or call that does not return which would\n"
        "skip it. Removing the other lines leaves the target's values as they were.\n"
        "Kept because uncertain: what could not be ruled out, such as a store through an unrelated\n"
        "pointer, or memory that a call may read or change. These lines are marked /*?*/. Two accesses\n"
        "count as separate only when both are fixed stack or global addresses, or the same unchanged\n"
        "pointer with different offsets, or a stack variable whose address is never given away. Small\n"
        "callees are read to see whether they touch memory at all.\n"
        "Not covered: exceptions, other threads, and a loop or call that is left out and never ends\n"
        "(the notes count them). The decompiled text is taken as correct (`func --check` tests it).\n"
        "Exit status: 0 ok, 1 no such line, variable or call, 2 usage or file, 3 cannot decompile,\n"
        "4 no such function.\n",
        "  // slice back from 0x180012345: 9 of 64 lines shown, 2 of them kept because uncertain ...\n"
        "  // depends on the caller's a1, a3      parameters whose incoming value matters\n"
        "  v5 = *(_DWORD *)(a1 + 8);\n"
        "  // ... 12 lines                        left out here\n"
        "  *(_DWORD *)(a2 + 4) = v5;  /*?*/       kept because uncertain\n"
        "  return v6;  /*<== target*/\n"
        "An `if` whose body is left out prints `;` there, so the text stays C.\n",
        "reverseme slice mylib.dll ApplyWidget --at 0x1A3F0\n"
        "reverseme slice mylib.dll ApplyWidget --to CreateFileW\n"
        "reverseme slice mylib.dll ApplyWidget --var a2 --forward\n",
        "func whyreached guards callsites",
        "all"});

    v.push_back({"whyreached", "whyhere reachedwhen", "flow",
        "branch conditions under which one instruction runs",
        "reverseme whyreached <module> <addr> [--max-may N | --no-may] [--json]\n",
        "<module>   the binary (file name); `<module>+0xRVA` also works\n"
        "<addr>     the instruction: RVA (0x4AB05), VA, or name+0xOFF. Usually a call site taken\n"
        "           from `xref`, `callers` or `guards` output\n",
        "--max-may N     MAY-hold branches shown (default 24; alias --max). The total is always\n"
        "                printed\n"
        "--no-may        skip the MAY-hold list\n"
        "--json          {module, target, target_va, in, in_rva, instruction, instruction_raw,\n"
        "                is_call_site, calls, must_hold[], may_hold[], path_set_incomplete,\n"
        "                audit, ...}\n"
        "--dll <path>    analyse this file under the module name. WARNING: also records the\n"
        "                path in .reverseme/dllpaths.txt, replacing what that module name means\n"
        "                for later runs\n",
        "The per-instruction dual of `guards`: guards conditions a whole function's call sites,\n"
        "this conditions ONE address. Use it when a callee is called from several places in one\n"
        "function and you need to know which call fires. It finds the owning function, rebuilds\n"
        "its control-flow graph from raw bytes and splits the branches on the way into MUST-hold\n"
        "(dominate the address: required on every path) and MAY-hold (on some paths only).\n"
        "Exit status: 0 ok, 1 error, 3 address resolved but unreachable in the decoded CFG.\n",
        "  // whyreached <module>  +0xRVA (VA ...)\n"
        "  // owner: <function>  +0xSTART..+0xEND   (owner resolved by: ...)\n"
        "  // target instruction: call 0x180045814   raw: E8 0A AD FF FF\n"
        "  // it is a CALL to <callee> (VA)          only for call sites\n"
        "  MUST-hold (N) -- outermost first; each line as in `guards`:\n"
        "    0x18004AA69 [rax+0x10] == 0x1    (cmp byte ptr [rax + 0x10], 1 / jne NOT taken)\n"
        "                raw: <compare bytes> | <branch bytes>  -> branch target ...\n"
        "  MAY-hold (N total, M shown): read each as \"IF control passes this branch it goes the\n"
        "  stated way\"; another path avoids it. NOT preconditions.\n"
        "  // K of B basic block(s) can reach the address; footer + decode audit.\n"
        "Addresses here are VAs unless prefixed with `+` (RVA). `!! PATH SET INCOMPLETE` means an\n"
        "unresolved computed jump: MUST is then \"must, on every path we can see\".\n",
        "reverseme whyreached mylib.dll 0x1A3F0\n"
        "reverseme whyreached haloreach.dll 0x4AB05\n"
        "    (example on haloreach.dll, Halo: Reach) the call to Player_SetUnit inside\n"
        "    Player_Respawn: 5 MUST-hold predicates, 0 MAY-hold\n"
        "reverseme whyreached haloreach.dll 0x4AB05 --json\n",
        "guards reach callsites xref howto:reachability",
        "all"});

    v.push_back({"callsites", "callswith argsites", "flow",
        "every call to a function, with each argument's value",
        "reverseme callsites <module> <fn> [--args N] [--limit N | --all] [--json]\n"
        "reverseme callsites <module> <fn> --arg N=V [--unresolved-only]\n"
        "reverseme callsites <module> <fn> --histogram\n",
        "<module>   the binary (file name); `<module>+0xRVA` also works\n"
        "<fn>       the called function: name, RVA, VA or sub_<VA>\n",
        "--arg N=V          keep only sites whose argument N is the constant V (decimal or 0x..);\n"
        "                   also prints how many sites differ and how many are undecidable\n"
        "--args N           arguments to trace (default: the callee's own arity, else 4)\n"
        "--limit N          sites printed (default 40; all are still analysed and counted)\n"
        "--all              print every site (and every histogram value)\n"
        "--max N            analyse only the first N sites (default all)\n"
        "--histogram        per argument: how often each constant occurs (FourCC tags shown as\n"
        "                   'text'), plus counts of each non-constant kind (top 25; --all)\n"
        "--unresolved-only  with --arg: only the sites that could not be decided\n"
        "--json             {module, target, target_name, direct_sites_total, sites_analysed,\n"
        "                   truncated, filter{...}, sites:[...]}\n"
        "--dll <path>       analyse this file under the module name. WARNING: also records the\n"
        "                   path in .reverseme/dllpaths.txt, replacing what that module name\n"
        "                   means for later runs\n",
        "\"Who calls F, and with WHAT value in argument N?\" Every direct call/tail-jmp to F (the\n"
        "same index `reach` uses) with each Win64 integer argument traced back to where it was\n"
        "set: 1=rcx 2=rdx 3=r8 4=r9, 5+ = [rsp+0x20], [rsp+0x28], ... Only constants count as\n"
        "values; a load is reported by where it came from, never guessed. Indirect calls are not\n"
        "listed (use `reach` / `callers`). Float arguments (xmm) are not traced.\n"
        "Exit status: 0 ok, 1 error, 3 resolved but no direct call sites.\n",
        "  // callsites <module>  target <name>  +0xRVA (VA ...)\n"
        "  // N direct call/jmp site(s); M analysed\n"
        "  // tracing K argument(s) from the callee's own code (--args N to override)\n"
        "  call site +0x4437C in <caller>+0x2D8   call 0x180045814\n"
        "    arg 1 (rcx) stack      [rsp+0x38]  <- not a constant\n"
        "               from 0x180044375 `mov ecx, dword ptr [rsp + 0x38]`   raw: 8B 4C 24 38\n"
        "               why not a constant: ... (each explanation printed once)\n"
        "Kinds: immediate (a constant: the only kind --arg matches), global, field, stack, retval\n"
        "(a real load; where from is printed), computed, unresolved (with the reason).\n"
        "With --arg: `// filter: arg 1 == V -> X match, Y carry a DIFFERENT constant, Z UNDECIDABLE`.\n"
        "--histogram: `arg 1: N distinct value(s)` then `count x value` lines, most frequent first.\n"
        "Footer: `... N more site(s) not printed (--limit N, --all, or --histogram ...)`.\n",
        "reverseme callsites mylib.dll SetWidgetMode --arg 2=1\n"
        "reverseme callsites haloreach.dll Player_SetUnit --limit 2\n"
        "    (example on haloreach.dll, Halo: Reach) 13 sites; arguments 1-2 of the first two\n"
        "reverseme callsites reach_tag_test.exe 0xEE120 --histogram\n"
        "    (example on a Halo tool build) arg 1 of 4882 calls: 189 distinct tag group\n"
        "    constants, e.g. 411 x 0x77656170 'weap'\n"
        "reverseme callsites reach_tag_test.exe 0xEE120 --arg 1=0x77656170 --limit 1\n"
        "    411 match, 4366 pass another constant, 105 undecidable\n",
        "callers guards xref howto:call-arguments",
        "all"});

    v.push_back({"cases", "switch arms", "flow",
        "a function's switch tables: case value -> handler code",
        "reverseme cases <module> <fn> [--max-arms N] [--json]\n",
        "<module>   the binary (file name); `<module>+0xRVA` also works\n"
        "<fn>       the function holding the switch (any address inside it works)\n",
        "--max-arms N    arms printed per dispatch (default all; alias --max)\n"
        "--json          {module, function, function_rva, image_base, owner_resolved_by,\n"
        "                dispatches:[...], audit}\n"
        "--dll <path>    analyse this file under the module name. WARNING: also records the\n"
        "                path in .reverseme/dllpaths.txt, replacing what that module name means\n"
        "                for later runs\n",
        "For every jump-table switch (`jmp reg` through a table) in the function: which case\n"
        "value goes to which code, and which calls each arm makes. Use it to find where a tag,\n"
        "message id or enum value is handled. The MSVC index bias is recovered (`lea eax,[v-LOW]`\n"
        "means index 0 is case LOW); two-level tables (byte index -> RVA table) are followed;\n"
        "the table is read by two independent readers and any disagreement is reported. A\n"
        "chain of cmp/je is a switch in source but not a table, and is not reported here (read\n"
        "it with `func`).\n"
        "Exit status: 0 ok, 1 error, 3 the function has no indirect dispatch.\n",
        "  // cases <module>  <fn> +0xRVA (VA ...)   bounds +0xSTART..+0xEND\n"
        "  // N indirect dispatch(es) in the decoded body\n"
        "  === dispatch #1  `jmp rcx` @ VA (+RVA)   raw: FF E1\n"
        "    index register, switched value (what is switched on, e.g. [rbx+0x2C]),\n"
        "    bias (case value = table index + B; UNKNOWN -> the case column is the RAW index),\n"
        "    bound (the `cmp`/`ja` range check; NOT FOUND -> entry count UNVERIFIED),\n"
        "    default (the out-of-range target), jump table, entries, table extent, table read\n"
        "  case   index   arm               exit\n"
        "  0x1    1       +0x7B6B08..+0x7B6B23   jmp -> +0x7B6CFC  (6 insns)\n"
        "        call +0x7B6B19  -> <callee> (+RVA)      calls made inside the arm\n"
        "`[idx N]` in the case column = bias unknown. A shared-target note lists cases with\n"
        "identical handlers. `UNRESOLVED: <why>` = an indirect jump whose idiom is not recognised\n"
        "(never silently dropped).\n",
        "reverseme cases mylib.dll DispatchMessage\n"
        "reverseme cases reach_tag_test.exe 0x7B6A70\n"
        "    (example on a Halo tool build) 2 dispatches; #1 switches on [rbx], cases 0x0..0x8\n"
        "reverseme cases reach_tag_test.exe 0xBD4AE0 --json\n"
        "    c_online_file_transfer_manager::update; dispatch #1 has an unknown bias ([idx N])\n",
        "func callsites digest howto:switch-cases",
        "all"});
}

} // namespace rmhelp
