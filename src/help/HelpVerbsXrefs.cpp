// HelpVerbsXrefs.cpp -- help entries (category: xrefs): callers, callees, calltree, callpath,
// xref, xrefdata, ripxref, dataxref, iatxref.
#include "help/HelpData.h"

namespace rmhelp {

// Shared text: the indirect-edge labels printed by callers/callees/calltree/callpath/xref.
#define RM_INDIRECT_LABELS \
    "Indirect edge labels (from the index; --direct hides them):\n" \
    "  vtable C::vfN        slot N of class C's RTTI vtable holds the function. A data edge:\n" \
    "                       there is no calling function, the row shows the vtable address.\n" \
    "  vcall slot 0xK via C a `call [reg+0xK]` whose vtable is known inside the calling function\n" \
    "                       (stored to the object there, or lea'd directly). Exact.\n" \
    "  vcall slot 0xK candidate: C::vfN (this-typed)\n" \
    "                       `call [[this]+0xK]` in a method of class B: one edge per distinct\n" \
    "                       target among B and its derived classes (sets of <= 16 only). A\n" \
    "                       candidate, not a proof: the object may be any of those classes.\n" \
    "  fnptr table 0x<VA> [i]  the function is entry i of a table of 8-byte code pointers that\n" \
    "                       the caller references (lea/mov/call [rip+X]).\n" \
    "  address taken        `lea reg, fn` / `mov reg, imm64` of the function start; it may be\n" \
    "                       called later through that register or stored as a callback.\n" \
    "  data_ptr: table 0x<VA> [i] cell 0x<VA>\n" \
    "                       an 8-byte pointer to the function stored in data outside RTTI\n" \
    "                       vtables (handler tables, callback lists, vtables without RTTI): a\n" \
    "                       data edge with no calling function. The table is the run of\n" \
    "                       function pointers holding the cell, i the slot in it. callers adds\n" \
    "                       `run read by <fns>` (code that references the run) or says no code\n" \
    "                       reads it directly; `table <m> 0x<VA>` decodes it. The SQL `xrefs`\n" \
    "                       table's data_ptr rows are the same edges.\n" \
    "  vtbl_<VA>            appears in place of C when the vtable has no RTTI class name.\n" \
    "Not covered: calls through pointers with no static evidence (heap fields, arguments,\n" \
    "run-time registration). Use `reach` for a reachability verdict.\n"

#define RM_DLL_OPT \
    "--dll <path>   analyse this file under the module name. WARNING: also records the path in\n" \
    "               .reverseme/dllpaths.txt, replacing what that module name means for later\n" \
    "               runs. Normally not needed (see `reverseme help modules`).\n"

void AddVerbsXrefs(std::vector<VerbDoc>& v) {
    v.push_back({"callers", "", "xrefs",
        "list the functions that call a function",
        "reverseme callers <module> <fn> [--direct] [--no-inlined] [--limit N | --all] [--json]\n"
        "reverseme callers <module>+<rva> [options]\n",
        "ARM PE, linked ARM ELF and Mach-O support direct calls and known tail branches only.\n"
        "<module>   the binary's file name (mylib.dll); see `reverseme help modules`\n"
        "<fn>       the callee: a name, an RVA (0x45814), a VA (0x180045814) or sub_<VA>.\n"
        "           An address inside a function counts as that function.\n",
        "--direct       only direct `call` and tail-`jmp` edges (no indirect edges, no inlined copies)\n"
        "--no-inlined   leave out the likely inlined copies (they need a scan of the whole module, about 1 s the first time)\n"
        "--limit N      print at most N rows per list (default 200)\n"
        "--all          print every row\n"
        "--json         one JSON document with every row (never capped)\n"
        RM_DLL_OPT,
        "Answers \"who calls X?\" with one row per calling FUNCTION, from the persistent analysis\n"
        "index (built on first use, about 1-2 s; later runs are instant). Direct callers come\n"
        "first, then indirect edges: vtable slots, virtual calls, function-pointer tables and\n"
        "address-taken sites. A function called 3 times by one caller is listed once; use\n"
        "`xref` to see every call SITE (instruction) instead.\n\n"
        RM_INDIRECT_LABELS,
        "Header: // callers of <module>+<rva>  <name>  <size> b  <N> caller(s)  [D direct + I\n"
        "indirect edge(s) from the index; ...]. Then one row per caller:\n"
        "  <module>+<rva>   <name>   <size> b   <N> caller(s)   [markers]\n"
        "<N> caller(s) is how many functions call THAT row's function (use it to climb up).\n"
        "  [hub]                       the row has >= 200 callers (assert, alloc, memset...)\n"
        "  [not an indexed function start]   the address is not a known function entry\n"
        "  name?   a guessed (low-confidence) name;  sub_<VA>   no name known\n"
        "  (none)  no direct callers -- check the indirect list before calling it dead\n"
        "After `// indirect (N): ...` each row is a caller with its edge label in [..] and\n"
        "`@0x<VA>` = the call instruction, or a `[data: vtable]` row = the vtable holding it, or\n"
        "`<module>+0x<cell>  data_ptr: table ... [data_ptr; run read by ...]` = a pointer in data.\n"
        "`// likely inlined (N function(s), ...)`: functions with no call, where the compiler or the linker (LTCG, LTO)\n"
        "seems to have pasted the body in; [inlined] a strong match (listed first), [inlined?] a weaker one, @ = where. A guess from\n"
        "the code (see `help inlines`), and not complete: a hook or a patch of the function does not reach these.\n"
        "`// ... N more (first M shown; --limit N, --all, or --json)` = rows not printed.\n"
        "--json: {module, fn:{rva,name,size,callers,hub}, callers:[{...}], indirect:[{...,kind,\n"
        "site,aux,slot,label}], inlined:[{...,conf,at}], edges}. stderr: `// index: ... building it now` on first use.\n"
        "Exit: 0 ok, 1 the name/address did not resolve, 2 module or index unavailable.\n",
        "reverseme callers mylib.dll CreateWidget\n"
        "reverseme callers haloreach.dll Player_SetUnit\n"
        "    (example on haloreach.dll, Halo: Reach) 11 calling functions, e.g.\n"
        "    Player_ApplyLoadoutState and Player_Respawn\n"
        "reverseme callers reach_tag_test.exe 0xBDDBE0\n"
        "    (example on reach_tag_test.exe) no direct callers, but 2 indirect edges: slot 5 of\n"
        "    c_http_post_stream's vtable, and a vcall slot 0x28 in c_http_post_stream::unit_test\n"
        "reverseme callers haloreach.dll 0x466C14\n"
        "    (example on haloreach.dll) no code calls it; one data_ptr edge: slot 7 of the\n"
        "    handler table 0x180A50248\n",
        "callees calltree xref table reach howto:who-calls howto:table-handler topic:markers",
        "all"});

    v.push_back({"xdiff", "", "compare",
        "match functions across architectures (an Xbox 360 .xex against an x64 build) from IR fingerprints",
        "reverseme xdiff <module> --a <old build> --b <new build> [--json] [--jobs N]\n",
        "<module>   the module name both builds go by\n"
        "--a <file> the build with names (e.g. a symbol-bearing .xex)\n"
        "--b <file> the build to match it to (x64 .exe/.dll, or another .xex)\n",
        "--json     builddiff's JSON shape: {module, a, b, fnA, fnB, matched, tierA, tierP,\n"
        "           matches:[{a, b, tier, score, changed, suspect, insnsA, insnsB}]}\n"
        "--jobs N   worker processes for the one-time fingerprinting (default: half the cores, at most 8)\n",
        "builddiff compares instruction structure, so it only pairs builds of one architecture. xdiff\n"
        "compares what the decompiler's IR says instead (see `fingerprint`): folded constants, float and\n"
        "read-only values, strings, switch case sets, vtable slots, callees in call order. Tier A pairs\n"
        "functions sharing rare features (mutual best, with a margin); tier P aligns the call sequences of\n"
        "matched pairs and pairs the unmatched calls in step, when they share a feature. Measured on the\n"
        "Reach Jul-2011 .xex vs reach_tag_test.exe: tier A 96%, tier P ~86% against the tag build's real\n"
        "names. The first run fingerprints each build (tens of minutes for ~100k functions; cached per build\n"
        "and decompiler version), later runs take seconds. The GUI's Compare uses it for a .xex.\n",
        "// xdiff <module>: A=<sha16>... (N fns)  B=<sha16>... (M fns)\n"
        "// matched K: anchors a (rare shared features), aligned p (call order)\n",
        "reverseme xdiff haloreach.dll --a halo3_tag_test.xex --b reach_tag_test.exe --json > m.json\n",
        "builddiff fingerprint",
        "all"});
    v.push_back({"fingerprint", "", "xrefs",
        "architecture-neutral IR features of functions, for matching across builds and architectures",
        "reverseme fingerprint <module> --list <rvas.txt> [--out f.jsonl] [--shard I/N]\n"
        "reverseme fingerprint <module> <fn>...\n",
        "<module>   the binary (x64 PE or Xbox 360 .xex)\n"
        "<fn>       a name, an RVA, a VA or sub_<VA>; --list reads one per line\n",
        "--list F       the functions to fingerprint, one per line (e.g. from `sql <m> \"SELECT rva FROM functions\"`)\n"
        "--out F        write the JSON lines to F instead of stdout\n"
        "--shard I/N    only every N-th function starting at I (run N processes in parallel)\n",
        "One JSON line per function from its optimised IR: folded integer constants (c) -- not\n"
        "load/store address offsets, which are struct layouts and differ between 32- and 64-bit\n"
        "builds --, float and read-only constants by value (ro), string literals (s), switch case\n"
        "value sets (sw), direct callees in order (calls), imports (imp), vtable slots as slot\n"
        "numbers (vs), and shape counts. `xdiff` matches a PowerPC .xex against an x64 build from\n"
        "these fingerprints.\n",
        "One line per function; a function the decompiler cannot analyse prints {\"rva\":N,\"err\":...}.\n",
        "reverseme fingerprint halo3_tag_test.xex --list rvas.txt --out xex.fp.jsonl --shard 0/8\n",
        "builddiff symeq callargs",
        "all"});
    v.push_back({"callargs", "", "xrefs",
        "classify each argument passed at every call site of a function",
        "reverseme callargs <module> <callee> [--arg N] [--variable | --const] [--limit N] [--max N] [--json]\n"
        "reverseme callargs <module>+<rva> [options]\n",
        "<module>   the binary's file name (mylib.dll); see `reverseme help modules`\n"
        "<callee>   the called function: a name, an RVA, a VA or sub_<VA> (an import reached through a\n"
        "           `jmp [IAT]` thunk: pass the thunk -- its callers are the real call sites).\n",
        "--arg N        only this 1-based argument (e.g. --arg 3 for memset's length)\n"
        "--variable     keep sites where the argument is NOT a constant (a computed / caller-controlled\n"
        "               value -- the variable-length-write shape); with no --arg, any non-const arg\n"
        "--const        keep sites where it IS a constant (fixed size)\n"
        "--max N        analyse at most N caller functions (default 400; raise to cover every caller)\n"
        "--limit N      print at most N matching sites (default 200)\n"
        "--json         one JSON document with every site\n"
        RM_DLL_OPT,
        "For each call site of <callee>, decompiles the caller and classifies every argument expression\n"
        "into an abstract value over the IR the decompiler already built: a CONSTANT (0x40), a PARAMETER\n"
        "of the caller (a3), an affine form (a2+0x10), a GLOBAL (g_<rva>), a memory load ([mem]), or an\n"
        "opaque variable (var). Answers questions the decompiler alone can't, e.g. \"which memset/memcpy\n"
        "calls take a NON-constant length\" (a variable-length write) -- with provenance, not just yes/no.\n"
        "Works on x64 and PowerPC (Xbox 360) modules.\n",
        "Header: // callargs <callee>  (<N> caller function(s)[, analyzed M -- raise --max]). Then one\n"
        "row per matching site:  0x<VA>  <caller>  (<arg0>, <arg1>, ...). Footer: // <N> matching call\n"
        "site(s). --json: {callee, rva, analyzed, callers, sites:[{site, caller, args:[{kind, val}]}]}.\n",
        "reverseme callargs halo4.dll 0x8104AA --arg 3 --variable\n"
        "    (halo4.dll, the memset import thunk) only the call sites whose LENGTH is computed or\n"
        "    caller-controlled -- e.g. `(var, 0x0, a3)` passes the caller's 3rd argument as the length\n"
        "reverseme callargs mylib.dll memcpy --arg 3 --variable --max 2000\n",
        "callers xref callees howto:who-calls",
        "all"});

    v.push_back({"callees", "", "xrefs",
        "list the functions a function calls",
        "reverseme callees <module> <fn> [--direct] [--limit N | --all] [--json]\n",
        "ARM PE, linked ARM ELF and Mach-O support direct calls and known tail branches only.\n"
        "<module>   the binary's file name\n"
        "<fn>       the caller: a name, RVA, VA or sub_<VA>\n",
        "--direct       only direct `call` and tail-`jmp` targets\n"
        "--no-inlined   leave out the likely inlined copies (they need a scan of the whole module, about 1 s the first time)\n"
        "--limit N      print at most N rows per list (default 200)\n"
        "--all          print every row\n"
        "--json         one JSON document (never capped)\n"
        RM_DLL_OPT,
        "The outgoing side of `callers`: every function this function calls directly (call or\n"
        "tail-jmp), then its indirect calls resolved from the index (virtual calls with a known\n"
        "vtable, this-typed candidates, function-pointer tables, address-taken functions).\n"
        "Imports are not listed here; `imports --sites` and `iatxref` cover calls through the\n"
        "IAT. `vcalls` shows every indirect call site of one function, resolved or not.\n\n"
        RM_INDIRECT_LABELS,
        "Same layout as `callers`. Header: // callees of <module>+<rva> <name> <size> b <N>\n"
        "caller(s) [D direct + I indirect edge(s)...]. Rows, in address order:\n"
        "  <module>+<rva>   <name>   <size> b   <N> caller(s)   [hub]\n"
        "The caller count on a row is that callee's popularity: [hub] (>= 200 callers) marks\n"
        "utilities such as memset or assert handlers that are rarely what you are after.\n"
        "Indirect rows end in [<label>] @0x<VA of the call instruction>.\n"
        "--json: {module, fn:{...}, callees:[{rva,name,size,callers,hub}], indirect:[...], edges}.\n"
        "Exit: 0 ok, 1 unresolved name/address, 2 module or index unavailable.\n",
        "reverseme callees mylib.dll CreateWidget\n"
        "reverseme callees haloreach.dll Player_SetUnit\n"
        "    (example on haloreach.dll) 14 direct callees: Unit_CheckReviveEligibility,\n"
        "    Unit_NotifyVehicleChange, Object_NotifyOwnerUIFlags, several sub_ functions...\n"
        "reverseme callees haloreach.dll Player_SetUnit --json\n",
        "callers calltree vcalls imports howto:who-calls",
        "all"});

    v.push_back({"calltree", "", "xrefs",
        "print the call tree below (or above) a function",
        "reverseme calltree <module> <fn> [--depth N] [--down | --in] [--max N] [--hubs] [--json]\n",
        "ARM PE, linked ARM ELF and Mach-O support direct calls and known tail branches only.\n"
        "<module>   the binary's file name\n"
        "<fn>       the root function: name, RVA, VA or sub_<VA>\n",
        "--depth N      levels to expand (default 3)\n"
        "--down, --out  callees, the default (also `out`). calltree owns --out, so here the\n"
        "               output redirect is spelled --out-file FILE\n"
        "--in, --up     callers instead: who calls the root, who calls them, ...\n"
        "--max N        stop after N printed nodes (default 200); says TRUNCATED\n"
        "--hubs         also expand hub functions (>= 200 callers); default: shown, not expanded\n"
        "--direct       follow only direct call/tail-jmp edges\n"
        "--json         {direction, root, depth, max, truncated, nodes:[{depth, fn, via, seen}]},\n"
        "               nodes in the order the text prints them (fn null = a data-pointer leaf)\n"
        RM_DLL_OPT,
        "Walks the index's call graph from one function, depth-first, two spaces of indent per\n"
        "level. Indirect CALL edges (vcall, candidate, fn-ptr table) are followed too and are\n"
        "labelled; vtable-slot and address-taken edges are not walked. Each function is expanded\n"
        "once; a repeat prints `(seen above)`.\n",
        "Header: // calltree OUT (callees) | IN (callers) <root row> depth N, ...\n"
        "Then one row per node, indented by depth:\n"
        "  <module>+<rva>   <name>   <size> b   <N> caller(s)   [<edge label>]  (seen above)\n"
        "[<edge label>] appears on nodes reached through an indirect edge (see `help callers`).\n"
        "`// TRUNCATED at --max N node(s)` = the tree is cut; raise --max or lower --depth.\n",
        "reverseme calltree mylib.dll CreateWidget --depth 2\n"
        "reverseme calltree haloreach.dll Player_SetUnit --depth 2\n"
        "    (example on haloreach.dll) Player_SetUnit's callees and their callees\n"
        "reverseme calltree haloreach.dll Player_SetUnit --in --depth 1\n"
        "    the callers instead: Player_ApplyLoadoutState, Roster_DisconnectAndCleanup, ...\n",
        "callers callees callpath callchain howto:who-calls",
        "all"});

    v.push_back({"callpath", "", "xrefs",
        "shortest call chain from one function to another",
        "reverseme callpath <module> <from> <to> [--max-depth N] [--up] [--direct] [--json]\n",
        "ARM PE, linked ARM ELF and Mach-O support direct calls and known tail branches only.\n"
        "<module>   the binary's file name\n"
        "<from>     the function the chain starts at (name, RVA, VA, sub_<VA>)\n"
        "<to>       the function it should reach\n",
        "--max-depth N  longest chain searched, in hops (default 12)\n"
        "--up           search caller edges instead: the chain shows <from> being called by\n"
        "               ... by <to> (read each -> as \"is called by\")\n"
        "--direct       direct call/tail-jmp edges only (no retry over indirect edges)\n"
        "--json         {from, to, found, path:[{rva,name,size,callers,hub}], explored, maxDepth}\n"
        RM_DLL_OPT,
        "Breadth-first search over the index's call graph. Direct edges are tried first; only\n"
        "when no direct path exists is the search repeated with the indirect CALL edges (vcall,\n"
        "this-typed candidate, fn-ptr table), and the hops that use them are labelled. Use it\n"
        "to answer \"how does the main loop end up in X?\" or \"can A ever call B?\".\n",
        "Found:  // callpath: H hop(s) from <from> to <to>  (shortest over direct edges | direct +\n"
        "        indirect call edges: NO direct-only path exists; N function(s) explored)\n"
        "        then one row per function on the path, the first indented, the rest after `->`:\n"
        "          -> <module>+<rva>   <name>   <size> b   <N> caller(s)   [<edge label>]\n"
        "        A label in [..] marks a hop that is an indirect edge (see `help callers`).\n"
        "Not found: `// callpath: NO path ... within N hop(s)` plus hints (reach, vcalls,\n"
        "        --max-depth). Absence is not proof: calls through data the index cannot see\n"
        "        (heap function pointers, callbacks registered at run time) are missing.\n"
        "Exit: 0 found, 3 no path, 1 unresolved name/address, 2 module or index unavailable.\n",
        "reverseme callpath mylib.dll main CreateWidget\n"
        "reverseme callpath reach_tag_test.exe 0xAD530 0xD4B280\n"
        "    (example on reach_tag_test.exe) 3 hops: main_loop_body_main_part -> sub_140228B40 ->\n"
        "    cheat_drop_object -> sub_140D4B280\n"
        "reverseme callpath haloreach.dll Player_Respawn Player_SetUnit\n"
        "    (example on haloreach.dll) 1 hop: Player_Respawn calls Player_SetUnit directly\n",
        "calltree callers reach callchain howto:who-calls howto:reachability",
        "all"});

    v.push_back({"xref", "", "xrefs",
        "every call site (instruction) that calls a function",
        "reverseme xref <module> <fn|addr>... [--max N] [--all] [--direct] [--json]\n"
        "reverseme xref <module>+<rva> [options]\n",
        "ARM PE, linked ARM ELF and Mach-O list direct calls and known tail branches.\n"
        "Incoming Swift resume references appear separately in continuations unless --direct.\n"
        "<module>   the binary's file name\n"
        "<fn|addr>  one or more functions (name, RVA, VA, sub_<VA>). An address inside a\n"
        "           function means that function; an address outside any function (a global)\n"
        "           is looked up exactly.\n",
        "--max N        print at most N sites per list (default 200; --max 0 = all; --limit N\n"
        "               is the same)\n"
        "--all          also list address-taken code sites (lea/mov of the address, call/jmp\n"
        "               through a [ptr]) after the call sites\n"
        "--direct       omit the indirect section (also --no-indirect)\n"
        "--json         one JSON document (an array of them for several <fn>)\n"
        RM_DLL_OPT,
        "Where `callers` lists FUNCTIONS, xref lists SITES: one line per call/jmp/jcc\n"
        "instruction that targets the function (11 functions may make 13 calls). Each site is\n"
        "reported at the start of its instruction, with the function that contains it. Then\n"
        "the indirect edges from the index (vtable slots, virtual calls, fn-ptr tables,\n"
        "address-taken). For data references to a global use `xrefdata`, `ripxref` or\n"
        "`dataxref`.\n\n"
        RM_INDIRECT_LABELS,
        "Header: // Callers of: <name> @ <VA>   (<module>+<rva>)  [<- function containing ...]\n"
        "Site rows:\n"
        "  0x<site VA>  in  <fn> (entry: <VA>)   [<kind>  <instruction>]  <module>+<rva>\n"
        "  <kind> = call, jmp (tail call) or jcc (conditional tail jump); with --all also lea,\n"
        "  read, write, call [ptr], jmp [ptr]. `in (no known function)` = outside every function.\n"
        "Indirect rows: `0x<VA>  in  <fn> (entry: <VA>)   [<label>]` (the vcall instruction) or\n"
        "  `0x<VA>  data  <module>+<rva>   [vtable C::vfN]` (the vtable slot itself), or\n"
        "  `0x<VA>  data  <module>+<rva>   [data_ptr: table ... [i] cell ...]` (a pointer in data).\n"
        "Footer: // N direct call/jmp site(s), M indirect; K address-taken code site(s) ...\n"
        "`//   ... N more call site(s) not printed` = raise --max.\n"
        "--json: {module, query, target:{rva,va,name,size}, query_rva, in_function,\n"
        "  sites:[{site,va,kind,text,in,in_rva}], address_taken:[...] (with --all),\n"
        "  indirect:[{rva,name,kind,site,aux,slot,label}] (the callers --json rows),\n"
        "  counts:{direct,indirect,address_taken}, capped, max, indirect_omitted}. Several <fn>\n"
        "  give an array of these objects.\n"
        "Exit: 0 ok, 1 a target did not resolve, 2 module not found.\n",
        "reverseme xref mylib.dll CreateWidget\n"
        "reverseme xref haloreach.dll Player_SetUnit\n"
        "    (example on haloreach.dll) 13 call sites in 11 functions, e.g.\n"
        "    0x18004437C  in  Player_ApplyLoadoutState (entry: 0x1800440A4)   [call ...]\n"
        "reverseme xref reach_tag_test.exe 0xBDDBE0\n"
        "    (example on reach_tag_test.exe) 0 direct sites, 2 indirect: the vtable slot\n"
        "    0x141982870 [vtable c_http_post_stream::vf5] and a vcall in ...::unit_test\n"
        "reverseme xref reach_tag_test.exe 0xBDDBE0 --json\n"
        "    the same as one JSON document: counts {direct:0, indirect:2, address_taken:0}\n",
        "callers ripxref xrefdata entry reach howto:who-calls",
        "all"});

    v.push_back({"table", "", "xrefs",
        "decode a table of function pointers: one line per slot saying what it does",
        "reverseme table <module> <addr|name> [--count N] [--json]\n",
        "<module>     the binary's file name\n"
        "<addr|name>  the first cell of the table (RVA, VA or a data name)\n",
        "--count N    read exactly N slots, past slots that are not function pointers (default:\n"
        "             stop at the first slot that is not a pointer to an indexed function start)\n"
        "--json       one JSON document\n"
        RM_DLL_OPT,
        "For handler tables, callback lists and vtables without RTTI: each slot's target and a\n"
        "one-line gist from the index -- `empty`, `returns 0xC`, `tail to X`, `string '...'`,\n"
        "`calls A, B (+N)`, `N indirect call(s)` (the facts `explain` leads with). Then who refers\n"
        "to the table: code that reads its base RIP-relatively, functions the index links to any\n"
        "of its cells (fnptr_table edges), and 8-byte pointers to its base stored in data. A\n"
        "handler whose `callers` shows only a data_ptr edge is found here with its neighbours.\n",
        "Header: // table <module> 0x<VA> (<module>+0x<rva>): N slot(s)\n"
        "  [  i] 0x<target VA>  <name>   <gist>        or   [  i] 0x<value>  (null) / (not a function start)\n"
        "Then `// referrers of the table`: xref-style site lines, `functions the index links to a\n"
        "cell (...)`, `0x<VA>  data  <module>+<rva>   [a pointer to the table base]`, or `(none\n"
        "found ...)`. --json: {module, table, rva, count, slots:[{slot, cell, value, rva, name,\n"
        "gist, function}], code_refs, cell_readers, data_refs}.\n"
        "Exit: 0 ok, 1 unresolved, 2 module/index unavailable, 3 the first slot is not a function.\n",
        "reverseme table haloreach.dll 0x180A50248\n"
        "    (example on haloreach.dll) 16 slots of a network-message handler table: [1] string\n"
        "    'game_engine_request_boot_player', [2] returns 0xC, [7] string 'game engine request\n"
        "    boot player'; referenced by one pointer in data at 0x180C0D4D0\n"
        "reverseme table haloreach.dll 0x180A3B060 --count 24 --json\n",
        "callers xref xrefdata dataxref howto:table-handler",
        "all"});

    v.push_back({"xrefdata", "", "xrefs",
        "code reading/writing an address, plus data pointers to it",
        "reverseme xrefdata <module> <addr|name> [--max N]\n",
        "<module>     the binary's file name\n"
        "<addr|name>  a global, string, table or function: RVA, VA or name\n",
        "--max N      print at most N code sites (default: all), also passed to dataxref\n"
        RM_DLL_OPT,
        "Two answers in one: (1) every instruction that references the address RIP-relatively\n"
        "(mov/lea/cmp [rip+X] ...), with its kind and containing function; (2) the `dataxref`\n"
        "report for the same address: 8-byte pointers and 4-byte RVA entries to it stored in\n"
        "data, and the code that loads them. Use it for \"who uses this global/string/table?\".\n"
        "`ripxref` is the faster, code-only scan that also catches image-base-relative indexing\n"
        "(`[reg + rax*8 + 0xRVA]`), which xrefdata's first part does not count.\n",
        "Part 1 header: // xrefdata <module>+<rva>  (<VA>): N code reference(s) (RIP-relative ...)\n"
        "  0x<site VA>  in  <fn> (entry: <VA>)   [<kind>  <instruction>]  <module>+<rva>\n"
        "  <kind> = read, write, lea (address taken, e.g. passed as a pointer), call [ptr],\n"
        "  jmp [ptr]. `//   (capped at --max N)` = more exist.\n"
        "Part 2 (after a blank line) is exactly `dataxref`'s output; see `help dataxref`.\n"
        "Exit: 0 ok, 1 unresolved, 2 module not found.\n",
        "reverseme xrefdata mylib.dll 0x180A28D40\n"
        "reverseme xrefdata haloreach.dll 0xA28D40 --max 3\n"
        "    (example on haloreach.dll) 892 code references to the global (3 printed), then\n"
        "    \"0 genuine data reference(s)\": nothing in data points at it\n",
        "ripxref dataxref fieldio howto:global-access",
        "all"});

    v.push_back({"ripxref", "xrefcode", "xrefs",
        "every instruction that references an address (code scan)",
        "reverseme ripxref <module> <addr> [--in <fn>] [--range <lo>-<hi>] [--max N]\n"
        "                  [--limit N | --all] [--json]\n",
        "<module>   the binary's file name (or <module>+<rva> as one word)\n"
        "<addr>     the referenced address: global, string, vtable or function (RVA, VA, name)\n",
        "--in <fn>          only sites inside this function (repeatable); much faster\n"
        "--range <lo>-<hi>  only sites in this RVA/VA window (repeatable)\n"
        "--max N            stop the scan after N sites (footer says `capped by --max`)\n"
        "--limit N          print at most N sites (default 200); all are still counted\n"
        "--all              print every site\n"
        "--json             {module, rva, va, count, capped, scope, sites:[{at, kind, in, in_rva,\n"
        "                   in_off, text}], caveat}\n"
        RM_DLL_OPT,
        "Disassembles every executable byte (not just known functions) and reports each\n"
        "instruction whose operand resolves to the address: RIP-relative memory operands\n"
        "(lea/mov/cmp [rip+X]), direct call/jmp, and image-base-relative indexing\n"
        "(`mov rsi,[r14+rax*8+0xA28D40]`, labelled `base?` because the base register holding\n"
        "the image base is an assumption). It also self-checks a zero result. A whole-binary\n"
        "scan takes a second or more on big files; --in makes it instant.\n"
        "Zero sites does NOT mean dead code: the address can be reached through a vtable, a\n"
        "jump/function table or a register. `reach` gives a verdict.\n",
        "One row per site:\n"
        "  <module>+<rva>  <kind>  in <fn>+<off> [(how)]   <instruction>\n"
        "  <kind> = lea, read, write, call, jmp, rip (other use) or base? (image-base indexing).\n"
        "  (how): `(via .pdata)`, `(via --in/--range)`, or `(nearest preceding start -\n"
        "  UNVERIFIED)` when the owner is only the closest function start before it (shown as\n"
        "  sub_<VA>, never a guessed name). `in (no function)` = outside every function.\n"
        "Footer: // ripxref <module> -> +0x<rva>: N referencing site(s) [capped] [scope: ...]\n"
        "`// ... N more site(s) not printed` = raise --limit. `coverage: N of M in-scope byte(s)\n"
        "could NOT be decoded` is normal (padding/data) but means a site could hide there.\n"
        "Exit: 0 ok (also for 0 sites), 1 unresolved, 2 module not found.\n",
        "reverseme ripxref mylib.dll 0x180A28D40 --max 20\n"
        "reverseme ripxref haloreach.dll 0xA28D40 --max 5\n"
        "    (example on haloreach.dll) 4 lea sites and one `base?` table index into the global\n"
        "reverseme ripxref haloreach.dll Player_SetUnit --in Player_ApplyLoadoutState\n"
        "    the one call to Player_SetUnit inside Player_ApplyLoadoutState (+0x2D8)\n",
        "xrefdata dataxref xref fieldio reach howto:global-access",
        "all"});

    v.push_back({"dataxref", "", "xrefs",
        "data pointers to an address and the code loading them",
        "reverseme dataxref <module> <addr> [--near [--window N]] [--max N] [--json]\n",
        "<module>   the binary's file name\n"
        "<addr>     a function, string or global (RVA, VA or name)\n",
        "--near         also list code that loads NEARBY table slots (+-0x800 bytes): finds the\n"
        "               dispatcher of a function/jump table that is indexed, not loaded per slot\n"
        "--window N     the --near distance (implies --near; default 0x800)\n"
        "--max N        stop after N data references\n"
        "--json         {module, rva, va, unwind_filtered, window, entries:[{at, entry, section}],\n"
        "               dispatchers:[{at, in, in_rva, in_off, near_entry, text}], capped}\n"
        RM_DLL_OPT,
        "Finds where the address is STORED in data: an absolute 8-byte pointer (qword) or a\n"
        "4-byte RVA table entry (rva32) in .rdata/.data, ignoring unwind (.pdata) entries.\n"
        "Then, exactly, the code that loads each such slot, or the record that holds it (slot\n"
        "minus 0/8/16: e.g. an assert record {expr, file, line} whose field points at a\n"
        "string). This is how a function reached only through a vtable, handler table or\n"
        "registration record is traced back to code: target -> table entry -> loader -> its\n"
        "callers (ripxref/callers on the loader's function).\n",
        "Header: // dataxref <module> -> +0x<rva> (VA ...): N genuine data reference(s)\n"
        "  qword  @ RVA 0x<slot> (<section>)     an 8-byte pointer to the target\n"
        "  rva32  @ RVA 0x<slot> (<section>)     a 4-byte RVA entry (MSVC tables)\n"
        "Loader rows: <module>+<rva>  in <fn>+<off>  <instruction>  (why), where why is\n"
        "  `loads entry 0x<slot>` (the slot itself), `record 0x<rec>, entry at field +0x<k>`\n"
        "  (the record that contains the slot) or, with --near, `near table entry 0x<slot>`.\n"
        "`// (filtered N unwind/.pdata reference(s))` is normal. 0 references prints `no genuine\n"
        "dispatch/vtable references` (the target is probably used through a register or a\n"
        "struct field). Footer: N table entr(y/ies), M exact loader site(s), and next steps.\n"
        "A vtable slot usually has 0 loaders: code loads the vtable start, not the slot.\n"
        "Exit: 0 ok, 1 unresolved, 2 module not found.\n",
        "reverseme dataxref mylib.dll 0x180001A30\n"
        "reverseme dataxref reach_tag_test.exe 0x161D240\n"
        "    (example on reach_tag_test.exe) an assert string held by 2 records in .rdata, and\n"
        "    the 3 `lea rcx` sites that load those records (in player_reset and 2 sub_ functions)\n"
        "reverseme dataxref reach_tag_test.exe 0xBDDBE0\n"
        "    one qword in .rdata: slot 5 of c_http_post_stream's vtable; 0 exact loaders\n",
        "xrefdata ripxref reach findstr class howto:global-access howto:class-vtable",
        "all"});

    v.push_back({"iatxref", "xrefiat", "xrefs",
        "call sites of imported functions, bucketed by import",
        "reverseme iatxref <module> [pattern] [--sites] [--json]\n",
        "<module>   the binary's file name\n"
        "[pattern]  keep imports whose \"DLL name\" text contains it (case-insensitive), e.g.\n"
        "           CreateFile or ws2_32\n",
        "--sites        also list each call site and the function containing it (also\n"
        "               --callers, --callsites)\n"
        "--json         {module, targets:[{iat_rva, import, xrefs, sites:[{at, kind, fn,\n"
        "               in_fn_off}]}]}\n"
        RM_DLL_OPT,
        "One scan of the executable sections buckets every `call [rip+IAT]` (FF15) and\n"
        "`jmp [rip+IAT]` (FF25) by the import slot it goes through, sorted by count. It\n"
        "answers \"who calls CreateFileW / recv / an ordinal-only import?\" for all imports at\n"
        "once. Calls that first load the IAT pointer into a register are not counted; use\n"
        "`ripxref <module> <IAT VA>` to see every reference to one slot.\n",
        "Header: // iatxref <module>: N IAT slot(s) with >=1 direct call site (of M imports)\n"
        "Rows:   <count>  IAT +0x<slot rva>   <DLL> <import name | #ordinal>\n"
        "With --sites, under each row:  call +0x<site rva>    in <fn>+0x<off>   (call or jmp;\n"
        "the function comes from .pdata, so it prints as sub_<VA> or a known name).\n"
        "Exit: 0 ok, 1 usage, 2 module not found.\n",
        "reverseme iatxref mylib.dll CreateFile --sites\n"
        "reverseme iatxref haloreach.dll CreateFile\n"
        "    (example on haloreach.dll) CreateFileW 7 call sites, CreateFileA 1\n"
        "reverseme iatxref haloreach.dll CreateFileW --sites\n"
        "    each of the 7 sites, e.g. `call +0x423AE  in QueryFilmFileSize+0xFE`\n",
        "imports ripxref callers",
        "all"});
}

} // namespace rmhelp
