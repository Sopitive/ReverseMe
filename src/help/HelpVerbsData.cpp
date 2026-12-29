// HelpVerbsData.cpp -- help entries (category: data): fieldwrite, fieldread, fieldio,
// funcwrites, readstatic, ptrchain, tls, tlsslot.
#include "help/HelpData.h"

namespace rmhelp {

#define RM_DLL_OPT \
    "--dll <path>        analyse this file under the module name. WARNING: also records the\n" \
    "                    path in .reverseme/dllpaths.txt, replacing what that module name\n" \
    "                    means for later runs (see `reverseme help modules`)\n"

void AddVerbsData(std::vector<VerbDoc>& v) {
    v.push_back({"fieldwrite", "xfieldw", "data",
        "who writes [reg+disp]: every store to a struct field offset",
        "reverseme fieldwrite <module> <disp> [--in <fn|rva>] [--range <lo>-<hi>] [options]\n",
        "<module>   the PE file name (mylib.dll); see `reverseme help modules`\n"
        "<disp>     the field offset (displacement) in hex, e.g. 0x1CC (0x optional)\n",
        "--in <fn|rva>       only inside that function (name or address); repeatable.\n"
        "                    Without --in/--range the whole binary is decoded (~20 s on a\n"
        "                    30 MB DLL) and small offsets like 0x10 match everywhere\n"
        "--range <lo>-<hi>   only inside this RVA or VA range (also lo..hi); repeatable\n"
        "--base-reg <reg>    only stores whose base register is <reg> (e.g. rdi); also --reg\n"
        "--size 1|2|4|8      only stores of that width\n"
        "--val N             only stores of the immediate value N (decimal or 0x...)\n"
        "--also <disp>       also search another displacement known to name the same storage\n"
        "--rebased <K>       the field is also reached through a sub-object `lea rcx,[obj+K]`:\n"
        "                    also searches disp-K and disp+K. K is the sub-object OFFSET, not\n"
        "                    the other displacement (a warning is printed if it looks wrong)\n"
        "--auto-alias        discover such K values from `lea rX,[rY+K]` in the image\n"
        "--materialised      also stores whose offset arrives in a register\n"
        "                    (`mov eax,0x30 ; mov [rdi+rax],rbx`); runs the fieldio engine\n"
        "--mat-window N      instructions allowed between the mov and the use (default 16)\n"
        "--both              writers AND readers (= fieldio)\n"
        "--max N             stop after N sites (default: no cap; header says (capped))\n"
        "--limit N / --all   sites PRINTED in text mode (default 300; all are still counted)\n"
        "--json              one JSON document with every site\n"
        RM_DLL_OPT,
        "Decodes the code (from raw bytes) and lists every instruction that stores to memory\n"
        "at [register + <disp>], including read-modify-write forms (or/and/add/inc/bts on the\n"
        "field). Use it to answer \"who sets this struct member\" when you know the offset, for\n"
        "example from a decompile (`*(_DWORD *)(a1 + 0x1CC) = ...`) or from `digest`.\n"
        "Stack-frame writes ([rsp+X], or [rbp+X] when rbp is the frame pointer per the unwind\n"
        "info) are still listed but tagged [frame local]: they are locals, not struct fields.\n"
        "0 sites is NOT proof that nothing writes the field: the same storage can be reached\n"
        "through another base at another displacement (--rebased/--also), through a register\n"
        "offset (--materialised), or with the offset folded into an array index (the footer\n"
        "notes how the offset factors so you can bytesearch the folded constant).\n",
        "One line per site:\n"
        "  <module>+0xRVA   in <function>+0xOFF   <instruction>   [notes]\n"
        "  <function> is a name from the name provider; `name?` = a guessed name, sub_<VA> =\n"
        "  unnamed. A suffix (via .pdata) / (via --in/--range) / (nearest preceding start -\n"
        "  UNVERIFIED) says how the owning function was found when the analyzer did not know it.\n"
        "  [rmw: ...]          read-modify-write, e.g. `bit(s) SET via mask` for `or [x],imm`\n"
        "  (eax = 0x...)       a resolved value being stored\n"
        "  [frame local]       a stack-frame write, not a struct field\n"
        "  <- +0xRVA ...       lines under a store: the load of the SAME field and each modifier\n"
        "                      in between, oldest first (the store is a read-modify-write)\n"
        "Footer: `// fieldwrite <module> -> [reg+0xDISP] (sized) ==imm: N write site(s), M of\n"
        "them read-modify-write  [scope: ...]`, then `// ... N more site(s) not printed` when\n"
        "over --limit, and the index-folding NOTE. --json: {module, disp, base_reg, want_value,\n"
        "want_size, count, rmw_count, capped, scope, sites:[{at, in, in_rva, in_off, in_how,\n"
        "size, kind, note, text, frame_local, loads_field_at, modifiers}]}.\n"
        "Exit status: 0 (also when nothing matched), 1 bad arguments, 2 module not found.\n",
        "reverseme fieldwrite mylib.dll 0x1CC --in CreateWidget\n"
        "    stores to +0x1CC inside one function (fast)\n"
        "reverseme fieldwrite haloreach.dll 0x1CC --in Player_SetUnit\n"
        "    (example on haloreach.dll, Halo: Reach) 2 sites: `or dword ptr [rdi + 0x1cc],\n"
        "    0xffffffff [rmw: bit(s) SET via mask]` and `mov dword ptr [rax + 0x1cc], r15d`\n"
        "reverseme fieldwrite haloreach.dll 0x8C --in Player_SetUnit --size 4\n"
        "    the 4-byte store `mov dword ptr [rsi + rbp + 0x8c], eax`\n"
        "reverseme fieldwrite mylib.dll 0x30 --base-reg rdi --val 1 --json\n"
        "    whole binary: writes of the constant 1 through rdi, as JSON\n",
        "fieldread fieldio funcwrites digest howto:field-access howto:struct-layout",
        "all"});

    v.push_back({"fieldread", "xfieldr", "data",
        "who reads [reg+disp], and what happens to the value",
        "reverseme fieldread <module> <disp> [--in <fn|rva>] [--range <lo>-<hi>] [options]\n",
        "<module>   the PE file name (mylib.dll)\n"
        "<disp>     the field offset in hex, e.g. 0x50\n",
        "--in <fn|rva>       only inside that function; repeatable (strongly recommended)\n"
        "--range <lo>-<hi>   only inside this RVA/VA range; repeatable\n"
        "--base <reg>        only accesses through that base register (also --base-reg, --reg)\n"
        "--size 1|2|4|8      only accesses of that width\n"
        "--val N             only accesses involving the immediate N\n"
        "--also <disp>, --rebased <K>   other displacements for the same storage (see fieldwrite)\n"
        "--materialised      also accesses whose offset arrives in a register; such hits are\n"
        "                    INFERRED and tagged [materialised] (--mat-window N, default 16)\n"
        "--follow N          instructions to follow the loaded value (default 40)\n"
        "--follow-blocks N   basic blocks to follow it across (default 6)\n"
        "--no-stack          drop frame-pointer based accesses (locals)\n"
        "--no-lea            drop `lea` (address-of) sites\n"
        "--both              readers AND writers (= fieldio)\n"
        "--selftest          cross-check that reads UNION writes miss no instruction that\n"
        "                    mentions the displacement (exit 5 if one is missed)\n"
        "--max N             stop after N sites; --limit N / --all  sites printed (default 100)\n"
        "--json              one JSON document\n"
        RM_DLL_OPT,
        "Lists every instruction that reads [register + <disp>] (mov, movzx, movsx, test, cmp,\n"
        "and read-modify-write forms), then follows the loaded register forward for a few\n"
        "blocks and says what consumes it: a branch, a call argument, a store, a return.\n"
        "Decodes from raw bytes; every hit prints its bytes; undecodable bytes are counted and\n"
        "re-checked, never silently dropped. `unknown` is a real answer (the value was not used\n"
        "before the follower stopped), not a failure.\n",
        "Header: `// fieldread <module> -> [reg+0xDISP] (sized): N site(s)  [scope: ...]`, then\n"
        "possible notes: REJECTED (mis-decoded starts discarded), UNRESOLVED (raw bytes that\n"
        "encode the offset but no instruction explains; an upper bound, usually data), RECOVERED\n"
        "(sites found after a decoder desync, marked [recovered]), MATERIALISED.\n"
        "Then per site, three kinds of line:\n"
        "  <module>+0xRVA   in <function>+0xOFF   [kind]   (base note)\n"
        "      kind: read, write, rw (read-modify-write), addr (lea of the field)\n"
        "      (base is a FRAME POINTER - a frame local, not a struct field): a stack local\n"
        "  <instruction text>                     ; <instruction bytes>\n"
        "      -> <consumer>   what happens to the value:\n"
        "         cmp ... ; jne +0x42  ->  taken 0x..., else 0x...   a branch tests it\n"
        "         arg N (rcx) of call <fn>      passed as argument N\n"
        "         stored to <dest>              copied (OUT-PARAMETER when dest is an argument)\n"
        "         returned (value is in rax at ret)\n"
        "         value ladder: N predicates test this value   a switch / if-else chain\n"
        "         read-modify-write: ...        the instruction rewrites the field in place\n"
        "         unknown -- no consumer observed ... (reason)\n"
        "Footer `// ... N more hit(s) not printed` when over --limit. --json: {verb, module,\n"
        "disp, base_reg, want_size, scope, count, capped, decode:{...}, sites:[{at, kind, size,\n"
        "in, in_rva, in_off, base, stack_based, materialised, text, bytes, consumers:[{kind, at,\n"
        "text, predicate, taken, not_taken, arg_index, target}]}], selftest}.\n"
        "Exit status: 0, 1 bad arguments, 2 module not found, 5 --selftest failed.\n",
        "reverseme fieldread mylib.dll 0x50 --in CreateWidget --size 8\n"
        "reverseme fieldread haloreach.dll 0x10 --in Player_SetUnit --size 1\n"
        "    (example on haloreach.dll, Halo: Reach) `cmp byte ptr [rax + 0x10], 3` ->\n"
        "    `jne +0x42 -> taken 0x180045A4C (skips forward), else 0x180045A0A`\n"
        "reverseme fieldread haloreach.dll 0x50 --in Player_SetUnit --size 8\n"
        "    six reads; two feed branches, one is a frame local ([rsp + 0x50])\n",
        "fieldwrite fieldio digest guards howto:field-access",
        "all"});

    v.push_back({"fieldio", "xfieldio fieldrw", "data",
        "writers and readers of one field offset, in address order",
        "reverseme fieldio <module> <disp> [--in <fn|rva>] [--range <lo>-<hi>] [options]\n"
        "reverseme fieldio <module> +0xOFF --via <global> [options]\n",
        "<module>   the PE file name (mylib.dll)\n"
        "<disp>     the field offset in hex, e.g. 0x1CC (a leading + is accepted)\n",
        "Same options as fieldread: --in, --range, --base <reg>, --size, --val, --also,\n"
        "--rebased, --materialised [--mat-window N], --follow N, --follow-blocks N, --no-stack,\n"
        "--no-lea, --selftest, --max N, --limit N (default 100) / --all, --json, --dll <path>.\n"
        "--via <global>   only accesses to field <disp> of the object whose pointer is stored in\n"
        "                 <global> (an address, g_/qword_<VA> or a data name): the functions that\n"
        "                 reference the global (index), and in them only the hits whose base\n"
        "                 register may hold the qword loaded from it (forward dataflow over the\n"
        "                 function's blocks: `mov r, [rip+G]`, register copies; any other write or\n"
        "                 a call ends it). Kept hits carry `[via *g_<VA> loaded at 0x...]`.\n",
        "One command for \"who produces and who consumes this field\": the union of fieldwrite and\n"
        "fieldread, ordered by address, with read consumers followed as in fieldread. Equivalent\n"
        "to `fieldread --both`. Scope it with --in when you can: without --in or --range the\n"
        "whole binary is decoded (about 20 s on a 30 MB DLL; 0.5 s with --in).\n",
        "Same layout as fieldread: a `// fieldio <module> -> [reg+0xDISP]: N site(s) [scope]`\n"
        "header, then per site `<module>+0xRVA in <function>+0xOFF [kind]` with kind read, write,\n"
        "rw or addr, the instruction and its bytes, and `->` consumer lines for reads.\n"
        "`name?` = guessed function name, sub_<VA> = unnamed. --selftest appends a\n"
        "`---- self-test ----` block ending PASS or FAIL. --json as fieldread (verb \"fieldio\").\n"
        "Exit status: 0, 1 bad arguments, 2 module not found, 5 --selftest failed.\n",
        "reverseme fieldio mylib.dll 0x1CC --in CreateWidget\n"
        "reverseme fieldio haloreach.dll 0x1CC --in Player_SetUnit\n"
        "    (example on haloreach.dll, Halo: Reach) +0x458A9 [rw] `or dword ptr [rdi + 0x1cc],\n"
        "    0xffffffff` and +0x4594C [write] `mov dword ptr [rax + 0x1cc], r15d`\n"
        "reverseme fieldio haloreach.dll +0x1EC10 --via 0x1824FB728\n"
        "    accesses to +0x1EC10 of the object haloreach.dll keeps a pointer to at 0x1824FB728\n"
        "reverseme fieldio haloreach.dll 0x1CC --in Player_SetUnit --selftest\n"
        "    the same, plus the self-test that no mention of +0x1CC was missed\n",
        "fieldwrite fieldread funcwrites digest explain howto:field-access howto:struct-layout howto:global-writers",
        "all"});

    v.push_back({"funcwrites", "funcstores", "data",
        "every store in one function, with the value written",
        "reverseme funcwrites <module>+<rva>\n"
        "reverseme funcwrites <module> <addr|name>\n",
        "<module>+<rva>    the function (any address inside it works)\n"
        "<addr|name>       an RVA, a VA (>= image base), or a function name\n",
        "--no-project      ignore project (.proj) labels\n"
        RM_DLL_OPT,
        "Dumps every memory store in the function with the value being written resolved where\n"
        "the code makes it a constant, plus a one-level follow of pointers into the image.\n"
        "Turns an initializer (a registry, a vtable install, a table of 90 `[base+N] = &x`) into\n"
        "a flat dest <- value table without reading the decompile. The function's extent comes\n"
        "from .pdata (else the analyzer, capped at the next function and the final ret).\n",
        "Header: `// <module>+0xRVA  --  N store(s) in [0xSTART, 0xEND)  [dest <- value; ...]`.\n"
        "One line per store:\n"
        "  +0xOFF  <instruction>  ; <reg> = <value> -> [+0]=<qword> (code|data)\n"
        "  +0xOFF               offset of the store from the function start\n"
        "  ; eax = 0x47800000   the value the stored register holds (here a float bit pattern)\n"
        "  -> [+0]=0x... (code) the value is an address in the image; its first qword is shown.\n"
        "                       A data address whose first qword is code is usually a vtable:\n"
        "                       the store installs it in an object (check with `class`).\n"
        "Stores to [rsp+X] at +0x0000.. are the prologue saving registers.\n",
        "reverseme funcwrites mylib.dll Widget_Init\n"
        "reverseme funcwrites haloreach.dll Player_SetUnit\n"
        "    (example on haloreach.dll, Halo: Reach) 19 stores, e.g. `+0x0105 mov dword ptr\n"
        "    [rsi + rbp + 0x8c], eax  ; eax = 0x47800000`\n"
        "reverseme funcwrites reach_tag_test.exe 0xBDE250\n"
        "    `mov qword ptr [rbp + 0x480], rax ; rax = 0x141982848 -> [+0]=0x140BDD730 (code)`:\n"
        "    the c_http_post_stream vtable being stored into an object on the stack\n",
        "fieldwrite func class vtable howto:class-vtable",
        "all"});

    v.push_back({"readstatic", "staticread peek sread", "data",
        "read bytes and pointers at an address in the file",
        "reverseme readstatic <module>+<rva> [size]\n"
        "reverseme readstatic <module> <addr|name> [size]\n",
        "<module>+<rva>   address as module+RVA\n"
        "<addr|name>      an RVA, a VA (>= image base), or a name\n"
        "[size]           bytes to read, decimal or 0x hex (default 64; clamped to 1 MB, and\n"
        "                 the output says so)\n",
        RM_DLL_OPT,
        "Reads the bytes the PE file holds at that address, with no process attached. Bytes in\n"
        "uninitialised data (.bss, past a section's raw size) read as 0. Use it to look at a\n"
        "global's initial value, a string, a table of function pointers or a vtable. `read` is\n"
        "the LIVE equivalent (needs attach).\n",
        "Header: `// <module>  read N bytes @ va 0x... (rva 0x..., <section>, file off 0x...)`.\n"
        "Then a hex dump, 16 bytes per line: VA, bytes, |ASCII|. Then, when they make sense:\n"
        "  floats:  +0x00 2  +0x04 300      each dword read as a float\n"
        "  qwords (in-image pointers resolved):\n"
        "    +0x00  0x180A28D00  -> .rdata   each qword that points into the image, with the\n"
        "                                    section it lands in (-> .text = a code pointer)\n"
        "A run of qwords all `-> .text` is a function-pointer table or a vtable: try `vtable`.\n",
        "reverseme readstatic mylib.dll+0x1A30 32\n"
        "reverseme readstatic haloreach.dll+0xA28D40 32\n"
        "    (example on haloreach.dll, Halo: Reach) four qwords, each `-> .rdata`\n"
        "reverseme readstatic reach_tag_test.exe+0x1982848 48\n"
        "    six qwords `-> .text`: the c_http_post_stream vtable's first six slots\n",
        "vtable ptrchain addr sections read howto:global-access",
        "all"});

    v.push_back({"ptrchain", "chainstatic", "data",
        "resolve a pointer-chain expression as far as the file allows",
        "reverseme ptrchain <module> \"<expr>\"\n",
        "<module>   the PE file name\n"
        "<expr>     hops, written without spaces (quote it in the shell):\n"
        "             [0xRVA]       read the qword stored at that RVA/VA in the file\n"
        "             +0xN          add an offset\n"
        "             [+0xN]        add an offset, then read the qword there\n"
        "             gs:[0x58]     the thread's TLS pointer array (TEB, runtime only)\n"
        "             [idx@0xRVA]   index that array by the u32 slot number stored at RVA\n",
        RM_DLL_OPT,
        "Walks a symbolic chain the way the code does (e.g. what a decompile shows as\n"
        "`*(*(gs:0x58)[TlsIndex] + 0x60)`) and marks each hop STATIC (the file gives the value)\n"
        "or RUNTIME-ONLY (only a live process can), saying WHY and what would pin it. Use it\n"
        "before attaching: it tells you which hops `chain` will have to read live.\n",
        "A header with the module's static TLS block, then one block per hop:\n"
        "  hop N  <hop text>   [STATIC] or [RUNTIME-ONLY]\n"
        "          what the hop computes, e.g. `*(u64*)(+0xA28D40) in .rdata = 0x180A28D00`\n"
        "          why:  the reason a hop is runtime-only and what is still known statically\n"
        "Then `// K of N hop(s) resolved statically.` and HOW TO PIN THE RUNTIME-ONLY HOPS\n"
        "(the writers of the globals involved; see tlsslot).\n"
        "Exit status: 0, 1 bad expression, 2 module not found.\n",
        "reverseme ptrchain mylib.dll \"[0x13B4778]+0x1EBC0\"\n"
        "reverseme ptrchain haloreach.dll \"[0xA28D40]+0x8\"\n"
        "    (example on haloreach.dll, Halo: Reach) 2 of 2 hops static: => 0x180A28D08\n"
        "reverseme ptrchain haloreach.dll \"gs:[0x58][idx@0xC17B18]+0x60\"\n"
        "    a thread-local: all 3 hops RUNTIME-ONLY, with what the file still pins\n",
        "tls tlsslot readstatic chain howto:live-pointer-chain",
        "all"});

    v.push_back({"tls", "tlsdir", "data",
        "decode the PE TLS directory: thread-local block and callbacks",
        "reverseme tls <module>\n",
        "<module>   the PE file name\n",
        RM_DLL_OPT,
        "Decodes IMAGE_TLS_DIRECTORY64: where the static thread-local block (__declspec(thread)\n"
        "data) starts and ends, its size and zero fill, the AddressOfIndex global the loader\n"
        "fills with the TLS slot number, and the TLS callback array (callbacks run before\n"
        "DllMain/main, a classic place for init code). Answers \"can this thread-local live\n"
        "inline?\" from the file alone.\n",
        "Field lines `<name>  va 0x...  rva 0x...  (<section>)` for StartAddressOfRawData,\n"
        "EndAddressOfRawData, AddressOfIndex (with its on-disk value: BSS reads as 0, the real\n"
        "slot number is written at load) and AddressOfCallBacks (each callback listed, or\n"
        "`array is empty`), the block sizes, Characteristics (alignment), and a closing\n"
        "`// WHAT THIS PINS STATICALLY` summary with the next command to run.\n"
        "Exit status: 0, 2 module not found, 3 the module has no TLS directory (any gs:[0x58]\n"
        "access then uses a TlsAlloc/FlsAlloc slot: see tlsslot).\n",
        "reverseme tls mylib.dll\n"
        "reverseme tls haloreach.dll\n"
        "    (example on haloreach.dll, Halo: Reach) a 0x7E0-byte block, AddressOfIndex at\n"
        "    rva 0xC17B18, no callbacks\n",
        "tlsslot ptrchain sections",
        "all"});

    v.push_back({"tlsslot", "tlsindex", "data",
        "classify a TLS slot-index global: CRT static TLS or TlsAlloc",
        "reverseme tlsslot <module> <index-global> [--max N]\n",
        "<module>          the PE file name\n"
        "<index-global>    RVA, VA or name of the global a function reads its TLS slot index\n"
        "                  from: the X in `mov ecx,[rip+X] ; mov rax,gs:[0x58] ;\n"
        "                  mov rax,[rax+rcx*8]`\n",
        "--max N           readers / writers listed (default 64)\n"
        RM_DLL_OPT,
        "Says whether that global is the PE's AddressOfIndex (CRT static TLS: the block is the\n"
        "one `tls` describes) or a slot allocated at run time by TlsAlloc/FlsAlloc, gives its\n"
        "on-disk value, and lists every writer (the assigning call) and reader of it.\n",
        "Header `// tlsslot <module>  index global rva 0x... (va 0x..., <section>)`, the verdict\n"
        "(`YES - this IS the PE IMAGE_TLS_DIRECTORY64.AddressOfIndex` or not), then\n"
        "  WRITERS of +0xRVA (N)   and   READERS of +0xRVA (N)\n"
        "  each as `<module>+0xRVA   in <function>+0xOFF   <instruction>`\n"
        "and a `// NEXT` line with the ptrchain command for a full access chain.\n"
        "Exit status: 0, 1 bad arguments or unknown name, 2 module not found.\n",
        "reverseme tlsslot mylib.dll 0xC17B18\n"
        "reverseme tlsslot haloreach.dll 0xC17B18 --max 5\n"
        "    (example on haloreach.dll, Halo: Reach) it is the CRT AddressOfIndex; 0 writers\n"
        "    (the loader sets it), first 5 readers such as EngineStartup+0x28F\n",
        "tls ptrchain ripxref howto:global-access",
        "all"});
}

#undef RM_DLL_OPT

} // namespace rmhelp
