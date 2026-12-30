// HelpVerbsClasses.cpp -- help entries (category: classes): vtable, vcalls, rtti, classes, class.
#include "help/HelpData.h"

namespace rmhelp {

void AddVerbsClasses(std::vector<VerbDoc>& v) {
    v.push_back({"classes", "", "classes",
        "list every C++ class found through MSVC RTTI",
        "reverseme classes <module> [pattern] [--max N | --all] [--json]\n"
        "reverseme classes <module> --members [pattern] [--user] [--source S] [--no-infer] [--max N | --all] [--json]\n",
        "<module>   the binary (file name, e.g. mylib.dll; see `help modules`)\n"
        "[pattern]  keep classes whose name contains this text (case-insensitive); several\n"
        "           words are joined with a space\n",
        "--max N, --limit N   print at most N classes (default 200)\n"
        "--all                print every match\n"
        "--json               one JSON document (always carries every printed class)\n"
        "--members, --assoc   the class ASSOCIATION view: RTTI classes plus classes found by their\n"
        "                     constructors, named `Class::method` or defined by you, each with its member\n"
        "                     counts (members, virtual, ctors, dtors), source and confidence (docs/CLASSES.md)\n"
        "--user               (with --members) only classes you defined or assigned functions to\n"
        "--functions          (with --members, json) also every function that has a class: {fn, c (index into classes), r role, s slot, u user, q confidence, o source}\n"
        "--source S           (with --members) only classes from this source: rtti, ctor-scan, name, user, import\n"
        "--no-infer           (with --members) do not run the constructor scan when there is no cached result\n"
        "--dll <path>         analyse this file under the module name. WARNING: also records the\n"
        "                     path in .reverseme/dllpaths.txt, replacing what that module name\n"
        "                     means for later runs\n",
        "Reads every RTTI Complete Object Locator in the file and builds the class model: each\n"
        "class's vtables (one per polymorphic subobject), slot counts, direct bases and derived\n"
        "classes. Only classes compiled with RTTI appear (MSVC /GR, the default); a base class with\n"
        "no virtual functions has no vtable and shows 0 slots. Use `class` for one class in full.\n",
        "One line per class, sorted by name:\n"
        "  class c_http_post_stream   vt reach_tag_test.exe+0x1982848   6 slot(s) : c_http_stream\n"
        "  <kind> <name>   vt <module>+<rva of the primary vtable>   <slots in it>\n"
        "  then optionally: +N vt (extra vtables for other subobjects), `: A, virtual B` (direct\n"
        "  bases), `<- N derived` (how many classes derive from it).\n"
        "<kind> is class or struct. Template arguments stay MSVC-encoded (<$0BAAA@>).\n"
        "Footer: `// classes <module> ~ \"pat\": M of T RTTI class(es)`, plus `// ... N more\n"
        "(capped at 200; --max N or --all)` when the list was cut.\n"
        "--json: {module, classes:[{name, decorated, kind, vtables, primary_vtable (RVA), slots,\n"
        "bases:[...], derived (count)}], matched, shown}.\n",
        "reverseme classes mylib.dll widget\n"
        "    every class with \"widget\" in its name, with its vtable address\n"
        "reverseme classes reach_tag_test.exe http\n"
        "    (example on reach_tag_test.exe, a Halo: Reach tool build) c_http_get_stream,\n"
        "    c_http_post_stream ... each `: c_http_stream`\n"
        "reverseme classes reach_tag_test.exe --all --json\n",
        "class rtti vtable howto:class-members howto:class-vtable",
        "all"});

    v.push_back({"class", "", "classes",
        "one C++ class: bases, vtable slots, constructors, methods; define classes and assign functions to them",
        "reverseme class <module> <ClassName | vtable address> [--methods] [--ctors] [--dtors] [--layout] [--tree] [--all] [--no-infer] [--json]\n"
        "reverseme class define <module> <Class> [--base B]... [--no-base] [--vtable ADDR]... [--size N] [--kind class|struct] [--note T] [--dry-run] [--json]\n"
        "reverseme class assign <module> <function[,function...]> <Class> [--role R] [--slot N] [--vtable ADDR] [--rename] [--name N] [--note T] [--dry-run] [--json]\n"
        "reverseme class unassign <module> <function[,function...]> [<Class>] [--forget] [--dry-run] [--json]\n"
        "reverseme class rename <module> <Class> <NewName> [--rename-members] [--dry-run] [--json]\n"
        "reverseme class delete <module> <Class> [--dry-run] [--json]\n"
        "reverseme class infer <module> [<Class>] [--apply] [--all] [--max N] [--min-conf low|med|high] [--no-names] [--rebuild] [--types] [--json]\n"
        "reverseme class infer <module> --eval [--holdout] [--types] [--list-misses] [--no-methods] [--json]\n"
        "reverseme class export <module> [<Class>] [--auto] [--out FILE]\n"
        "reverseme class import <module> <file.json> [--dry-run] [--force] [--by WHO] [--conf C] [--names] [--json]\n",
        "<module>     the binary (file name; see `help modules`)\n"
        "<ClassName>  a class name as `classes --members` prints it (RTTI, found by constructor, named, or yours), or a\n"
        "             vtable address (module+0xRVA, 0xVA, or a name that resolves to the vtable)\n"
        "<function>   an address, rva, sub_<VA> or a name; several separated by commas\n",
        "--methods, -m   every member function: role, virtual slot, address, size, name, source/confidence\n"
        "--ctors         the constructors (real ones first, then inlined sites), best candidate first\n"
        "--dtors         the destructors and scalar/vector deleting destructors\n"
        "--layout        the [this+off] fields the members (and the primary-base chain) read and write, per offset\n"
        "--tree          bases above and every derived class below\n"
        "--all           include automatic guesses you have overridden\n"
        "--no-infer      do not run the constructor scan when no result is cached (RTTI classes only)\n"
        "--json          one JSON document\n"
        "--role R        ctor | dtor | deleting-dtor | method | virtual[:SLOT] | static | operator | thunk (default method)\n"
        "--slot N        the virtual slot (same as --role virtual:N)\n"
        "--vtable ADDR   a vtable (define: the class's; assign: the one the slot is in); repeatable for define\n"
        "--base B        a direct base class (repeatable); --no-base clears the base list\n"
        "--size N        sizeof the class in bytes; --kind class|struct; --note TEXT\n"
        "--rename        (assign) also name the function `Class::method` (ctor `Class::Class`, dtor `Class::~Class`, a virtual\n"
        "                `Class::vfN`); a name it already has is kept and prefixed; one already holding `::` is left alone\n"
        "--name N        (assign --rename, one function) the member name to use\n"
        "--forget        (unassign) drop only your own record (an undo) and let the automatic guess apply again; without it the guess is rejected too\n"
        "--rename-members  (rename) also rewrite the `OldClass::` prefix of the member names\n"
        "--dry-run, -n   print what would be written, write nothing\n"
        "--apply         (infer) store the proposals (by=infer); without it nothing is written\n"
        "--evidence N    (infer) how many member links place a function by the this-graph (default 2; 1 finds more and is less sure)\n"
        "--types         (infer) also use the type database: a function whose first argument it types as a pointer to an RTTI class is a member (source this-type, med;\n"
        "                first use extracts type facts: minutes on a large binary, then cached)\n"
        "--min-conf C    (infer) only proposals at this confidence or better\n"
        "--no-names      (infer) ignore `Class::method` names\n"
        "--rebuild       (infer) run the constructor scan again instead of reading the cached result\n"
        "--eval          (infer) precision / recall of the structural inference against the module's own `Class::method` names\n"
        "--holdout       (infer --eval) keep the names of half the functions as seeds and score the other half\n"
        "--functions     (classes --members) also list every function that has a class (for tools: GUI function list)\n"
        "--auto          (export) include the automatic inference, not only your records and the applied ones\n"
        "--out FILE      (export) write the JSON here\n"
        "--force         (import) accept a file for another build, and overwrite your existing entries\n"
        "--by WHO        (import) the by= written on the records (default import)\n"
        "--names         (import) also name functions that have no name yet\n"
        "--dll <path>    analyse this file under the module name. WARNING: also records the path in\n"
        "                .reverseme/dllpaths.txt, replacing what that module name means for later runs\n",
        "A class here is more than RTTI. The class layer knows which functions belong to which class and in what role,\n"
        "from five kinds of evidence: the RTTI vtables (virtual slots), constructors found by the vtable address they\n"
        "store into [this+0] (with the base-constructor chain, so classes WITHOUT RTTI are found too), deleting\n"
        "destructors, functions the members call with `this`, and `Class::method` names. Automatic results carry a\n"
        "confidence (high/med/low) and a source (rtti, vtable, ctor-scan, call, name, prefix) and are labelled by=infer;\n"
        "what you set (define, assign, unassign) is by=user and ALWAYS wins: inference never writes or overwrites it,\n"
        "and `unassign` rejects a guess for good. Records live in the annotation store next to names (older tools skip them).\n"
        "Without a flag, `class <module> <Class>` prints the original RTTI view (hierarchy and vtable slots).\n"
        "The first member view of a module runs the constructor scan once (seconds to a minute on a large binary) and caches it;\n"
        "`class infer` shows the result as a proposal list, `--apply` stores it. `func <module> <fn>` then starts with\n"
        "`// class c_foo : c_base  (ctor)  vtable 0x... ; 12 methods, 3 virtual` for any function that has a stored class\n"
        "(`--class` adds the cached inference, `--class-context` the sibling list, `--no-class` hides it). docs/CLASSES.md.\n"
        "Exit status: 0 ok, 1 usage, 2 module not found / store error, 4 no such class, 5 import for another build.\n",
        "class c_http_post_stream : c_http_stream   [rtti/high]           <kind> <name> : <bases>   [source/confidence]\n"
        "  vtable 0x141982848                       size 0x40             (when known)   derived (N): ...\n"
        "  12 member(s): 6 virtual, 1 ctor, 1 dtor\n"
        "methods (12):  role  slot  address  size  name  source/confidence  [override|new]\n"
        "  ctor          0x140BDD3C0    120  c_http_post_stream::c_http_post_stream  ctor-scan/high\n"
        "  virtual   2   0x140BDDA00    312  sub_140BDDA00                          rtti/high  override\n"
        "--json adds source, confidence, user, counts, methods[], ctors[], dtors[], tree, layout to the class object.\n"
        "Without a member flag the output is the original: hierarchy, ancestors, vtables slot by slot with inherited/override/new.\n"
        "assign / unassign / define / rename / delete / import print `// assigned N function(s) ...` (--json: {ok, op, previous[]}).\n"
        "infer: `// class infer <module>: C class(es), M member proposal(s)`, counts by status, source and confidence, then proposals.\n",
        "reverseme class reach_tag_test.exe c_http_post_stream --methods\n"
        "    (example on reach_tag_test.exe, a Halo: Reach tool build) every member with role and slot\n"
        "reverseme class mylib.dll c_widget --ctors\n"
        "reverseme class assign mylib.dll 0x1A30 c_widget --role ctor --rename\n"
        "    function 0x1A30 is c_widget's constructor and is named c_widget::c_widget\n"
        "reverseme class assign mylib.dll sub_180002000,sub_180002040 c_widget\n"
        "reverseme class define mylib.dll c_widget --base c_object --vtable 0x180A4ECD8 --size 0x58\n"
        "reverseme class infer mylib.dll --apply\n"
        "reverseme class infer reach_tag_test.exe --eval\n"
        "    precision and recall of the inference against the binary's own Class::method names\n"
        "reverseme class mylib.dll 0x180A4ECD8\n"
        "    the class whose vtable is at that address (the original RTTI view)\n",
        "classes vtable rtti func names types devirt templates howto:class-members howto:class-vtable howto:virtual-call",
        "all"});

    v.push_back({"vtable", "", "classes",
        "dump the function pointers of a vtable (file or live)",
        "reverseme vtable <module> <rva|va|name> [count] [--json]\n"
        "reverseme vtable <object address> <count>\n",
        "<module>    the binary (file name). With a module first, the STATIC form runs: the table\n"
        "            is read from the file on disk, no process needed.\n"
        "<rva|va|name>  where the vtable starts (module+0xRVA, 0xRVA, 0xVA, or a name)\n"
        "[count]     slots to read (default 24, at most 4096); reading stops earlier at the end\n"
        "<object address>  LIVE form (first argument is an address, needs `attach`): the address\n"
        "            of an OBJECT in the running process; its first qword is the vtable pointer\n",
        "--json        static form only: one JSON document\n"
        "--dll <path>  static form: analyse this file under the module name. WARNING: also records\n"
        "              the path in .reverseme/dllpaths.txt, replacing what that module name means\n"
        "              for later runs (passing --dll also forces the static form)\n",
        "Static form: reads 8-byte slots from the on-disk image and stops at the first slot that\n"
        "is not a pointer into executable code (that is the end of the table). It does not check\n"
        "that the address IS a vtable: pointed at code or random data it stops at slot 0 and says\n"
        "so. Find real tables with `classes`/`class` (RTTI), `rtti`, or `bytesearch <module>\n"
        "0x<vtableVA>`. Exit status: 0 ok, 3 no valid slot, 2 module not found.\n"
        "Live form: reads the object's vtable pointer from process memory and resolves each slot\n"
        "to module+offset (see `help live`; nothing is stopped or patched).\n",
        "Static:\n"
        "  // vtable mod +0x1982848 (va 0x141982848, .rdata) - 8 slot(s) from the on-disk PE\n"
        "  slot  off      qword         target                 name\n"
        "    5   +0x28    0x140BDDBE0   mod+0xBDDBE0           <function name, if known>\n"
        "  // stop at slot 6 (+0x30): 0x141973A88 is not a code pointer - end of table.\n"
        "  // 6 valid slot(s). ...\n"
        "slot = index N, off = N*8 (the K in `call [rax+K]`), qword = the raw pointer, target =\n"
        "module+RVA of the function. The name column is empty when no .pdata/project name exists\n"
        "(`class` shows store names and inherited/override marks). The footer's hint mentions\n"
        "--dll; you do not need it when the module is already known.\n"
        "--json: {module, rva, va, section, slots:[{slot, off, qword, target_rva, name}],\n"
        "valid_slots, stopped_because}.\n"
        "Live: `Object : <addr>`, `VTable : <ptr>`, then `[ N] +off : 0xVA  (module+0xRVA)`.\n",
        "reverseme vtable mylib.dll 0x180A4ECD8 16\n"
        "    16 slots of the table at that VA, read from the file\n"
        "reverseme vtable reach_tag_test.exe 0x1982848 8\n"
        "    (example on reach_tag_test.exe, a Halo: Reach tool build) c_http_post_stream's\n"
        "    vtable: 6 valid slots, slot 5 = +0xBDDBE0\n"
        "reverseme vtable 0x140003050 2\n"
        "    LIVE (after `reverseme attach <exe>`): the vtable of the object at 0x140003050\n",
        "class classes rtti vcalls readstatic attach howto:class-vtable topic:live",
        "all; live form needs a live backend (Linux ptrace, Windows agent DLL; see help platforms)"});

    v.push_back({"vcalls", "vcall vresolve", "classes",
        "list a function's indirect calls and resolve their targets",
        "reverseme vcalls <module>+<rva> [--debug]\n"
        "reverseme vcalls <module> <fn|addr> [--debug]\n",
        "<module>   the binary (file name)\n"
        "<fn|addr>  the function (name, 0xRVA, 0xVA, sub_<VA>); an address inside a function\n"
        "           means the whole containing function\n",
        "--debug, -v   print how each vtable was tracked (stderr)\n"
        "--dll <path>  analyse this file under the module name. WARNING: also records the path in\n"
        "              .reverseme/dllpaths.txt, replacing what that module name means for later runs\n",
        "Walks every indirect `call` in one function and says where it goes when that can be\n"
        "proven from the file: a vtable installed or loaded in this function (`lea rax, C::vftable`\n"
        "... `call [rax+K]`), the vtable of `this` in a method of a known class (candidates), a\n"
        "global function pointer, or an IAT slot. Calls through values that arrive at run time\n"
        "(heap objects, arguments) are listed as not tracked, never guessed.\n"
        "Exit status: 0 ok, 2 module not found, 3 no function contains the address.\n",
        "Header: `// vcalls <module>+<rva>  (<function name>)`, then one line per call site:\n"
        "  0x140BDE476  call qword ptr [rax + 0x28]  = vcall slot 0x28 via C -> sub_140BDDBE0\n"
        "       [vtable stored in this function]      exact: slot 0x28/8 = 5 of class C's vtable\n"
        "  0x...  call ... -> N candidate(s) (this-typed):   one line per possible target, for a\n"
        "       `this`-relative call in a method of class B (B or any class derived from B)\n"
        "  0x...  call vt[N] (+0xK) of <class|vtbl_VA> -> <fn>   resolved through a known vtable\n"
        "  0x...  call [rip+0xX] -> <fn>          through a global pointer / IAT slot. For an import\n"
        "       the on-disk IAT slot holds no address yet and may print as a bogus sub_2000000xx;\n"
        "       use `imports <module> --sites` to name import calls.\n"
        "  0x...  call [rax+0x8]  (dynamic - vtable not tracked)   unknown at this point\n"
        "  0x...  call [rcx+0x..]  (this-relative - vtable not tracked)\n"
        "Footer: `// N resolved, M unresolved indirect call(s)`.\n",
        "reverseme vcalls mylib.dll Widget_Update\n"
        "reverseme vcalls reach_tag_test.exe 0xBDE250\n"
        "    (example on reach_tag_test.exe, a Halo: Reach tool build) c_http_post_stream::\n"
        "    unit_test: `call [rax+0x28] = vcall slot 0x28 via c_http_post_stream ->\n"
        "    sub_140BDDBE0`\n"
        "reverseme vcalls reach_tag_test.exe tag_groups_sync_update\n"
        "    two `(dynamic - vtable not tracked)` calls: the object comes from elsewhere\n",
        "class vtable callees callers howto:virtual-call",
        "all"});

    v.push_back({"devirt", "", "classes",
        "every virtual / indirect call site of a module or function and how far the decompiler could resolve it",
        "reverseme devirt <module> [<fn|addr>] [--summary] [--status S] [--class C] [--origin O] [--virtual] [--limit N] [--json]\n"
        "reverseme devirt <module> --index        (also write the resolved edges for callers / callees / xref)\n",
        "<module>   the binary (file name)\n"
        "<fn|addr>  one function (name, 0xRVA, 0xVA, sub_<VA>; an address inside a function means it); default every function\n",
        "--summary          only the counts: status, receiver origin, technique, why sites stayed unknown\n"
        "--status S         exact | sole | candidates | unknown\n"
        "--class C          only sites whose static class name contains C\n"
        "--origin O         receiver: this | param | this-field | field | global-ptr | global-obj | frame | call-result | phi | fn-ptr | other\n"
        "--virtual          only calls through a vtable slot (drop plain function-pointer calls)\n"
        "--limit N          stop after N rows\n"
        "--local            the default decompiler level (a vtable proven inside the function, plus the class-family\n"
        "                   annotations); without it the CLOSED-WORLD level (`func --devirt=cha`) is reported\n"
        "--index            write <cache>/<sha16>.dcdv: the resolved sites as call-graph edges, so `callers`, `callees`,\n"
        "                   `xref` and `explain` list virtual callers of a method (whole module only)\n"
        "--rebuild-facts    recompute the module-wide facts instead of loading the cached ones\n"
        "--jobs N           worker processes (default cores-2)\n"
        "--json             {module, functions, count, sites:[{site, function, function_name, slot, status, technique, receiver,\n"
        "                   class, target, rewritten, guard, why, candidates}]}; with --summary the count tables\n",
        "Runs the decompiler's SSA passes over each function and reports, for every `call` through memory, what is known:\n"
        "  exact       one target proven (a vtable stored or loaded in the function; a constructor / factory summary;\n"
        "              every caller passes the same vtable; a global singleton; a constant function-pointer cell)\n"
        "  sole        class-hierarchy analysis found ONE implementation of the slot over the receiver's class and every\n"
        "              class derived from it (RTTI vtables of this module)\n"
        "  candidates  a small set (at most 16) of possible implementations: A | B | C\n"
        "  unknown     nothing proven; `why` names the first thing that stopped the analysis\n"
        "SOUNDNESS. exact by a vtable stored in the function is a proof. Everything marked closed world assumes that every\n"
        "class is in this module's RTTI (a class compiled without RTTI, or created by another module, is invisible), that\n"
        "a method sitting only in subobject-0 vtables of one lineage is called with an object of that lineage, and that\n"
        "the callers a fact is built from are all the callers (address-taken and exported functions get no fact). The\n"
        "decompiler rewrites a call only at `--devirt=cha`; by default the sole / candidate result is a comment.\n"
        "The module-wide facts are built once (rounds of whole-module sweeps; minutes on a 100k-function binary) and cached.\n"
        "`db <m> --devirt` stores the same rows in the SQL table vcall_sites.\n",
        "  0x14000A1B4  in sub_14000A100  vcall slot 0x28  [sole, cha-this]  receiver=this  class=c_foo  -> c_foo::update\n"
        "  0x14000A2C0  in sub_14000A100  vcall slot 0x10  [candidates, cha-this]  receiver=this  class=c_base  candidates: A B C\n"
        "  0x14000A3E8  in sub_14000A100  vcall slot 0x8  [unknown]  receiver=field  why=receiver-field\n"
        "Footer: `// N site(s)`.\n",
        "reverseme devirt reach_tag_test.exe --summary\n"
        "reverseme devirt reach_tag_test.exe 0xBDE250\n"
        "reverseme devirt reach_tag_test.exe --status sole --class c_forge --limit 20\n"
        "reverseme devirt haloreach.dll --index\n"
        "reverseme func reach_tag_test.exe 0xBDE250 --devirt=cha\n",
        "vcalls class classes rtti callers sql topic:decompiler",
        "all"});

    v.push_back({"rtti", "", "classes",
        "name the class behind a vtable address (MSVC RTTI)",
        "reverseme rtti <module> <vtable address>\n",
        "<module>          the binary (file name)\n"
        "<vtable address>  the vtable's start (0xVA, module+0xRVA, 0xRVA or a name); the qword\n"
        "                  just before it must point at a Complete Object Locator\n",
        "--dll <path>  analyse this file under the module name. WARNING: also records the path in\n"
        "              .reverseme/dllpaths.txt, replacing what that module name means for later runs\n",
        "Reads vtable[-1] (the Complete Object Locator pointer MSVC places before every vtable of\n"
        "a class compiled with RTTI), checks the COL's signature and self-reference, and prints\n"
        "the class name from its TypeDescriptor. Only the name: for bases, derived classes and\n"
        "slots use `class <module> <name or vtable>`. A vtable without RTTI (or an address that is\n"
        "not a vtable) prints `RTTI stripped: <why>` and still exits 0.\n",
        "  // rtti <module> vtable VA 0x141982848 (RVA 0x1982848)\n"
        "  class:      class c_http_post_stream      <kind> <demangled name, namespaces joined ::>\n"
        "  decorated:  .?AVc_http_post_stream@@     (AV = class, AU = struct)\n"
        "  COL:        RVA 0x1BDB290 (.rdata)   TypeDescriptor: RVA 0x21E16B8\n"
        "or: `RTTI stripped: vtable[-1] is not an image pointer. Class name not recoverable ...`\n",
        "reverseme rtti mylib.dll 0x180A4ECD8\n"
        "reverseme rtti reach_tag_test.exe 0x141982848\n"
        "    (example on reach_tag_test.exe, a Halo: Reach tool build) class c_http_post_stream\n",
        "class classes vtable howto:class-vtable",
        "all"});
}

} // namespace rmhelp
