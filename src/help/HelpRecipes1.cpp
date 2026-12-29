// HelpRecipes1.cpp -- task recipes (`reverseme howto <id>`): strings, call graph, fields,
// globals, classes, virtual calls. Every command was run against haloreach.dll /
// reach_tag_test.exe; mylib.dll and the names in steps are placeholders for your own.
#include "help/HelpData.h"

namespace rmhelp {

void AddRecipes1(std::vector<Recipe>& v) {
    v.push_back({"find-by-string", "Find a function from a string it uses",
        "string text message log error assert literal text search findstr strings referenced",
R"RM(Goal: you know a message, log line, file name or assert text; find the code that uses it.

1. List the strings that contain the text, each followed by the code that references it:
     reverseme findstr mylib.dll "out of memory"
   Look for: the string line `0x<VA>  "text"  [ascii mylib.dll+0x<RVA>]`, then one line per
   reference under it:
     <- 0x<VA>  in  <function>   [lea]      the instruction at 0x<VA> loads the string
     <~ 0x<VA>  in  <function>   [lea; indirect: via record ...]   the code loads a RECORD
        (an assert {expr, file, line}, a format or registration row) that points at it.
   The match is case-insensitive and a substring. The header counts strings, direct (<-)
   and indirect (<~) references. --direct skips the indirect search; --max N caps strings.
2. Open the function that uses it (the name after `in`, or its address):
     reverseme explain mylib.dll <function>
     reverseme func mylib.dll <function>
   explain lists every string the function references (`[rec] expr | file` = an assert
   record), its calls, callers and fields; func prints the pseudo-C.
3. A reference address that is not a function start: turn it into its function:
     reverseme entry mylib.dll 0x<VA>
   `<- mylib.dll+0x... is +0x34 into it` gives the offset inside the function.
4. Strings only (ASCII + UTF-16, with the section), no references:
     reverseme strings mylib.dll "out of memory"

Worked example (haloreach.dll, Halo: Reach; reach_tag_test.exe is its tool build)
     reverseme findstr haloreach.dll "opening session"
       0x180982578  "opening session"   [ascii haloreach.dll+0x982578]
           <- 0x180861F14  in  processing   [lea]
     reverseme entry haloreach.dll 0x180861F14
       // Function : processing
       // Entry    : 0x180861EE0  ...  <- haloreach.dll+0x861F14 is +0x34 into it
     reverseme findstr reach_tag_test.exe player_mapping
       // ... 49 string(s), 8 code reference(s), 90 indirect via data record(s)
       0x14161D240  "player_mapping_get_input_user(player_index)==NONE"   [ascii ...]
           <~ 0x1401A4DC4  in  player_reset   [lea; indirect: via record ...+0x161D5E8]

If it does not work
  - `0 code reference(s)`: the string is probably stored in a data table. Ask who points
    at the string's address (code AND data):
      reverseme xrefdata mylib.dll 0x<string RVA>
    `qword @ RVA 0x... (.rdata)` is a table slot holding it. `readstatic mylib.dll 0x<slot>
    64` shows the neighbouring rows ({id, "name"} pairs, ...); code usually references the
    table's FIRST row, so run xrefdata on the start of the table, not on the slot.
  - Functions show as sub_<VA>: no names are loaded for this build (help naming).
  - Many hits: make the text more specific; strings are matched as substrings.

See also: help findstr, help strings, help explain, howto find-by-constant, howto who-calls
)RM"});

    v.push_back({"who-calls", "Who calls X / what does X call / how does A reach B",
        "callers callees xref references call graph call tree call path usage used by reach",
R"RM(Goal: see the call graph around one function.

1. Who calls it (one row per calling FUNCTION):
     reverseme callers mylib.dll CreateWidget
   Look for: the header `// callers of mylib.dll+0x<RVA> <name> <size> b  N caller(s)
   [D direct + I indirect edge(s) ...]`, then rows `mylib.dll+0x<RVA>  <caller>  <size> b
   <its own caller count>`. After `// indirect (N):` come edges that are not plain calls:
     vtable C::vfN [data: vtable]         the function sits in slot N of class C's vtable
     [vcall slot 0xK via C] @0x<VA>      a virtual call that resolves to it
     fnptr table / address taken         it is stored in a table or its address is taken
   `(none)` with indirect edges below is normal for virtual methods.
2. Every call SITE (several per caller are possible), with the containing function:
     reverseme xref mylib.dll CreateWidget
   Rows: `0x<site VA>  in  <caller> (entry: 0x<VA>)  [call ...]  mylib.dll+0x<site RVA>`.
3. What it calls:
     reverseme callees mylib.dll CreateWidget
   `[hub]` marks utilities with >= 200 callers (memset, asserts): usually skip them.
4. Several levels at once (--in = callers, --out = callees, default out):
     reverseme calltree mylib.dll CreateWidget --depth 2 --in
   `(seen above)` marks a function already printed; hubs are not expanded (--hubs does).
5. The shortest chain from A to B:
     reverseme callpath mylib.dll main_loop CreateWidget
   Prints `N hop(s) from A to B`, one `-> mylib.dll+0x... name` line per hop.

Worked example (haloreach.dll and reach_tag_test.exe, Halo: Reach)
     reverseme callers haloreach.dll Player_SetUnit
       // callers of haloreach.dll+0x45814  Player_SetUnit  698 b  11 caller(s) ...
         haloreach.dll+0x440A4    Player_ApplyLoadoutState     1190 b   4 caller(s) ...
     reverseme xref haloreach.dll Player_SetUnit
       0x18004437C  in  Player_ApplyLoadoutState (entry: 0x1800440A4)   [call ...] ...
     reverseme calltree haloreach.dll Player_SetUnit --depth 2 --in
     reverseme callpath reach_tag_test.exe main_loop_body_main_part cheat_drop_object
       // callpath: 2 hop(s) from main_loop_body_main_part to cheat_drop_object ...
     reverseme callers reach_tag_test.exe 0xBDDBE0
       (none)
       // indirect (2): vtable slots, virtual calls, fn-ptr tables, address-taken
         reach_tag_test.exe+0x1982848    vtable c_http_post_stream::vf5   [data: vtable]

If it does not work
  - `NO path ... within 12 hop(s)`: B may be reached only through a function pointer or an
    unresolved virtual call. Try `reverseme reach mylib.dll B` (address-taken evidence) or
    --max-depth N. --direct on these verbs restricts to plain call/jmp edges.
  - Long lists are capped at 200 rows with a `// ... N more` footer: --limit N or --all.
  - A name on two addresses is ambiguous: pass the address instead (help addresses).

See also: help callers, help callees, help calltree, help callpath, help xref,
howto virtual-call, howto reachability, howto call-arguments
)RM"});

    v.push_back({"field-access", "Who reads or writes a struct field (an offset like +0x1CC)",
        "struct member offset field writer reader store load write read fieldwrite fieldread "
        "fieldio displacement object",
R"RM(Goal: you saw `*(_DWORD *)(a1 + 0x1CC)` and want every place that reads or writes it.

1. Start inside one function (fast, exact) -- writers AND readers, in address order:
     reverseme fieldio mylib.dll 0x1CC --in CreateWidget
   Look for: `mylib.dll+0x<RVA>  in <fn>+0x<off>  [read|write|rw]`, the instruction and
   its bytes, then `-> ...` = what happens to a read value (branch, arg N of call, stored
   to, returned, unknown). [rw] is a read-modify-write (or/and/inc on the field itself).
2. Which functions write (or read) that offset anywhere, from the index (under a second):
     reverseme digest mylib.dll --where writes:0x1CC --list
     reverseme digest mylib.dll --where reads:0x1CC --where calls:CreateWidget --list
   touches: = read or write. Small offsets (+0x8, +0x10) match thousands of unrelated
   structs: add a second trait (calls:, string:, name:) to narrow it.
3. Every write site in the whole binary (decodes everything: 10-20 s on a big DLL):
     reverseme fieldwrite mylib.dll 0x1CC --base-reg rdi --limit 20
   --base-reg keeps writes through one register; --val N only stores of N; --size 1|2|4|8.
   `[rmw: bit(s) SET via mask]` = a flag being set; `[frame local]` = a stack variable.
   fieldread is the dual (and prints what each read value is used for).
4. Who touches which offsets across a set of functions (to see the whole struct):
     reverseme digest mylib.dll CreateWidget --callees --depth 1 --group-by field
   One block per offset: `written by N fn(s)`, `read by`, `w:` / `r:` sites,
   `[BIT OPS SEEN -> likely a bitmask]`.

Worked example (haloreach.dll, Halo: Reach)
     reverseme fieldio haloreach.dll 0x1CC --in Player_SetUnit
       haloreach.dll+0x458A9   in Player_SetUnit+0x95     [rw]
           or dword ptr [rdi + 0x1cc], 0xffffffff       ; 83 8f cc 01 00 00 ff
       haloreach.dll+0x4594C   in Player_SetUnit+0x138    [write]
     reverseme digest haloreach.dll --where writes:0x1CC --list
       // digest --where writes:0x1CC ...:  40 of 33559 function(s) match ...
     reverseme fieldwrite haloreach.dll 0x1CC --base-reg rdi --limit 5
       haloreach.dll+0x44A53   in PlayerSlot_InitFromJoinUpdate+0x227   mov dword ptr ...
       // fieldwrite haloreach.dll -> [rdi+0x1CC]: 8 write site(s), 3 of them read-modify...

If it does not work
  - Nothing found but the field is clearly written: the offset may arrive in a register
    (`mov eax,0x1CC; mov [rdi+rax],ecx`). Add --materialised to fieldwrite / fieldread /
    fieldio.
  - An array of records can fold the offset into an index; fieldwrite prints a NOTE with
    the factorisation to search for.
  - Output capped (`// ... N more site(s) not printed`): --limit N, --all or --json.

See also: help fieldio, help fieldwrite, help fieldread, help digest, howto struct-layout,
howto global-access
)RM"});

    v.push_back({"global-access", "Who reads or writes a global variable",
        "global variable static data .data .bss g_ dword_ qword_ ripxref xrefdata data reference "
        "writer reader singleton",
R"RM(Goal: you saw a global (`g_180C1A238`, `qword_180C1A238`, `[rip+...]`) and want every
function that reads, writes or takes its address.

1. Every instruction that references it, classified:
     reverseme ripxref mylib.dll 0xC1A238
   Look for: `mylib.dll+0x<RVA>  <kind>  in <fn>+0x<off>  <instruction>` where kind is
     read    mov reg, [rip+X]          write   mov/and/or [rip+X], ...
     lea     its address is taken      base?   [reg + idx*8 + X]: X used as a table base
   The footer counts sites and says when output is capped (--max N; --all for every site).
   Only the writers:   reverseme ripxref mylib.dll 0xC1A238 --all | grep " write "
   Machine-readable:   reverseme ripxref mylib.dll 0xC1A238 --json   ("kind":"write")
2. The same sites with the containing function's entry, plus pointers to it stored in
   data tables (vtables, registration rows):
     reverseme xrefdata mylib.dll 0x180C1A238
3. Which functions reference it (from the index, instant):
     reverseme digest mylib.dll --where global:0xC1A238 --list
4. What it holds on disk (initial value; .bss is zero until run time):
     reverseme readstatic mylib.dll 0xC1A238 16
   `qwords: +0x00 0x... -> .rdata "text"` resolves pointers it contains.
5. The globals one function uses, with r/w/& per access:
     reverseme digest mylib.dll CreateWidget --select globals

Worked example (haloreach.dll, Halo: Reach)
     reverseme ripxref haloreach.dll 0xC1A238 --all | grep " write "
       haloreach.dll+0x14254   write in ResolveScenarioMapFile+0x94   mov qword ptr ...
       haloreach.dll+0x14408   write in ClearPendingEngineEvents+0x60   and qword ptr ...
       haloreach.dll+0x31631   write in Forge_LoadScenarioAndInitializePalette+0x42D ...
     reverseme digest haloreach.dll Player_Respawn --select globals
       0x4AC15    0x180C1A238   q  r            (site, global VA, size q=8 bytes, r=read)

If it does not work
  - Addresses: 0xC1A238 is an RVA; 0x180C1A238 (at or above the image base) is a VA; both
    work. The `g_<VA>` / `qword_<VA>` / `dword_<VA>` names the decompiler prints are
    accepted as they are, by every verb (help addresses).
  - 0 sites: a global reached only through a pointer computed at run time (TLS slots,
    heap objects) has no static reference; see `help ptrchain` and `help tlsslot`.
  - A global used through a struct base (`lea rbx,[g]; mov [rbx+0x10],..`) shows as `lea`;
    then follow the field: howto field-access with --in <that function>.

See also: help ripxref, help xrefdata, help dataxref, help readstatic, howto field-access
)RM"});

    v.push_back({"class-vtable", "Find a C++ class's vtable and its methods",
        "class vtable vftable rtti methods virtual functions slots constructor inheritance "
        "derived base type descriptor",
R"RM(Goal: from a class name (or a vtable address) to its vtable, slots, bases and methods.
Needs MSVC RTTI in the binary (most C++ games and libraries have it).

1. Find the class by part of its name:
     reverseme classes mylib.dll widget
   Rows: `class <name>  vt mylib.dll+0x<vtable RVA>  N slot(s) : <base>`; `<- N derived`
   counts subclasses. --all prints every class, --json the whole model.
2. The class itself: bases, the vtable of each polymorphic subobject, every slot:
     reverseme class mylib.dll c_widget
   Slot rows: `[  5] +0x28  0x<VA>  <function>  override  (c_widget::vf5)`:
     [index] +slot offset   the offset a virtual call uses: call [rax+0x28] = slot 5
     inherited / override / new   compared with the base class's vtable
   `class` also accepts a vtable address instead of a name.
3. A bare vtable (no RTTI needed) and the class behind a vtable address:
     reverseme vtable mylib.dll 0x1982848 6
     reverseme rtti mylib.dll 0x141982848
   vtable stops at the first slot that is not a code pointer (end of table).
4. Constructors / destructors are the functions that store the vtable into an object:
     reverseme ripxref mylib.dll 0x1982848
   Each `lea ... in <fn>` site is usually a constructor, destructor or a stack object.
5. Read a method:  reverseme func mylib.dll 0xBDDBE0   (a slot's target address)

Worked example (reach_tag_test.exe, the Halo: Reach tool build)
     reverseme classes reach_tag_test.exe http
       class c_http_post_stream  vt reach_tag_test.exe+0x1982848  6 slot(s) : c_http_stream
     reverseme class reach_tag_test.exe c_http_post_stream
       class c_http_post_stream : c_http_stream
         vtable 0x141982848 (reach_tag_test.exe+0x1982848)  subobject +0x0  6 slot(s) ...
           [  5] +0x28  0x140BDDBE0  sub_140BDDBE0   override   (c_http_post_stream::vf5)
     reverseme ripxref reach_tag_test.exe 0x1982848
       reach_tag_test.exe+0xBDD56E  lea   in sub_140BDD560+0xE   lea rax, [rip + 0xda52d3]
       reach_tag_test.exe+0xBDE31F  lea   in c_http_post_stream::unit_test+0xCF ...

If it does not work
  - `classes` finds nothing: the binary may have no RTTI (built with /GR-). Find tables
    by value instead: `reverseme bytesearch mylib.dll 0x<vtable VA>` finds stored copies
    of a vtable pointer; `funcwrites <init fn>` lists the pointers an init function stores.
  - `vtable <rva>` on an address that is not a table stops at slot 0 and says so.
  - Slots print `sub_<VA>` until you name them: `reverseme label mylib.dll 0x<VA> Name`.

See also: help classes, help class, help vtable, help rtti, howto virtual-call
)RM"});

    v.push_back({"virtual-call", "What does this virtual call resolve to",
        "virtual call vcall indirect call devirtualize call [rax+0x28] vtable slot dispatch "
        "function pointer target resolve",
R"RM(Goal: the pseudo-C shows `(*(... **)(*(_QWORD *)v + 0x28))(v)` or the disassembly
`call qword ptr [rax + 0x28]`; find which function(s) that can be.

1. Resolve every indirect call in the function:
     reverseme vcalls mylib.dll CreateWidget
   Look for, per call site:
     = vcall slot 0x28 via C -> <target>  [vtable stored in this function]   exact: the
       object's vtable is known here (stored by this function or lea'd just before)
     (dynamic -- vtable not tracked)   the object comes from outside: go to step 3
     (import/unresolved)               a call through an import slot or a plain pointer
   The footer counts resolved / unresolved sites.
2. The same edges appear in the call graph, labelled:
     reverseme callees mylib.dll CreateWidget
   `// indirect (N):` rows `[vcall slot 0x28 via C]`, or `candidate: C::vf5 (this-typed)`
   when the call is on `this` inside a method of C (one row per possible override).
3. Unresolved: work out the object's class, then read that slot. Slot offset / 8 = index
   (0x28 -> slot 5). Find the class from the decompile (the variable's origin, a `this`
   parameter of a method) or from `types show` (rtti-labelled struct types), then:
     reverseme class mylib.dll c_widget
   and read row `[  5] +0x28`. `derived (N): ...` lists subclasses whose slot 5 may differ:
   run `class` on each to see every possible target.
4. Which functions call through that slot at all (index, instant):
     reverseme digest mylib.dll --where vcall:+0x28 --list
5. At run time the answer is certain: a breakpoint on the call site shows the target in
   rax (howto live-breakpoint).

Worked example (reach_tag_test.exe, the Halo: Reach tool build)
     reverseme vcalls reach_tag_test.exe 0xBDE250
       // vcalls reach_tag_test.exe+0xBDE250  (c_http_post_stream::unit_test)
         0x140BDE476  call qword ptr [rax + 0x28]  = vcall slot 0x28 via c_http_post_stream
             -> sub_140BDDBE0   [vtable stored in this function]
       // 1 resolved, 0 unresolved indirect call(s)
     reverseme vcalls reach_tag_test.exe tag_save_as
         0x1400F538D  call [rax+0x28]  (dynamic -- vtable not tracked)
     reverseme class reach_tag_test.exe c_http_stream
       derived (2): c_http_get_stream c_http_post_stream
         [  5] +0x28  0x140BDDC50  sub_140BDDC50   new   (c_http_stream::vf5)

If it does not work
  - `call rdi` / `call rax` with no displacement is a plain function pointer: find where
    it is loaded (`func --engine legacy --raw` around the site, or `xrefdata` on the
    global or table it comes from).
  - `func` prints a resolved virtual call as a direct call with a comment
    (`sub_140BDDBE0(&v22) /* c_http_post_stream::vf5 */`).

See also: help vcalls, help class, help callees, howto class-vtable, howto live-breakpoint
)RM"});

    v.push_back({"class-members", "Find a class's constructor and methods, and say which class a function belongs to",
        "class classes members methods constructor ctor destructor dtor virtual assign unassign define infer "
        "which class does this function belong to this layout fields hierarchy base derived no rtti",
R"RM(Goal: from a class to its constructor and methods (even without RTTI), and from a function to its class,
with the answers you correct staying put. docs/CLASSES.md has the whole model.

1. Every class (RTTI, found by its constructors, named Class::method, or yours) with member counts:
     reverseme classes mylib.dll --members widget
   Rows: name  source/confidence  vt <addr>  N member(s)  V virt  ctor C dtor D  : base.
2. One class: constructors first, then the virtual slots in order, then the other members:
     reverseme class mylib.dll c_widget --methods
     reverseme class mylib.dll c_widget --ctors        (several candidates are normal)
     reverseme class mylib.dll c_widget --layout       (which functions touch which [this+off] field)
   source/confidence says why: rtti (vtable slot), ctor-scan (stores the vtable into [this+0]), call (called with
   an object or this of the class), this-type, name. The first call scans the module once (cached).
3. A function with no class: put it in one. The name is not touched unless you ask:
     reverseme class assign mylib.dll sub_180001A30 c_widget --role ctor --rename
     reverseme class assign mylib.dll 0x1A40,0x1A80 c_widget          (several at once)
     reverseme class define mylib.dll c_widget --base c_object --vtable 0x180A4ECD8 --size 0x58
   `func mylib.dll 0x1A30` now starts with `// class c_widget : c_object  (ctor) ...`, and with --types its
   `this` is a `c_widget *` with the fields every member touches.
4. Let the tool propose the rest, then review it:
     reverseme class infer mylib.dll              (proposals; nothing is written)
     reverseme class infer mylib.dll --apply      (stores them as by=infer; yours are never changed)
     reverseme class unassign mylib.dll sub_180001A30      (a wrong guess: rejected for good)
   `class infer mylib.dll --eval` measures the inference against the module's own Class::method names.

See also: help class, help classes, howto class-vtable, help names, help types
)RM"});
}

} // namespace rmhelp
