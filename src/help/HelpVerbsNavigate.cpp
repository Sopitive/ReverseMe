// HelpVerbsNavigate.cpp -- help entries (category: navigate): funcs, entry, addr, sections,
// strings, findstr, strsearch, bytesearch, exports, imports.
#include "help/HelpData.h"

namespace rmhelp {

static const char* kDllOpt =
    "--dll <path>  analyse this file under the module name. WARNING: also records the path\n"
    "              in .reverseme/dllpaths.txt, replacing what that module name means for\n"
    "              later runs (see `reverseme help modules`)\n";

void AddVerbsNavigate(std::vector<VerbDoc>& v) {
    v.push_back({"funcs", "", "navigate",
        "list functions, optionally filtered by a name substring",
        "reverseme funcs <module> [pattern] [--max N] [--all] [--json]\n",
        "<module>   the binary's file name, e.g. mylib.dll (see `reverseme help modules`)\n"
        "[pattern]  case-insensitive substring of the displayed name (a store/export name, else\n"
        "           sub_<VA>); several words are joined with spaces\n",
        "--max N, --limit N   print at most N functions (default 500; 0 = all)\n"
        "--all                print every match\n"
        "--json               one JSON document instead of text\n"
        "--dll <path>         see `reverseme help modules` (records the path; use with care)\n",
        "For ARM64 and ARMNT PE paths, lists unwind records, code exports and the entry point.\n"
        "ARM64 Mach-O starts identified as jump tables keep their addresses with JSON kind jump_table.\n"
        "Mach-O uses function starts and symbols. Universal files prefer ARM64. Linked ARM ELF\n"
        "uses defined function symbols. A zero JSON size means the function length is unknown.\n"
        "Lists the functions of the module: every .pdata entry, functions found by discovery\n"
        "(call/jmp targets, code pointers in data, exports) and named code addresses. Names come\n"
        "from the name provider (annotation store, project, exports; `reverseme help naming`).\n"
        "Use it to find a function by (part of) its name, or to see how many functions exist.\n",
        "Header: `// funcs <module> ~ \"<pattern>\": N function(s) ...`. N is the TOTAL number of\n"
        "functions in the module, not the number of matches.\n"
        "One line per function, in address order:\n"
        "  0x<VA>  <name>  <module>+0x<RVA>  <size> b\n"
        "<name> is `sub_<VA>` when the function has no name; a trailing `?` (foo_PROP?) marks a\n"
        "low-confidence (guessed) name. Size 0 b = a named address with no known extent.\n"
        "Footer: `// N match(es)`, or `// ... N more (capped at M; --max N or --all)` when capped.\n"
        "--json: {\"module\", \"functions\":[{\"rva\",\"va\",\"size\",\"name\"}], \"matched\", \"shown\"}.\n",
        "reverseme funcs mylib.dll Widget\n"
        "    every function whose name contains \"widget\"\n"
        "reverseme funcs haloreach.dll Player_Set --max 5\n"
        "    (example on haloreach.dll, Halo: Reach) Player_SetUnit, Player_SetTeam, ... and\n"
        "    `// ... 2 more (capped at 5; --max N or --all)`\n"
        "reverseme funcs reach_tag_test.exe object_create --json --max 2\n"
        "    (example on reach_tag_test.exe) JSON with \"matched\":11,\"shown\":2\n",
        "entry func names topic:naming howto:first-steps",
        "all"});

    v.push_back({"entry", "", "navigate",
        "which function contains an address: entry, name, size",
        "reverseme entry <module>+<rva>\n"
        "reverseme entry <module> <addr|name>...\n",
        "<module>     the binary's file name\n"
        "<addr|name>  an RVA or VA (0x...), a name, sub_<VA>, or name+0xOFF; several may be given\n",
        kDllOpt,
        "Finds the function that contains each address (from .pdata and discovered functions)\n"
        "and prints its name, entry VA, size and end. Use it to turn an address from a crash,\n"
        "a log, a disassembly line or another tool into a function you can decompile.\n"
        "Exit status 3 when an address is not inside any known function; 1 when it cannot be\n"
        "resolved.\n",
        "Three lines per address:\n"
        "  // Function : <name>               (sub_<VA> if unnamed; `name?` = guessed name)\n"
        "  // Entry    : 0x<VA of the first instruction>\n"
        "  // Module   : <module>+0x<RVA>   (size N b, end 0x<VA>)   <- <input> is +0xK into it\n"
        "The `<- ... is +0xK into it` part only appears when the input was not the entry.\n"
        "`[ERROR] No function found at: ...` = the address is data, padding or undiscovered code.\n",
        "reverseme entry mylib.dll 0x180001A47\n"
        "reverseme entry haloreach.dll 0x45830\n"
        "    (example on haloreach.dll) Player_SetUnit, entry 0x180045814; 0x45830 is +0x1C into it\n"
        "reverseme entry reach_tag_test.exe object_create\n"
        "    (example) a name works too: entry 0x140678780, size 46 b\n",
        "addr funcs func topic:addresses",
        "all"});

    v.push_back({"addr", "convert rva2file", "navigate",
        "convert between RVA, VA and file offset; show the section",
        "reverseme addr <module> <rva|va|name> [--json]\n"
        "reverseme addr <module> file:0x<offset> [--json]\n",
        "<module>        the binary's file name (give the address as a SEPARATE argument;\n"
        "                `addr mylib.dll+0x1A30` is not accepted)\n"
        "<rva|va|name>   a 0x number: at or above the image base it is a VA, below it an RVA.\n"
        "                A bare word is looked up as a name first.\n"
        "file:0x<off>    a file offset (also off:0x.. / raw:0x..)\n",
        "--json         one JSON object instead of text\n"
        "--dll <path>   see `reverseme help modules` (records the path; use with care)\n",
        "Prints the same location in all three address spaces plus the containing section. Use\n"
        "it to convert an address another tool printed (a hex editor's file offset, a debugger's\n"
        "VA, an RVA from a log) before passing it to other verbs, or to patch the file on disk.\n"
        "Exit status 3 when a file offset is not inside any section's raw data (PE headers or\n"
        "padding).\n",
        "  // addr <module>  input 0x.. interpreted as VA (>= image base) | RVA | file offset\n"
        "  (a name, sub_<VA> or g_<VA>: `// addr <module>  input <name> resolved to RVA 0x..`)\n"
        "  RVA          0x...          offset from the image base\n"
        "  VA           0x...          address when loaded at the preferred base\n"
        "  file offset  0x...          byte offset in the file; `<none ...>` = BSS (zero on disk)\n"
        "  section      .text  (va, vsize, rawsize, ptr, R-X)   R/W/X = read/write/execute\n"
        "  rva->file    -0xC00         subtract this from an RVA to get the file offset\n"
        "  offset in    .text+0x...\n"
        "  // read it:  readstatic ...  (the next command to look at the bytes)\n"
        "--json: {module, ok, input, interpreted_as, image_base, rva, va, file_offset, section:\n"
        "{name, virtual_address, virtual_size, raw_size, ptr_to_raw, flags}, offset_in_section}.\n",
        "reverseme addr mylib.dll 0x1A30\n"
        "reverseme addr haloreach.dll 0x180045814\n"
        "    (example on haloreach.dll) RVA 0x45814, file offset 0x44C14, section .text\n"
        "reverseme addr haloreach.dll file:0x44C14\n"
        "    (example) the reverse: file offset -> RVA 0x45814 / VA 0x180045814\n",
        "sections readstatic entry topic:addresses",
        "all"});

    v.push_back({"sections", "sect secs", "navigate",
        "the PE section table with RVA-to-file deltas and R/W/X",
        "reverseme sections <module> [--json]\n",
        "<module>   the binary's file name\n",
        "--json         one JSON object instead of text\n"
        "--dll <path>   see `reverseme help modules` (records the path; use with care)\n",
        "Prints the image base and every section's VirtualAddress, VirtualSize, SizeOfRawData,\n"
        "PointerToRawData, the RVA-to-file delta and the access flags. Use it to see where code\n"
        "(.text), constants and strings (.rdata) and writable globals (.data, often mostly BSS)\n"
        "live, and to convert addresses by hand.\n",
        "Header: `// sections <module>  (image base 0x..., N section(s))`, then a table:\n"
        "  name  VirtAddr  VirtSize  RawSize  PtrToRaw  rva->file  flags\n"
        "VirtAddr/VirtSize = the section in memory (RVA, size). RawSize/PtrToRaw = its bytes in\n"
        "the file. VirtSize > RawSize means the tail is zero-filled (BSS: nothing on disk).\n"
        "rva->file = subtract it from an RVA to get the file offset; `(no raw)` = pure BSS.\n"
        "flags: R/W/X = readable/writable/executable, `disc` = discardable.\n"
        "--json: {module, image_base, sections:[{name, virtual_address, virtual_size, raw_size,\n"
        "ptr_to_raw, rva_to_file_delta, flags, read, write, execute}]}.\n",
        "reverseme sections mylib.dll\n"
        "reverseme sections haloreach.dll\n"
        "    (example on haloreach.dll) 7 sections; .text at 0x1000, .data VirtSize 0x4359AB0 but\n"
        "    RawSize 0x11D600 (most globals are BSS)\n",
        "addr readstatic strings",
        "all"});

    v.push_back({"strings", "strdump", "navigate",
        "list ASCII and UTF-16 string literals in the file",
        "reverseme strings <module> [pattern] [--min N] [--ascii] [--utf16] [--code]\n"
        "                  [--section <name>] [--max N] [--json]\n"
        "reverseme strings <module> --hidden [pattern] [--kind stack|loop|decoder] [--all] [--plain]\n"
        "                  [--min N] [--ascii] [--utf16] [--max N] [--time S] [--jobs N] [--no-emulator] [--json]\n",
        "<module>   the binary's file name\n"
        "[pattern]  keep only literals that CONTAIN it (case-insensitive substring); `a|b|c`\n"
        "           keeps literals containing any of a, b, c. No other regex syntax.\n",
        "--min N              minimum length in characters (default 4)\n"
        "--ascii              ASCII only (default: ASCII and UTF-16LE)\n"
        "--utf16, --wide      UTF-16LE only\n"
        "--code               also scan executable sections (off: code bytes look like junk)\n"
        "--section <name>     scan one section only, e.g. .rdata\n"
        "--max N, --limit N   stop after N literals (default: no limit)\n"
        "--hidden             text built or decoded at run time instead (see below). With it:\n"
        "  --kind K           only stack, loop or decoder\n"
        "  --all              low-confidence texts too\n"
        "  --plain            texts that are also in the file as they are, too\n"
        "  --time S           stop starting emulator runs after S seconds (default 180)\n"
        "  --jobs N           threads (default: half the processors, at most 8)\n"
        "  --no-emulator      stack only\n"
        "  --json             {module, hidden, count, strings:[{kind, encoding, confidence, rva, va,\n"
        "                     function, function_rva, decoder, decoder_rva, place, plain, part_of_plain,\n"
        "                     text}], emulator, and the counts of what was searched and skipped}\n"
        "--json               one JSON object: {module, pattern, min, count, capped, strings:[{encoding,\n"
        "                     rva, va, section, text}]}\n"
        "--dll <path>         see `reverseme help modules` (records the path; use with care)\n",
        "Scans the readable, non-executable sections for runs of printable characters. It only\n"
        "lists the strings; to also see which functions use them, use `findstr`.\n"
        "\n"
        "--hidden lists text the program does not store plainly (x64 Windows programs). The file is only\n"
        "read; the program is never started. Three kinds:\n"
        "  stack    put together from constants by a function's own instructions, byte by byte or in\n"
        "           wider pieces; found without an emulator\n"
        "  loop     decoded by a loop inside one function\n"
        "  decoder  written by a function that is called with different arguments; it is run once for\n"
        "           each call site with the arguments found there\n"
        "loop and decoder run single functions under Unicorn (libunicorn, see `help emulate`); without\n"
        "it they are left out and the output says so. Only functions with a loop that changes and\n"
        "stores data are run, a decoder is given up after 12 call sites without text, and a text is kept\n"
        "only when two runs with different invented values for everything unknown give the same. The last\n"
        "lines say how many functions and call sites were skipped, and why. Not found: text that needs\n"
        "input from outside the file, characters outside ASCII, decoders that use AVX.\n"
        "Confidence: high = starts and ends cleanly (NUL), 6 or more characters, with letter pairs usual\n"
        "in words; medium = one of these is weaker; low (only with --all) = printable, nothing more. It is\n"
        "an estimate: a medium text may still be a coincidence or a value formatted at run time.\n",
        "Header: `// strings <module> ~ \"<pattern>\" : N match(es) (min 4, ASCII+UTF-16)`.\n"
        "One line per literal, in address order:\n"
        "  <enc> RVA 0x<rva> (VA 0x<va>, <section>)  \"<text>\"\n"
        "<enc> is ascii or utf16. Tabs print as spaces. `(capped at --max N ...)` = more exist.\n"
        "Pass the VA to `xref`, `xrefdata` or `ripxref` to find the code that uses one.\n"
        "With --hidden: `<kind> <enc> <confidence> 0x<va> in <function> [-> <decoder>]  \"<text>\"`. The\n"
        "address is the first instruction that writes the text (stack), the instruction of the loop that\n"
        "writes it (loop), or the call (decoder): `func <module> <va>` shows it.\n",
        "reverseme strings mylib.dll error --section .rdata\n"
        "reverseme strings mylib.dll --hidden --kind decoder\n"
        "reverseme strings haloreach.dll game_engine --max 4\n"
        "    (example on haloreach.dll) campaign_game_engine, survival_game_engine, ... in .rdata\n"
        "reverseme strings reach_tag_test.exe \"player_mapping|object_create\" --max 3\n"
        "    (example) literals containing either word\n",
        "findstr strsearch xrefdata howto:find-by-string",
        "all"});

    v.push_back({"findstr", "", "navigate",
        "find strings containing a text AND the code that uses each",
        "reverseme findstr <module> <text...> [--max N] [--refs N] [--min N] [--direct]\n",
        "<module>   the binary's file name\n"
        "<text>     case-insensitive substring (several words are joined with one space; quote\n"
        "           a phrase to be safe)\n",
        "--max N, --limit N   strings to show (default 100; 0 = all)\n"
        "--refs N             referencing sites printed per string (default 10)\n"
        "--min N              minimum string length (default 3)\n"
        "--direct             skip the indirect search through data records (faster)\n"
        "--dll <path>         see `reverseme help modules` (records the path; use with care)\n",
        "The fastest way from a message you saw (a log line, an assert, an error text) to the\n"
        "function that prints or checks it. Finds ASCII and UTF-16 literals containing the text,\n"
        "then every instruction that references each one (RIP-relative lea/mov). It also follows\n"
        "one or two levels of data records: code that `lea`s an assert record {expr, file, line}\n"
        "or a format/registration table row whose field points at the string.\n",
        "Header: `// findstr <module> ~ \"<text>\": N string(s), M code reference(s), K indirect\n"
        "via data record(s)`. Then, per string (blank line between strings):\n"
        "  0x<VA>  \"<text>\"   [ascii|utf16 <module>+0x<RVA>]      (text cut at 80 chars)\n"
        "      <- 0x<site VA>  in  <function>   [lea]        a DIRECT reference: the instruction\n"
        "                                                    at <site> uses the string\n"
        "      <~ 0x<site VA>  in  <function>   [lea; indirect: via record <module>+0x..]\n"
        "                                                    an INDIRECT reference: the code uses a\n"
        "                                                    record that points at the string\n"
        "      ... +N more (--refs N)\n"
        "A string with no `<-`/`<~` lines has no static reference (it may be unused, or reached\n"
        "through a pointer computed at run time). `sub_<VA>` = an unnamed function; decompile it\n"
        "with `func <module> sub_<VA>`.\n",
        "reverseme findstr mylib.dll \"out of memory\"\n"
        "reverseme findstr reach_tag_test.exe \"out of memory\" --refs 2\n"
        "    (example on reach_tag_test.exe) 58 strings; `<- 0x140066BFF in sub_140066B30 [lea]`\n"
        "reverseme findstr reach_tag_test.exe player_mapping --max 2\n"
        "    (example) assert texts reached only through records: `<~ ... in player_reset`\n",
        "strings strsearch xref func howto:find-by-string",
        "all"});

    v.push_back({"strsearch", "strfind", "navigate",
        "exact, case-sensitive byte search for a text in data",
        "reverseme strsearch <module> <text...> [--wide] [--wide-only] [--max N] [--json]\n",
        "<module>   the binary's file name\n"
        "<text>     the exact text (case-sensitive; an unquoted phrase is rejoined with spaces).\n"
        "           It may be a piece of a longer string.\n",
        "--wide        also search the UTF-16LE encoding\n"
        "--wide-only   search only the UTF-16LE encoding\n"
        "--max N       stop after N hits per encoding (default 200)\n"
        "--json        one JSON object: {module, text, hits, capped, results:[{encoding, rva, va,\n"
        "              section, text}]}\n"
        "--dll <path>  see `reverseme help modules` (records the path; use with care)\n",
        "Searches the raw bytes of the non-executable sections for the text and, for each hit,\n"
        "walks back to the start of the enclosing C string; that start address is what code\n"
        "references. Unlike `strings`/`findstr` it is case-sensitive and finds text in the middle\n"
        "of a longer literal at its true start. It does not list the code that uses the string.\n",
        "One line per hit:\n"
        "  <enc> start RVA 0x<rva> (VA 0x<va>, <section>)  \"<whole string, up to 96 chars>\"\n"
        "Footer: `// strsearch \"<text>\": N hit(s)` and the next commands to run on a start VA:\n"
        "`ripxref <module> 0x<VA>` (code that uses it), `dataxref <module> 0x<VA>` (tables).\n"
        "0 hits: try --wide, a shorter piece, or other capitalisation.\n",
        "reverseme strsearch mylib.dll \"Widget\" --wide\n"
        "reverseme strsearch haloreach.dll game_engine --max 3\n"
        "    (example on haloreach.dll) campaign_game_engine at start RVA 0x997D98, ...\n",
        "findstr strings ripxref dataxref",
        "all"});

    v.push_back({"bytesearch", "findbytes", "navigate",
        "find a byte pattern or an 8-byte value anywhere in the file",
        "reverseme bytesearch <module> 0x<QWORD> [--range <lo>-<hi>] [--json]\n"
        "reverseme bytesearch <module> <hex bytes...> [--range <lo>-<hi>] [--json]\n",
        "<module>     the binary's file name\n"
        "0x<QWORD>    one 0x value (no ?): searched as an 8-byte little-endian value, e.g. a\n"
        "             vtable address or another VA stored as a pointer in data\n"
        "<hex bytes>  bytes as \"48 8B 05\", \"488B05\" or separate arguments. Wildcards: ?? (or ?)\n"
        "             any byte; 4? / ?8 one nibble fixed (useful for ModRM register bits)\n",
        "--range <lo>-<hi>   keep only hits inside this RVA or VA window (repeatable)\n"
        "--json              one JSON object instead of text\n"
        "--dll <path>        see `reverseme help modules` (records the path; use with care)\n",
        "Scans every section's raw bytes (code and data). The 0x<QWORD> form answers \"where is\n"
        "this pointer stored?\" (objects/tables that embed a vtable, tables of function\n"
        "pointers); the hex form finds instruction or data patterns. Stops after 500 hits. An odd\n"
        "number of hex digits is an error (exit 1), never silently shortened.\n",
        "Header: `// bytesearch <module>: N hit(s) for a K-byte pattern (W wildcard byte(s), ...)`\n"
        "plus `[scope: +lo..+hi]` with --range. Then one line per hit, in file order:\n"
        "  rva 0x<rva>   va 0x<va>   (code)|(data)\n"
        "`... (capped at 500 hits)` = there are more; narrow with --range. For an 8-byte value\n"
        "with 0 hits the tool explains that the address is probably computed at run time\n"
        "(lea) or stored in BSS, and suggests `funcwrites <init function>`.\n"
        "--json: {module, pattern_bytes, hits, capped, scope, results:[{rva, va, file_offset,\n"
        "section, code}]}.\n",
        "reverseme bytesearch mylib.dll 0x180012340\n"
        "    where the value 0x180012340 (e.g. a vtable address) is stored\n"
        "reverseme bytesearch haloreach.dll \"48 8B 05 ?? ?? ?? ?? 48 85 C0\" --range 0x1000-0x20000\n"
        "    (example on haloreach.dll) 4 code hits of `mov rax,[rip+X]; test rax,rax`\n"
        "reverseme bytesearch haloreach.dll 0x180997D98 --json\n"
        "    (example) one .rdata slot holds a pointer to the string \"campaign_game_engine\"\n",
        "readstatic dataxref vtable funcwrites howto:find-by-constant",
        "all"});

    v.push_back({"exports", "", "navigate",
        "the PE export table: name, ordinal, address, forwarders",
        "reverseme exports <module> [pattern] [--json]\n",
        "<module>   the binary's file name\n"
        "[pattern]  keep only exports whose name contains it (case-insensitive)\n",
        "--json         one JSON object instead of text\n"
        "--dll <path>   see `reverseme help modules` (records the path; use with care)\n",
        "Lists what the module exports. Exported names are also one of the name sources every\n"
        "verb uses, so an export can be passed by name to `func`, `callers` and the rest.\n",
        "Header: `// exports <module>: N export(s)`. One line per export:\n"
        "  0x<VA>  <name>  ord <ordinal>  <module>+0x<RVA>   [-> forwarder DLL.Func]\n"
        "`(by ordinal)` = exported without a name. A forwarder is not code in this module: the\n"
        "loader resolves it to the named function of another DLL. `(no export directory)` = the\n"
        "module exports nothing (normal for an .exe).\n"
        "--json: {module, exports:[{rva, va, ordinal, name, forwarder?}]}.\n",
        "reverseme exports mylib.dll\n"
        "reverseme exports haloreach.dll\n"
        "    (example on haloreach.dll) 3 exports: SetLibrarySettings, CreateGameEngine,\n"
        "    CreateDataAccess\n"
        "reverseme exports haloreach.dll Create --json\n",
        "imports funcs func topic:naming",
        "all"});

    v.push_back({"resources", "rsrc", "navigate",
        "PE resources: version info, manifest, string tables, icons, the Rich header",
        "reverseme resources <module> [list | tree] [--type T] [--json]\n"
        "reverseme resources <module> version | manifest | icons | rich [--json]\n"
        "reverseme resources <module> strings [--max N] [--json]\n"
        "reverseme resources <module> extract <# | type/name[/lang]> --out FILE\n",
        "<module>   the binary's file name, or a path to any PE file (used as given, nothing is\n"
        "           recorded). The file is read directly: no index or analysis is built.\n"
        "<#>        the first column of `list`; type/name[/lang] selects by path instead:\n"
        "           VERSION/1, rt_icon/1/0x409, MyBlob/DATA (type = name, RT_ prefix or id; lang\n"
        "           = number or *; the first match wins)\n",
        "--type T     list/tree: keep resources of this type (VERSION, manifest, 10, rcdata, ...)\n"
        "--out FILE   extract: write the resource's bytes here (required; not the global --out)\n"
        "--max N      strings: print at most N entries (default 1000, 0 = all; --json is not cut)\n"
        "--json       one JSON document instead of text\n",
        "Reads the PE resource directory (type > name > language) and decodes the kinds worth\n"
        "reading: VERSIONINFO (the fixed file info plus every string table), the embedded\n"
        "manifest (XML), STRINGTABLE blocks (id = (block-1)*16 + slot), icon and cursor groups\n"
        "(image sizes only) and the Rich header, the linker's record of which tool built how many\n"
        "objects (prodid 260/261 = C/C++ compiler, 265 = LTCG C++, 258 = linker; the build number\n"
        "gives the toolset). Any other type (RCDATA, a custom blob, Wine's registry) is listed\n"
        "and can be extracted. The same data is in SQL tables `resources` and `rich_header`.\n",
        "list: `// resources M: N resource(s) in K type(s)`, then # type name lang rva size codepage.\n"
        "tree: type > name > language, with the data rva and size. version: the fixed file info\n"
        "(FileVersion, ProductVersion from the numeric fields), then each string table by\n"
        "language+codepage (040904b0 = US English, Unicode) and the translations list. strings:\n"
        "id, language, text. rich: prodid, build, object count, the tool and a toolset hint.\n"
        "--json: list {module, resources:[{index, type, type_id, name, lang, rva, size,\n"
        "codepage}], count}; version {versions:[{index, lang, fixed, strings:{table:{key:value}},\n"
        "translations}]}; manifest {manifests:[{index, name, lang, xml}]}; strings {count,\n"
        "strings:[{id, lang, text}]}; icons {groups:[{index, kind, name, lang, images:[{width,\n"
        "height, bpp, bytes, id}]}]}; rich {rich_header:[{prodid, build, count, product, toolset}]}.\n"
        "Exit: 0 ok, 2 module not found / bad selector / usage, 3 not a PE, damaged directory or\n"
        "unwritable --out.\n",
        "reverseme resources reach_tag_test.exe\n"
        "    (example on reach_tag_test.exe)\n"
        "    // resources reach_tag_test.exe: 4 resource(s) in 4 type(s)\n"
        "       #  type           name         lang      rva             size  codepage\n"
        "       0  ICON           1            0x0409    0x06244130      9640  1252\n"
        "       1  GROUP_ICON     102          0x0409    0x062466D8        20  1252\n"
        "       2  VERSION        1            0x0409    0x062466EC       676  1252\n"
        "       3  MANIFEST       1            0x0409    0x06246990       381  1252\n"
        "reverseme resources reach_tag_test.exe version\n"
        "    (example) FileVersion 1.903.0.0; ProductName HR Tag Test; CompanyName Microsoft\n"
        "    Corporation; translations 0409,04B0\n"
        "reverseme resources reach_tag_test.exe icons\n"
        "    (example) icon group 102: 1 image(s): 48x48  32 bpp  9640 bytes\n"
        "reverseme resources reach_tag_test.exe extract MANIFEST/1 --out app.manifest\n"
        "    (example) // wrote 381 byte(s) of MANIFEST/1 lang 0x0409 to app.manifest\n"
        "reverseme resources reach_tag_test.exe rich\n"
        "    (example) prodid 260 build 31104 count 494 Utc C VS2022 17.1 (14.31): the OpenSSL\n"
        "    C objects; prodid 265 build 27050 count 13 Utc LTCG C++: the game, MSVC 14.16\n"
        "reverseme resources /usr/lib/wine/x86_64-windows/kernelbase.dll strings --max 3\n"
        "    (example) 577 STRINGTABLE entries: `1  lang 0x0001  Western Europe and United States`\n"
        "reverseme resources reach_tag_test.exe version --json\n",
        "exports sections strings sql topic:database howto:pe-resources",
        "all"});

    v.push_back({"imports", "", "navigate",
        "imported functions by DLL, with IAT slots and call sites",
        "reverseme imports <module> [pattern] [--xrefs] [--sites] [--json]\n",
        "<module>   the binary's file name\n"
        "[pattern]  keep imports whose \"DLL name\" (or \"DLL #ordinal\") contains it\n"
        "           (case-insensitive)\n",
        "--xrefs, --count     add the number of direct call/jmp sites through each import's slot\n"
        "--sites, --callers   also list each call site and the function it is in (implies --xrefs)\n"
        "--json               one JSON object instead of text\n"
        "--iat                accepted for compatibility; the IAT columns are always shown\n"
        "--dll <path>         see `reverseme help modules` (records the path; use with care)\n",
        "Reads the import directory. Code calls an import through its IAT slot (`call [rip+X]`,\n"
        "bytes FF 15 / FF 25), so the slot address is what to search for; --xrefs/--sites do that\n"
        "for you. Use it to find every place a Windows API (CreateFileW, Sleep, ...) or an\n"
        "ordinal-only import is called. `iatxref` does the same bucketing for many imports.\n",
        "Grouped by DLL: `<DLL>  (N imports)`, then one line per import:\n"
        "  IAT +0x<slot RVA>  (VA 0x<slot VA>)  [<count> xref]  <name> | #<n> (ordinal)\n"
        "With --sites, under each import:  call|jmp +0x<site RVA>  in <function>+0x<offset>\n"
        "(`(no .pdata function)` when the site is outside a known function).\n"
        "Footer: `// N import(s) across M librar(ies)`. xref counts direct FF15/FF25 sites only\n"
        "(a slot loaded into a register first is not counted).\n"
        "--json: {module, imports:[{dll, name | ordinal, iat_rva, iat_va, xrefs?, sites?:[{at,\n"
        "kind, fn, in_fn_off}]}]}.\n",
        "reverseme imports mylib.dll\n"
        "reverseme imports haloreach.dll Sleep\n"
        "    (example on haloreach.dll) KERNEL32.dll SleepEx and Sleep with their IAT slots\n"
        "reverseme imports haloreach.dll QueryPerformanceCounter --sites\n"
        "    (example) 23 call sites, e.g. `call +0x11AB2  in GetElapsedMilliseconds+0x2E`\n",
        "iatxref exports callers xref",
        "all"});
}

} // namespace rmhelp
