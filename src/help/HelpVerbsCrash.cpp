// HelpVerbsCrash.cpp -- help entries (category: crash): crash, crashreport, dumpread, symbolize, symstore.
#include "help/HelpData.h"

namespace rmhelp {

void AddVerbsCrash(std::vector<VerbDoc>& v) {
    v.push_back({"crash", "analyze", "crash",
        "explain a Windows minidump: fault, cause, registers, stack",
        "reverseme crash [<dump.dmp>] [--threads] [--frames N] [--modules <dir>] [--pdb [MODULE=]FILE] [--budget N]\n"
        "reverseme crash --list\n",
        "<dump.dmp>  a Windows minidump (.dmp). Omitted: the newest .dmp in the default crash\n"
        "            folders (see --list).\n",
        "--list            list the .dmp files in the default crash folders, newest first:\n"
        "                  Linux: every Wine/Proton prefix's drive_c/users/*/AppData/Local/\n"
        "                  CrashDumps in each Steam library, ~/.wine, plus REVERSEME_CRASH_DIRS;\n"
        "                  Windows: REVERSEME_CRASH_DIRS (pass the .dmp path otherwise)\n"
        "--threads         also unwind every other thread (16 frames each)\n"
        "--frames N        frames to unwind on the crashing thread (default 64, minimum 2)\n"
        "--modules <dir>   folder to look for module files in (repeatable; alias --symdir)\n"
        "--dll <file>      a module file to unwind with. WARNING: on other verbs --dll also\n"
        "                  records the path in .reverseme/dllpaths.txt, replacing what that\n"
        "                  module name means for later runs\n"
        "--pdb [MOD=]FILE  a PDB to try first (for MOD, or any module whose GUID it matches);\n"
        "                  still GUID-checked against the module's CodeView record\n"
        "--budget N        cut the report to about N characters\n",
        "Reads the dump with a built-in parser (no debugger) and reports, in one pass: the\n"
        "exception and the faulting instruction (disassembled), a PROBABLE CAUSE (null or\n"
        "near-null dereference, -1 sentinel, freed/uninitialised debug-heap fill, wild pointer,\n"
        "execute fault), GPU/driver signs (device removed / TDR, driver versions), use-after-\n"
        "unload, /GS cookie failures, registers, and the call stack unwound with each module's\n"
        ".pdata. Code bytes and unwind data missing from the dump are read from the module file\n"
        "on disk, but only when its TimeDateStamp and SizeOfImage match what the dump recorded\n"
        "(a different build is never used). Module files are found by their recorded path\n"
        "(Wine Z:/drive_c paths, mounted Windows drives; REVERSEME_DRIVE_MAP=\"C=/path;D=/path\"\n"
        "pins drive letters), the --modules folders, --dll, the dump's own folder, and the\n"
        "module search the static verbs use (profile, dllpaths.txt; see `help modules`), and the\n"
        "symbol store (`symstore`: old builds kept by TimeDateStamp+SizeOfImage).\n"
        "Every frame is named from the module's PDB -- function+offset, file:line, and each\n"
        "inlined callee on its own line -- when a PDB's GUID equals the module's CodeView record\n"
        "(from the dump, the image in dump memory, or the verified module file). PDBs are looked\n"
        "for at the recorded RSDS path, beside the module, in --modules folders, the dump's\n"
        "folder, REVERSEME_PDB_PATH, and the symbol store. A PDB of another build is never used;\n"
        "`symbols:` says which PDB named each module or why none did.\n",
        "Sections, top to bottom:\n"
        "  Fault:    exception code + name; for access violations `reading|writing|executing\n"
        "            <module+offset or VA>` = the bad address\n"
        "  In:       where it happened, as module+offset (paste into `func` / `explain`), then\n"
        "            the function name (`inner [inlined into outer+0xOFF]`) when a PDB matched\n"
        "  Module:   the faulting module, load address, file version, path\n"
        "  Faulting instruction @ ...: the instruction, then `=> PROBABLE CAUSE: ...` naming the\n"
        "            register that held the bad pointer and what its value means\n"
        "  Registers: RIP, RAX..R15; `-> module+0x...` when a value points into a module\n"
        "  Call stack: `NN  module+0xOFFSET  name+0xOFF  file:line` innermost first; inlined\n"
        "            callees above their caller marked `(inlined)`; `(leaf: no unwind data)`;\n"
        "            `NN~` lines are a heuristic stack scan, used only when unwinding stopped\n"
        "            early; `unwind data:` says where each module's .pdata came from;\n"
        "            `symbols:` which PDB named a module (or why not); `** <module>: the build this\n"
        "            dump ran ... is not on disk any more` when only a rebuilt file exists\n"
        "  Crash thread / OS / PID / Runtime (Wine/Proton detected), unloaded and loaded\n"
        "            modules (`[disk: path]` = the matching file found), then NEXT STEPS with\n"
        "            ready-to-run explain / func / dumpread commands.\n"
        "Exit 1 = no dump given or found, 3 = the dump could not be read.\n",
        "reverseme crash game_crash.dmp\n"
        "reverseme crash game_crash.dmp --threads --modules ./bin\n"
        "reverseme crash --list\n"
        "    // 0 dump(s) in the default crash dirs (newest first):\n"
        "reverseme crash\n"
        "    analyse the newest dump found\n",
        "dumpread symbolize symstore explain func howto:crash-dump",
        "all (Linux also searches Wine/Proton prefixes for dumps)"});

    v.push_back({"crashreport", "", "crash",
        "a minidump in plain words, as JSON; or every dump that appears in a folder",
        "reverseme crashreport <dump.dmp> [--modules <dir>]... [--cases F.jsonl] [--label TEXT]\n"
        "reverseme crashreport --watch <folder> [--modules <dir>]... [--cases F.jsonl] [--notify]\n",
        "<dump.dmp>  a Windows minidump\n",
        "--watch <folder>  report each .dmp / .mdmp that is new or changed there, once it has stopped growing; runs until stopped\n"
        "--modules <dir>   where the program's exe and dlls are (repeatable). A file is used only when its name, time stamp and\n"
        "                  image size are those in the dump\n"
        "--cases F         diagnoses made before, one JSON object a line ({signature, cause}); a dump with the same fault, build\n"
        "                  and access and a caller, instruction or statement in common is reported as that case\n"
        "--label TEXT      print such a line for this dump, with TEXT as its cause, instead of the report\n"
        "--notify          with --watch: also a desktop notification (Linux, notify-send)\n",
        "What `crash` finds, put together: the failed operation, the register that explains it, the decompiled function and the\n"
        "statement at the fault, the callers and what each seems to do (from names, strings and API calls on that path only), and\n"
        "for an Unreal game what its own report beside the dump says. The desktop app's crash tabs show this.\n",
        "One JSON object per dump: summary, notification, interpretation, evidence[], instruction, stack[], route[{site, name,\n"
        "role, clue, source}], decompiled{module, function, mapped[]}, execution_context, signature, and error when a watched\n"
        "dump could not be read.\n",
        "reverseme crashreport crash.dmp --modules ./bin\n"
        "reverseme crashreport confirmed.dmp --label \"Frame count was zero during startup\" >> cases.jsonl\n"
        "reverseme crashreport --watch ./CrashDumps --modules ./bin --cases cases.jsonl --notify\n",
        "crash symbolize",
        "all"});
    v.push_back({"dumpread", "", "crash",
        "read memory out of a minidump, optionally along a pointer chain",
        "reverseme dumpread <dump.dmp> <VA | module+0xRVA> [size] [--chain off1,off2,...]\n",
        "<dump.dmp>      the minidump\n"
        "<VA>            an absolute address in the crashed process, or module+0xRVA with a\n"
        "                module from the dump's module list (see `crash`)\n"
        "size            bytes to read, 1..16 MiB (default 64; decimal or 0x hex)\n",
        "--chain o1,o2   first follow pointers: read the qword at (address + o1), move there,\n"
        "                read at (that + o2), ... then dump at the final address\n",
        "Reads what the dump captured. Bytes of a module image that the dump did not capture\n"
        "are read from the module file on disk when it is the same build (TimeDateStamp and\n"
        "SizeOfImage match), and the header says so.\n",
        "With --chain: `chain start ...`, then per hop `[<at> +0xOFF] = 0xVALUE  -> <where it\n"
        "points>`; `NOT IN DUMP` stops the chain (exit 3).\n"
        "Then `// dump read N bytes @ va 0x... (module+offset)` (+ `[not captured in the dump;\n"
        "bytes from on-disk ...]`), a hex+ASCII dump with the VA of each 16-byte line, and\n"
        "`qwords (resolved):` each 8-byte value and where it points (module+offset).\n"
        "Exit 1 = usage/size error, 2 = dump unreadable or module not in the dump, 3 = the\n"
        "address is not in the dump nor in a matching module file.\n",
        "reverseme dumpread game_crash.dmp game.dll+0xA28D40 32\n"
        "reverseme dumpread game_crash.dmp 0x1D4F2A0010 64 --chain 0x10,0x8\n",
        "crash readstatic chain howto:crash-dump",
        "all"});

    v.push_back({"symbolize", "", "crash",
        "address -> function, inline frames and file:line, from a PDB or DWARF",
        "reverseme symbolize <file.exe|file.dll|file.pdb> [ADDR ...] [--find NAME] [--ret] [--pdb FILE] [--no-verify] [--full-path]\n"
        "reverseme symbolize <file.exe> < log.txt\n",
        "<file>      the module (its PDB is found and GUID-checked) or a .pdb used as given\n"
        "ADDR        an RVA (0x1234), a VA (>= the image base), or module+0xRVA\n",
        "--find NAME   list functions whose PDB name contains NAME, with their RVAs\n"
        "--ret         the addresses are return addresses: look up ADDR-1 (the call)\n"
        "--pdb FILE    use this PDB (still GUID-checked unless --no-verify)\n"
        "--no-verify   accept a PDB whose GUID differs from the module's (wrong names likely)\n"
        "--full-path   print each frame's full source path too\n",
        "Reads the PDB natively (procedures, S_INLINESITE binary annotations, C13 line tables,\n"
        "the /names table) and prints, innermost first, every inlined callee and then the real\n"
        "function with its offset -- the same frames as `llvm-symbolizer --inlines`. The PDB is\n"
        "found at the module's RSDS path, beside it, on REVERSEME_PDB_PATH, or in the symbol\n"
        "store. An ELF or Mach-O program, or a PE file without a PDB, is read through DWARF\n"
        "(see help dwarf; there --pdb names the debug file). With no ADDR it filters stdin: every `<module>+0x<hex>` token in a log, a\n"
        "profile or a panic message gets ` {name  file:line <- caller ...}` appended.\n",
        "Per ADDR: `module+0xRVA`, then one line per frame: `name[+0xOFF]  file:line` with\n"
        "`(inlined)` on inlined callees; `??` when no function covers it. `// symbols:` on stderr\n"
        "names the PDB used. Exit 3 = no usable PDB, 2 = a bad address.\n",
        "reverseme symbolize victory.exe 0xC79FF7\n"
        "reverseme symbolize victory.exe --find State::dispatch\n"
        "grep victory.exe+ run.log | reverseme symbolize target/x86_64-pc-windows-msvc/release/victory.exe\n",
        "crash symstore pdb",
        "all"});

    v.push_back({"symstore", "", "crash",
        "keep every build's exe + pdb so dumps and profiles of old builds still symbolize",
        "reverseme symstore add <file.exe|file.dll> ...\n"
        "reverseme symstore list [name] | prune [--keep N] | path\n"
        "reverseme symstore fetch <program> [--server URL]... [--yes]\n",
        "<file>      a PE; its GUID-matched PDB (RSDS path, else beside it) is stored with it\n",
        "--keep N    prune: builds to keep per file name, newest first (default 20); debug files of ELF\n"
        "            programs are left alone\n"
        "--yes       fetch: really ask the server. Without it the address and what it tells the server\n"
        "            are printed and nothing is sent\n"
        "--server U  fetch: ask this server (default: Microsoft's symbol server for a PE file,\n"
        "            DEBUGINFOD_URLS or /etc/debuginfod for an ELF file)\n",
        "A dump or a profile names a module's build by TimeDateStamp + SizeOfImage (and the PDB\n"
        "by GUID + age). Rebuilding overwrites target/.../victory.{exe,pdb}, after which a dump\n"
        "of the previous run can no longer be unwound or symbolized. `symstore add` after each\n"
        "build keeps a copy (a reflink on btrfs/xfs: no space until the source changes), laid out\n"
        "like Microsoft symsrv:  <store>/<f.exe>/<TS><SIZE>/<f.exe>,  <store>/<f.pdb>/<GUID><AGE>/<f.pdb>.\n"
        "`crash`, `symbolize` and `profile` look there automatically. Store: REVERSEME_SYMSTORE\n"
        "(':'-separated; `add` writes the first), else ~/.cache/reverseme/symstore.\n"
        "`fetch` gets the PDB or debug file of one program from a public server and stores it only when\n"
        "its identifier is the program's. No other command ever does this. Microsoft's server has licence\n"
        "terms; the address is printed. Exit 4 = no server has it, 5 = a wrong file came back.\n",
        "add: per file `name  KEY  stored (reflink|copy)` or `already stored`; a PDB of another\n"
        "build beside the exe is reported and skipped. list: each file, its builds newest first.\n",
        "reverseme symstore add target/x86_64-pc-windows-msvc/release/victory.exe\n"
        "reverseme symstore list victory\n",
        "crash symbolize",
        "all"});
}

} // namespace rmhelp
