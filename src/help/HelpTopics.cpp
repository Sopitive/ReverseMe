// HelpTopics.cpp -- concept topics (part 1): start, addresses, modules, names, annotations, store.
// Printed by `reverseme help <id>`; listed by `reverseme help topics`.
#include "help/HelpData.h"

namespace rmhelp {

void AddTopics(std::vector<Topic>& v) {
    v.push_back({"start", "Start here: a first session", R"~(reverseme reads a Windows x64 .exe/.dll from disk and answers questions about it. It needs
no IDA, Ghidra, debugger or running process. Every verb has the shape

    reverseme <verb> <module> <target> [options]

where <module> is the FILE NAME (mylib.dll) and <target> a function or address.

1. Tell it where the file is, once:
       reverseme funcs mylib.dll --dll /path/to/mylib.dll
   After that, `mylib.dll` alone finds the file (help modules). Or set
   REVERSEME_DLL_ROOTS=/folder/with/binaries and never pass --dll.
2. Look around:
       reverseme sections mylib.dll            the PE sections
       reverseme exports mylib.dll             exported functions
       reverseme imports mylib.dll             imported functions, by DLL
       reverseme funcs mylib.dll Widget        functions whose name contains Widget
       reverseme findstr mylib.dll "error"     strings + the functions that use them
3. Read a function:
       reverseme func mylib.dll CreateWidget   decompiled C
       reverseme explain mylib.dll CreateWidget   calls, callers, strings, fields
4. Move around: callers / callees / xref (who calls, what it calls, every reference),
   fieldio (who reads/writes a struct offset), class / vtable (C++ classes).
5. Write down what you learn so every later command shows it:
       reverseme label mylib.dll 0x1A30 ParseHeader
       reverseme tag mylib.dll ParseHeader parser --note "reads the file header"
6. Many questions at once: put the commands in a file and run `reverseme script f.rms`.

Reading the output
  stdout carries the answer; stderr carries progress and two context lines:
      [ReverseMe] store: <dir>  (why that store was chosen)
      [ReverseMe] names: <module> sha <16 hex> store=N project=N export=N
  If you see sub_XXXXXXXX where you expected names, read those two lines first
  (help naming). `--out <file>` saves stdout; `--json` gives machine-readable output on
  most analysis verbs (help output).

Getting more help
  reverseme help                 every verb, by category
  reverseme help <verb>          one verb in full, including how to read its output
  reverseme howto                step-by-step recipes for common questions
  reverseme apropos <words>      search everything
  reverseme docs usage           the user guide
)~"});
    v.push_back({"addresses", "Addresses: how to write <module>, <fn> and <addr>", R"~(Every verb that takes a function or an address accepts the same forms. The module is
the file NAME (help modules says how the file is found).

  Form                     Example                     Meaning
  module+rva               mylib.dll+0x1A30            offset from the image base (RVA)
  module rva               mylib.dll 0x1A30            the same, as two arguments
  module va                mylib.dll 0x180001A30       a number at or above the image base is a
                                                       virtual address (VA)
  module name              mylib.dll CreateWidget      any name reverseme knows (exports, the
                                                       store, a project); case-insensitive
  module+name              mylib.dll+CreateWidget      the same, one argument
  name+offset              CreateWidget+0x1C           an offset into a named function
  printed names            sub_180001A30  FUN_180001A30  g_180A28D40  fn_...  j_sub_...
                           the names the tool prints can be pasted back as input
  file offset (addr only)  reverseme addr mylib.dll file:0x44C14

Numbers
  * Write numbers in hex with 0x. A bare all-hex word (678780) and the IDA form
    (140678780h) are also read as addresses by the function resolver, but filters such as
    `digest --where imm:` and `calls:` read a value as a NUMBER ONLY WITH 0x; anything
    else is looked up as a name first (so names starting with a-f, like `add`, work).
  * RVA vs VA is decided by size: below the image base = RVA, at or above = VA. The
    image base of most 64-bit DLLs is 0x180000000, of EXEs 0x140000000; `addr` and
    `sections` print it.
  * Struct field offsets (fieldio 0x1CC) and sizes are plain numbers, not addresses.

Names as input
  * A name that is not found prints close matches ("close matches: ...").
  * A name on two addresses is ambiguous: the first is used and both are listed; pass
    the address instead.
  * `name?` (a guessed name, help naming) is accepted with or without the `?`.

Converting
  reverseme addr mylib.dll 0x180001A30       RVA, VA, file offset and section of one address
  reverseme entry mylib.dll 0x180001A45      the function that contains an address
  (example on reach_tag_test.exe: every form above resolves to object_create:
   0x678780, 678780, 0x140678780, 140678780h, sub_140678780, object_create+0x10)

Live verbs (attach/read/bp/hook) take module+offset resolved against the RUNNING process'
module bases, or a raw hex VA (help live).
)~"});
    v.push_back({"modules", "Modules: how reverseme finds the file (and what --dll really does)", R"~(Verbs take a module NAME (mylib.dll), not a path. The file is found, in this order:
  1. .reverseme/profile        lines `dll=<absolute path>` (REVERSEME_PROFILE overrides
                                the profile file)
  2. .reverseme/dllpaths.txt   `<basename><TAB><path>` lines; every --dll you pass is
                                recorded here
  3. REVERSEME_DLL_ROOTS       folders searched up to two levels deep
                                (':'-separated on Linux, ';' on Windows)
.reverseme is the store directory (help store).

Xbox 360 modules
  `halo3.xex` (or a path to a .xex, or --dll file.xex) works wherever a module does: the
  loader decrypts and decompresses the executable once into .reverseme/cache/<sha16>.xexpe
  and every verb reads that PE (base 0x82000000, PowerPC). Bare `name` and `name.dll`
  fall back to `name.xex` in REVERSEME_DLL_ROOTS. `reverseme help xex`, docs/XEX.md.

--dll <path>
  Accepted by nearly every static verb. It analyses <path> under the given module name AND
  records it in .reverseme/dllpaths.txt, REPLACING the remembered path for that basename.
  So `reverseme func mylib.dll 0x1A30 --dll old/mylib.dll` changes what `mylib.dll` means
  for every later run, in every terminal, until you pass --dll again. Use it once per new
  file; to look at another build of a file you already use, prefer a copy with a
  different file name, or set REVERSEME_DLL_ROOTS, or pass --dll back afterwards.
  In a script: the `dll <path>` directive passes --dll on every line (help script).
  Only a --dll YOU type records anything. Paths reverseme passes on its own are one-shot:
  builddiff --a/--b, diffreach --dll-a/--dll-b, the index a verb builds on demand,
  xrefdata's hand-off to dataxref and the sub-commands `ask` runs. Next-step hints never
  include --dll (the module name already resolves when the hint is printed).

Checking which file a name means
  reverseme names mylib.dll stats       prints the binary path and its SHA-256
  The `[ReverseMe] names: <module> sha <16 hex>` line on stderr names the build that was
  loaded; names and tags are stored per build (by SHA-256), so a different build shows
  different (or no) names.

Errors
  "[ERROR] couldn't find X on disk. Pass --dll <path>.": the name is not in the profile,
  dllpaths.txt or REVERSEME_DLL_ROOTS. Pass --dll once, or set REVERSEME_DLL_ROOTS.
)~"});
    v.push_back({"naming", "Names: where they come from, name?, sub_, shared stubs", R"~(Every verb prints names from ONE provider, so a name you add shows up everywhere (func,
callers, digest, xref, ...). For each address the first layer that has a name wins:
  1. project   labels in a GUI .proj file (REVERSEME_PROJECT / REVERSEME_PROJECT_DIR);
               no build check -- prefer `names import --from proj`
  2. store     .reverseme/annotations/<sha16>.jsonl, last write wins (help annotations);
               written by label, tag --name, names import, registrations --apply,
               sigs --apply, builddiff --port, classify --apply
  3. export    the PE export table
  4. fallback  sub_<VA> -- display only, never stored
Inside the store an import never replaces an existing real name unless --force.

What the printed forms mean
  sub_180045814        no name known; the number is the VA. Paste it back as input.
  FUN_/fn_/j_sub_...   auto names of the same kind (tail calls, thunks); also accepted.
  g_180A28D40          an unnamed global (data) at that VA.
  name?                a GUESS: the store record has confidence low, or the name ends in
                       _PROP (propagated by a GUI). Treat it as a hint, not a fact.
                       `names m list --guesses` lists them; REVERSEME_NAME_GUESS_MARK=0
                       hides the `?`. Fix one with `label`.
  shared_stub_<VA>     one handler that many registered names point at (e.g. hundreds of
                       script commands share one stub). Each of those names still resolves.
  ns::c_foo::method    demangled MSVC names (decorated ones are demangled on import).
  c_foo::vf5           an RTTI class's virtual slot 5 with no better name.
Auto-generated names (sub_ FUN_ LAB_ DAT_ g_<hex> loc_ unk_ off_ nullsub_ ...) are never
treated as real names in any layer.

Names are tied to the BUILD: the store file is chosen by the binary's SHA-256, so another
build of the same DLL shows no names (RVAs move). The stderr line
    [ReverseMe] names: mylib.dll sha 738dd2d24ea3aea1  store=3351 project=0 export=3
says what loaded. store=0 with "records exist for OTHER build(s)" means you are looking at
a different build: check `names m stats`, and port names with `builddiff --port`.

"I see sub_ everywhere": (1) read the [ReverseMe] store: line -- wrong store? set
REVERSEME_ROOT; (2) names m resolve 0x<rva> says which layer answered; (3) import names
from IDA/Ghidra/CSV (howto import-names); (4) verbs with --no-project skip names in output.

Commands: names m stats|list|resolve|audit|import|export (help names), label, tag,
registrations (Halo engine builds), sigs (library functions), builddiff --port.
)~"});
    v.push_back({"annotations", "Annotations: names, tags and notes you record", R"~(What you learn goes into the annotation store, so every later command (and every other
person using the same store) sees it. Records are per BUILD (keyed by the binary's
SHA-256) and per address (RVA).

Writing
  reverseme label mylib.dll 0x1A30 ParseHeader
      name the function that CONTAINS 0x1A30 (by=label, confidence high)
  reverseme tag mylib.dll ParseHeader parser io --note "reads the header"
                --confidence high --evidence "string 'bad header' at +0x40"
      add tags (topics) to a function; --name also renames
  reverseme untag mylib.dll ParseHeader io          remove a tag (--all: the whole record)
  reverseme names mylib.dll import --from ida|ghidra|proj|file ...   bulk import
  registrations --apply, sigs --apply, builddiff --port, classify --apply also write.
Reading
  reverseme show mylib.dll ParseHeader     everything recorded for one address
  reverseme tags mylib.dll                 the tag vocabulary with counts
  reverseme find mylib.dll --tag parser    functions carrying tags (--any, !tag, --name ~x)
  reverseme ask mylib.dll --tag parser     one bundle for a whole topic: functions, fields,
                                           calls, strings, conditions
  reverseme digest mylib.dll --where tag:parser --list

The record (one JSON object per line in .reverseme/annotations/<sha16>.jsonl, append-only;
the last record for an RVA wins; an empty record deletes):
  {"rva":"0x678780","name":"object_create","tags":["registered"],"note":"...",
   "confidence":"high","evidence":"...","by":"registrations","ts":"...","module":"..."}
  by          who wrote it: label, user, proj, ida, ghidra, import, registrations,
              sig:<set>, builddiff, jev:<model> (classify), or your --by value
  confidence  high | med | low. low (or a name ending _PROP) prints as `name?`.
  evidence    why the name/tag is believed -- keep it, a store that cannot say why
              accumulates mistakes.

Where it lives and how to test safely: help store. To experiment without touching the real
store, point REVERSEME_ANNOT_DIR at a copy of the annotations directory.
)~"});
    v.push_back({"store", "The store, caches and the analysis index", R"~(The store is a `.reverseme/` directory:
  annotations/<sha16>.jsonl   names, tags, notes per build (help annotations)
  cache/<sha16>.idx           the analysis index: functions, call graph (direct + indirect
                              edges), per-function traits for `digest --where`
  cache/<sha16>.dcsum         decompiler callee summaries (makes repeat decompiles fast)
  cache/<sha16>.tyfacts       facts for the whole-program type DB (`types`, `--types`)
  cache/<sha16>.*.dcisc       the whole inline scan (`inlines`, `func` comments, `db --inlines`), one file per option set
  cache/<sha16>.dcvrows       the `devirt` rows of the last full sweep (keyed by the facts and the analysis mode)
  cache/shamemo.tsv           digests of binaries already hashed, checked against size / mtime / ctime / inode
  cache/fns_*.bin             discovered function starts (beyond .pdata)
  profile, dllpaths.txt       where modules live (help modules)
  ref/                        cached IDA/Ghidra pseudocode for `compare`
<sha16> = the first 16 hex digits of the binary's SHA-256: caches and names follow the
file's content, not its path.

Which store is used (printed on stderr as `[ReverseMe] store: <dir>  (<why>)`):
  1. REVERSEME_ANNOT_DIR / REVERSEME_CACHE_DIR   the annotations / cache directory itself
  2. REVERSEME_ROOT                             the directory that CONTAINS .reverseme
  3. ./.reverseme/annotations                   a store in the current directory
  4. the nearest .reverseme above the executable (so a build inside a repo finds the
     repo's store from any directory); else a new one beside the executable.
A copy of the binary built elsewhere (e.g. another checkout) has no store above it: set
REVERSEME_ROOT, or names will be missing.

Per-user caches (not in the store):
  Linux   $XDG_CACHE_HOME/ReverseMe/cache (else ~/.cache/ReverseMe/cache)
  Windows %LOCALAPPDATA%\ReverseMe\cache
  holds decompiled text per function. After `func`, a background worker (nice 19)
  decompiles the neighbouring functions so the next `func` is instant
  (REVERSEME_NO_PREFETCH=1 turns that off). `cachegc` deletes buckets left by older
  builds of the tool.

When things rebuild (all automatic, never stale):
  * The index is keyed by the binary's SHA-256 AND the tool build. The first run of a
    newly built reverseme on a module prints on stderr
        index was written by a different ReverseMe build -- building it now
    and rebuilds it (about 0.2-1 s; larger binaries a few seconds). This is normal.
  * `reverseme index mylib.dll` builds it explicitly (--force rebuilds).
  * REVERSEME_NO_CACHE=1 bypasses the index and the decompile cache (slow, live scans);
    REVERSEME_NO_AUTOINDEX=1 uses an existing index but never builds one;
    REVERSEME_DC_NOCACHE=1 bypasses the callee-summary cache.
  * The type DB's fact extraction is slow cold (minutes on a large binary), then cached.

Parallel use is safe: caches are read-only memory maps and are replaced atomically, so
many reverseme processes can run at once on the same store.
)~"});
}

} // namespace rmhelp
