// HelpRecipesImport.cpp -- `howto move-from-ida-ghidra`.
#include "help/HelpData.h"

namespace rmhelp {

void AddRecipesImport(std::vector<Recipe>& v) {
    v.push_back({"move-from-ida-ghidra", "Move your IDA / Ghidra work over: names, types, prototypes, comments, bookmarks",
        "ida ghidra i64 idb gpr import move migrate switch idalib hexrays struct enum comment bookmark prototype local "
        "variable database export script rm-import",
        R"RM(Goal: everything you already have in an IDA database or a Ghidra program, in this tool, with
one command. An IDA database is read directly, with nothing installed. For the rest the verb runs
an exporter for you (idalib, or Ghidra's analyzeHeadless), or you run the same exporter script
inside the GUI and import the file it writes. All end in `import <module> --from ...`.

0. The module must be the file the database was made from (the SHA-256 is checked; another
   build is refused with exit 5): `reverseme import mylib.dll ...` where mylib.dll resolves
   like for every other verb (help modules).

IDA 9.x database, nothing to install
     reverseme import mylib.dll --from ida mylib.dll.i64 --dry-run
     reverseme import mylib.dll --from ida mylib.dll.i64
   Look for a line "NOT imported: your Hex-Rays edits": you renamed locals or commented the
   pseudocode, and only the ways below bring those over (they add to what is already imported).

IDA with idalib (also Hex-Rays locals and pseudocode comments; the idapro Python package)
1. Point the tool at idalib once (REVERSEME_IDADIR = the IDA folder; REVERSEME_IDA_PYTHON = a
   Python with `pip install <IDA>/idalib/python/idapro-*.whl`; TMPDIR on a disk with room: the
   .i64 is copied there, your database is never opened in place):
     export REVERSEME_IDADIR=~/ida-pro-9.3
2. See what is in it, write nothing:
     reverseme import mylib.dll --from ida mylib.dll.i64 --idalib --dry-run
   Look for one block per category -- names, types, protos, globals, comments, bookmarks,
   locals, funcs -- each with "in the database / new / unchanged / kept ..." and, at the end,
   "degraded / skipped, by reason".
3. Import for real:
     reverseme import mylib.dll --from ida mylib.dll.i64 --idalib
   Look for: "wrote N annotation record(s) ...; full list of skipped/degraded items:
   <store>/<sha16>.import-report.txt". Running it again writes 0 records.

IDA without idalib (the GUI only)
1. Get the exporter and run it in IDA:
     reverseme import-script ida --out ida_export.py
   IDA: File > Script file... > ida_export.py. It prints "wrote <database>.rm-import.json".
2. Import the file (same options as above):
     reverseme import mylib.dll --from file mylib.dll.i64.rm-import.json --dry-run
     reverseme import mylib.dll --from file mylib.dll.i64.rm-import.json

Ghidra
1. Headless, read-only (close the project in the GUI first; REVERSEME_GHIDRA_HOME if Ghidra is
   not in /opt/ghidra; a project under ~/.cache works, the tool bridges the dot-directory):
     reverseme import mylib.dll --from ghidra /work/proj.gpr mylib.dll --dry-run
2. Or in the GUI: `reverseme import-script ghidra --out ~/ghidra_scripts`, add that folder in
   Window > Script Manager > script directories, run ghidra_export.java (it asks for the output
   file), then `reverseme import mylib.dll --from file export.json`.

What comes across (docs/IMPORT.md has the table and the file format)
  names       -> annotation store; a real name already there is kept unless --force
  types       -> user types: structs, unions (absolute offsets, arrays, nested), typedefs, enums
                 (as integer typedefs + <sha16>.import-enums.h), bitfields (one storage integer
                 each), function pointers (void *). Your names win over inferred types.
  protos      -> argument / return types applied to the function, typed globals; `func` prints
                 them: `int __fastcall WinMain(HINSTANCE__ *a1, HINSTANCE__ *a2, char *a3, int a4)`
  locals      -> NOTES on the function (`show <module> <fn>`): IDA / Ghidra variable names cannot
                 be matched to our v1, v2... so they are not applied
  comments, bookmarks -> notes on the address; function-start differences -> hints
What does not: value ranges, xref kinds, struct-offset operands, enum-typed immediates, patches.

What the decompile shows (readable `func`): the database's signature as spelled (return type, calling convention,
`Class::method`, `const`, parameter names used in the body), `void` functions without `return v;`, locals named
after the member they are loaded from (`accumulator_bit_count = packet->m_bitstream_data.accumulator_bit_count;`;
--no-name-locals turns that off), `p->m += 4`, `*((_DWORD *)p + 2)` through a `const void *`. emit and decompile-all
keep C identifiers (`Class__method`). --propagate-types on func / decompile-all / emit also types the arguments of
callees you did not type, from the typed pointers their callers pass.

Check the result
     reverseme show mylib.dll 0x5D3C0           # name, tags, imported comments, prototype text
     reverseme types mylib.dll applied | head   # what was applied where
     reverseme types mylib.dll check            # accesses that contradict an imported layout
     reverseme func mylib.dll WinMain           # before/after: compare with the same call before importing
   <store>/<sha16>.import-report.txt lists every item that was skipped or degraded, and why.

Options worth knowing: --only types,protos (some categories), --all-protos (also prototypes
IDA inferred), --keep-boilerplate (loader comments), --force (overwrite), --by WHO.

Worked example (reach_tag_test.exe, Halo: Reach tool build; the user's IDA database, a copy opened)
     reverseme import reach_tag_test.exe --from ida reach_tag_test.exe.i64
       //   names: 107474 in the database, 15281 new, 0 overwritten, 0 unchanged, 0 kept (existing name)
       //   types: 457 structs/unions in the database, 457 new ... 205 typedefs new, 55 enums as integer typedefs
       //   protos: 686 functions with a user prototype, 1534 args new ... 626 returns new
       //   comments: 427633 in the database, 5981 imported, 324846 skipped: auto-generated (loader/unwind/switch text)
       //   locals: 2145 functions with named locals / frame variables ... 3076 stack-frame variables kept as notes
       //   funcs: 98038 functions in the database, 97972 also in this tool's index ... 66 start hints
       // wrote 21181 annotation record(s) to <store>/cbdd8448a87a433b.jsonl; full list ...: <store>/cbdd8448a87a433b.import-report.txt
     reverseme func reach_tag_test.exe 0x5D3C0 | head -1
       before: int __fastcall sub_14005D3C0(__int64 a1, __int64 a2, __int64 a3, int a4)
       after:  int32_t __fastcall WinMain(HINSTANCE__ *a1, HINSTANCE__ *a2, char *a3, int32_t a4)
     reverseme func reach_tag_test.exe 0xE98C2A | head -1
       before: void *__fastcall sub_140E98C2A(int a1, void *a2)
       after:  FILE *__fastcall _fdopen(int32_t a1, char *a2)
   (these two lines are from before the signatures kept their spelling; now the names and types print as the database has them.
   That database holds mostly names, 457 type definitions and library prototypes; its comments are
   loader text except about 6000.)

If it does not work
  - exit 5: the database is from another build. Use the file it was made from (or --force when
    you know the layout is identical).
  - "the IDA exporter failed": REVERSEME_IDA_PYTHON must be able to `import idapro` and
    REVERSEME_IDADIR must be the IDA install (it needs a Hex-Rays licence only for the local
    variables and pseudocode comments; those are skipped with a note otherwise).
  - "the Ghidra export failed": the project is open in the GUI (lock), or the program name is
    wrong (it is the name inside the project, not the file path).
  - A struct reports "layout larger than the database size": the database itself is
    inconsistent; see the item in the report.

See also: help import, help names, howto import-names, howto user-types
)RM"});
}

} // namespace rmhelp
