// HelpRecipesSql.cpp -- task recipes for the SQL layer (`reverseme howto sql-*`). Every
// query was run against reach_tag_test.exe (the Halo: Reach tool build); mylib.dll and the
// file names are placeholders for your own.
#include "help/HelpData.h"

namespace rmhelp {

void AddRecipesSql(std::vector<Recipe>& v) {
    v.push_back({"track-rebuild", "Track a rebuild per function: compiles, equivalent, byte-exact",
        "sql ledger rebuild progress status per function emit compile equiv equivalence bytecmp byte exact semantic track import",
R"RM(Goal: one table that says, for every function, how far its rebuilt C has got.

1. Produce the inputs (each is optional; the ledger shows NULL for what you did not run):
     reverseme decompile-all mylib.dll --out out/emit        # manifest.jsonl, compile.jsonl
     reverseme bytecmp mylib.dll out/emit out/obj             # rows.json (docs/BYTECMP.md)
     (your equivalence test)     --out eq.jsonl               # one row per function: {"rva","cls","seeds","detail"}
2. Load them into the module's database (repeat --import-equiv for several runs):
     reverseme db mylib.dll --import-bytecmp rows.json --import-equiv eq.jsonl --import-emit out/emit
   --import-emit takes the tree directory (manifest.jsonl + compile.jsonl) or either file.
3. Read the ledger: view ledger_v, one row per function. status is the best state reached:
     byte-exact > byte-exact-except-relocs > equivalent (eq or ~class) > compiles >
     compile-fails > decompiled (emitted, no compile data) > not-emitted > unnamed-stub /
     stub (no emit row, body is a stub or thunk) > untracked
     reverseme sql mylib.dll "SELECT status, count(*) n, sum(size) bytes FROM ledger_v
         GROUP BY status ORDER BY n DESC"
4. Work lists:
     ... "SELECT tohex(rva), size, name FROM ledger_v WHERE status = 'compiles' AND gs = 0
          AND eha = 0 ORDER BY size LIMIT 20"        (the next ones to push towards equivalent)
     ... "SELECT equiv_class, count(*) FROM ledger_v WHERE equivalent = 'differs' GROUP BY 1"
     ... "SELECT lang, opt, count(*) FROM ledger_v WHERE byte_match IS NOT NULL GROUP BY 1, 2"
   Columns: rva size name name_source is_stub is_thunk is_import_thunk compiles equivalent
   equiv_class byte_match similarity semantic probe eha gs tls callee_regs tail ret_width lang
   opt region_tag status (`help sql` lists them). Imports survive a rebuild of the database.

Worked example (haloreach.dll, 33,550 functions; emit tree, bytecmp rows.json, an equivalence run on 500)
     reverseme db haloreach.dll --import-bytecmp rows.json --import-equiv eq.jsonl --import-emit emit
     reverseme sql haloreach.dll "SELECT status, count(*) n FROM ledger_v GROUP BY status
         ORDER BY n DESC"
       status                    n
       compiles                  28666
       byte-exact                 2242
       byte-exact-except-relocs   2217
       equivalent                  390
       not-emitted                  35
     reverseme sql haloreach.dll "SELECT verdict, class, count(*) FROM equiv GROUP BY 1, 2
         ORDER BY 3 DESC LIMIT 3"
       equivalent       eq                354
       equivalent-soft  ~ret-upper-undef   73
       uncheckable      uncheckable        28
Notes: byte-exact beats equivalent beats compiles, so an equivalence run on functions that
 are already byte-exact does not change their status. equiv verdicts: equivalent (eq),
 equivalent-soft (~class: differs only where the ABI leaves it undefined), uncheckable,
 not-run (nounit/nocompile/noload), differs.
See also: help db, help sql, help compare, docs/BYTECMP.md
)RM"});

    v.push_back({"sql-csv", "Compare an external names/progress CSV with our names and byte matches",
        "sql csv spreadsheet external names symbols progress compare diff join attach import bytecmp confidence",
R"RM(Goal: someone else's symbol list (a spreadsheet, another tool's export, a progress tracker)
against what this tool has: where both name a function and the names differ, best-first.

1. The CSV needs a header row. Columns named anything; here symbols.csv is
     rva,size,name,confidence
     0x74E30,343,thread_get_priority,0.95
   Hex values (0x...) become integers; rva(x) also accepts VAs (0x140074E30) and sub_<VA>.
2. Names that differ, by their confidence:
     reverseme sql mylib.dll --attach their=symbols.csv "
       SELECT t.rva, t.name AS theirs, f.name AS ours, f.name_by, t.confidence
       FROM their t JOIN functions f ON f.rva = rva(t.rva)
       WHERE f.name IS NOT NULL AND f.name <> t.name ORDER BY t.confidence DESC"
3. Theirs only (we have no name), and size disagreements (a different function boundary):
     ... "SELECT t.rva, t.name FROM their t JOIN functions f ON f.rva = rva(t.rva)
          WHERE f.name IS NULL"
     ... "SELECT t.rva, t.size, f.size FROM their t JOIN functions f ON f.rva = rva(t.rva)
          WHERE t.size <> f.size"
4. Byte matches. Library signature hits are always in table sig_matches; recompiled-code
   matches come from `reverseme bytecmp` (docs/BYTECMP.md): import its rows.json once,
     reverseme db mylib.dll --import-bytecmp out/mylib/rows.json
   then add `LEFT JOIN bytecmp b ON b.rva = f.rva` and select b.exact, b.sim (a name whose
   recompiled body is byte-identical is a strong claim), or
   `LEFT JOIN sig_matches m ON m.func = f.rva` and select m.name, m.lib.

Worked example (reach_tag_test.exe; tests/sql/symbols_rtt.csv, 8 rows, one given as a VA)
     reverseme sql reach_tag_test.exe --attach their=tests/sql/symbols_rtt.csv
         "SELECT t.rva, t.name AS theirs, f.name AS ours, t.confidence FROM their t
         JOIN functions f ON f.rva = rva(t.rva)
         WHERE f.name IS NOT NULL AND f.name <> t.name ORDER BY t.confidence DESC"
       [sql] attached their from tests/sql/symbols_rtt.csv: 8 row(s); rva (hex -> integer;
             text in rva_text), size (integer), name, confidence (real)
       rva       theirs                      ours                              confidence
       0x956B0   unit_euler_aiming_update    unit_euler_aiming_update_PROP            0.9
       0x15F7D0  tag_files_pin_layout_cache  tag_files_pin_layout_cache_PROP          0.7
       0xFE700   progress_create             progress_new_PROP                        0.6
       0x1C30E0  file_location_get_path      file_location_get_full_path_PROP         0.4
       0x4BA50   lambda_invoke               operator()                               0.2
       // 5 row(s)
   (the _PROP names are guesses: our side is the weaker claim on the first four)
Notes: the CSV is a TEMP table in memory; the database is never written. Tab-separated
files work too. Use --csv to get a spreadsheet back.
See also: help sql, help names, howto import-names, help database
)RM"});

    v.push_back({"sql-unnamed-strings", "Find unnamed small functions that reference a string",
        "sql unnamed small string reference assert file name candidates naming triage",
R"RM(Goal: cheap naming candidates: small functions with no name that load a telling string
(an assert file, a log message, a registration name).

1. Unnamed functions up to 48 bytes that reference a source-file path:
     reverseme sql mylib.dll "
       SELECT f.rva, f.size, s.text FROM functions f
       JOIN string_refs r ON r.func = f.rva JOIN strings s ON s.rva = r.string_rva
       WHERE f.name IS NULL AND f.size <= 48 AND s.text LIKE '%.cpp' ORDER BY f.size"
   Change the LIKE pattern for messages ('%failed%'), or drop it and GROUP BY f.rva to see
   every string per function: group_concat(s.text, ' | ').
2. Read one and name it:
     reverseme func mylib.dll 0x<rva>
     reverseme label mylib.dll 0x<rva> <name>
   The next `sql` sees the new name (the database rebuilds when the store changes).

Worked example (reach_tag_test.exe; substr(s.text, -36) keeps the end of the path)
     reverseme sql reach_tag_test.exe "SELECT f.rva, f.size, substr(s.text, -36) AS file
         FROM functions f JOIN string_refs r ON r.func = f.rva JOIN strings s
         ON s.rva = r.string_rva WHERE f.name IS NULL AND f.size <= 48
         AND s.text LIKE '%.cpp' ORDER BY f.size LIMIT 4"
       rva       size  file
       0x227D10    18  rce\omaha\cache\pc_texture_cache.cpp
       0x23EA40    18  ha\cseries\runtime_state_windows.cpp
       0xABF7C0    21  ha\interface\user_interface_jpeg.cpp
       0xABF7E0    21  ha\interface\user_interface_jpeg.cpp
See also: help sql, howto find-by-string, howto rename-and-tag
)RM"});

    v.push_back({"sql-vtable-callers", "Who calls this function through a vtable",
        "sql virtual call vtable slot vcall this-typed indirect callers method dispatch",
R"RM(Goal: a method has no direct callers; find the vtables that hold it and the virtual call
sites that can dispatch to it.

1. The vtables and slots that hold it:
     reverseme sql mylib.dll "
       SELECT v.class, s.slot, tohex(8 * s.slot) AS byte_off, s.vtable
       FROM vtable_slots s JOIN vtables v ON v.rva = s.vtable
       WHERE s.func = (SELECT rva FROM functions WHERE name = 'c_widget::draw')"
2. The call sites that may reach it: kind vcall (the vtable is known at the site) or
   this_typed (`this` is a C* in a method of C, so slot N of C or a derived class):
     reverseme sql mylib.dll "
       SELECT caller_name, kind, site FROM callers_v
       WHERE func_name = 'c_widget::draw' AND kind IN ('vcall', 'this_typed')"
3. Virtual calls through that slot offset whose object type is unknown are not edges;
   `vcalls mylib.dll <slot offset>` lists those sites.
4. No RTTI (the table `vtables` is nearly empty): the handlers live in plain tables of
   function pointers, and `xrefs` has them as edges without a calling function: kind
   data_ptr (an 8-byte pointer to the function stored in data: src_rva = the cell, aux =
   the pointer run's first cell, slot = index in that run) and fnptr_table (a table the
   index recognised). The table and slot that hold a handler, and the sites that read the
   table (a data_read of its first cell) are then the callers:
     reverseme sql mylib.dll "
       SELECT kind, tohex(src_rva) AS cell, tohex(aux) AS tbl, slot FROM xrefs
       WHERE dst = rva('sub_180466C14') AND kind IN ('data_ptr', 'fnptr_table')"
     reverseme sql mylib.dll "
       SELECT DISTINCT f.display, x.src_rva AS site FROM xrefs x
       LEFT JOIN functions f ON f.rva = x.src_func
       WHERE x.dst = 0xA50248 AND x.kind IN ('data_read', 'addr_taken')"
   (the second one reads the table's own address 0xA50248; replace it with the aux value of
   the first.) `table mylib.dll <aux>` decodes the whole table, `callers`/`xref` print the
   data_ptr edges too.

Worked example (reach_tag_test.exe: c_assert_handler_instance::halt_execution, 0x1225890)
     step 1:
       class                      slot  byte_off  vtable
       c_assert_handler_instance     4  0x20      0x1AD0680
     step 2:
       caller_name                                             kind        site
       c_assert_handler_instance::handle_assert                this_typed  0x122573C
       c_assert_handler_instance::handle_slim_assert_constant  this_typed  0x12258E9
   The same three edges `callers reach_tag_test.exe 0x1225890` lists under "indirect".
See also: help sql, help callers, help vcalls, howto virtual-call
)RM"});

    v.push_back({"sql-no-callers", "List functions nothing calls or references",
        "sql dead code no callers orphan unreferenced entry point callback unused",
R"RM(Goal: entry points, callbacks and dead code: functions with no incoming edge of any kind.

1. The view no_callers_v holds functions with no call/tail/jump, vtable slot, fn-ptr
   table, data pointer, address-taken or virtual-call reference that are not exported:
     reverseme sql mylib.dll "SELECT display, size FROM no_callers_v ORDER BY size DESC
         LIMIT 20"
2. Named ones only, or the unnamed share:
     reverseme sql mylib.dll "SELECT count(*), sum(name IS NULL) FROM no_callers_v"
3. Before calling one dead, check `xref mylib.dll <fn> --all` and `reach`: a pointer
   computed at run time (an index into a table, a pointer read from the heap) is no edge.

Worked example (reach_tag_test.exe, 102,251 functions)
     reverseme sql reach_tag_test.exe "SELECT display, size FROM no_callers_v
         ORDER BY size DESC LIMIT 3"
       display                                                       size
       sub_1406B3360                                                 9603
       c_model_animation_graph::animation_convert_uncompressed_data  8026
       sub_1406F7710                                                 5323
     reverseme sql reach_tag_test.exe "SELECT count(*), sum(name IS NULL)
         FROM no_callers_v"
       count(*)  sum(name IS NULL)
          29509              29287
See also: help sql, help callers, help reach
)RM"});
}

} // namespace rmhelp
