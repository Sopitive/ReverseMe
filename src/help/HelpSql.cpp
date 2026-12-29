// HelpSql.cpp -- help entries for the SQL layer (category: query): the db and sql verbs, the
// `database` topic (the whole schema, from sql/Schema.h) and the sql-* recipes.
#include "help/HelpData.h"
#include "sql/Schema.h"
#include "sql/WinappSchema.h"
#include "sql/HermesSchema.h"

namespace rmhelp {

// `help sql` carries the full schema; built once from sql/Schema.h (no file is read).
static const std::string& SqlOutputText() {
    static const std::string s =
        "Default: an aligned table per statement; at most 200 rows unless --limit says otherwise.\n"
        "After each statement stderr gets `// N row(s) in 0.12 s` (`// N row(s), first 200 shown\n"
        "(--limit N, --limit 0 for all) in 0.12 s` when cut), so stdout stays the data. Address columns (rva,\n"
        "va, dst, func, caller, site, *_rva, ...) print as 0x hex; NULL prints as an empty cell.\n"
        "--csv: header + rows per statement (blank line between). --json: an array of row objects,\n"
        "or an array of such arrays for several statements; addresses are \"0x..\" strings.\n"
        "stderr: [db] lines when the database is (re)built, [sql] lines for --attach.\n"
        "Exit: 0 ok, 1 SQL error, 2 module not found / bad usage, 3 the database could not be\n"
        "built or opened, 4 an --attach file could not be loaded.\n"
        "\n"
        "THE SCHEMA (tables in build order; `.schema <table>` prints one table's DDL + notes)\n\n"
        + rmsql::SchemaDoc();
    return s;
}

void AddVerbsSql(std::vector<VerbDoc>& v) {
    v.push_back({"db", "", "query",
        "build (or refresh) the module's SQLite database for `sql`",
        "reverseme db <module> [--out file.sqlite] [--force] [--types | --no-types]\n"
        "reverseme db <module> --import-bytecmp rows.json | --import-semantic gate.txt\n"
        "reverseme db <module> --import-equiv equiv.jsonl [...] --import-emit <emit-tree> [...]\n"
        "reverseme db <module> --insns | --immediates | --sdk <name>|auto | --rpc\n"
        "reverseme db <module> --map <file.map>\n"
        "reverseme db <module> --fieldio <typed-tree> [--fieldio-for <struct>]\n"
        "reverseme db --winapp <windows-dir> [--out F] [--only inventory,services,com,winmd,appx] [--scan DIR]...\n"
        "reverseme db --hermes <bundle> | --win <windows-dir> [--out F]\n",
        "<module>   the binary's file name (see `reverseme help modules`)\n",
        "--out FILE, -o FILE  write/use this database file (default <cache>/<sha16>.sqlite,\n"
        "                     next to the index; `sql --db FILE` queries it)\n"
        "--force              rebuild even when the database is current\n"
        "--types              include the inferred type DB even when its facts are not cached\n"
        "                     (extracts them: minutes on a large binary, cached afterwards)\n"
        "--no-types           leave the inferred type DB out (user types are always in)\n"
        "--import-bytecmp F   load the rows.json `reverseme bytecmp` writes as table bytecmp\n"
        "--import-semantic F  load `compare ... --semantic [--verbose]` output as table semantic\n"
        "--import-equiv F    load an equivalence test's jsonl ({rva, cls, seeds, detail} per function;\n"
        "                     docs/SQL.md) as table equiv (repeatable; a\n"
        "                     later file's row for the same rva wins)\n"
        "--import-emit P      load an emit tree's manifest.jsonl + compile.jsonl (P = the tree\n"
        "                     directory, or one of the two files) as table emit (repeatable)\n"
        "--insns              also build tables insns + immediates: every instruction (capstone) with\n"
        "                     its operand kinds, registers, immediate and displacement (large;\n"
        "                     haloreach.dll: 2.35M rows, +158 MB, 6 s). Survives rebuilds\n"
        "--immediates         only the (small) table immediates: mnemonic, imm, width\n"
        "--fieldio DIR        table field_access from a `decompile-all <m> --types --out DIR` tree:\n"
        "                     every `p->member` of the typed C (struct, offset, size, r/w/rw/addr)\n"
        "--fieldio-for S      with --fieldio: keep the accesses of struct S only\n"
        "--sdk NAME[,NAME]|auto  tables sdk_members, sdk_classes, sdk_fields, sdk_edges from `reverseme sdk`; `auto` attributes every function to at\n"
        "                        most one library (SDKs, C runtime, C++ library, unknown libraries) and the view game_code_v is what is left\n"
        "                     for the named SDK(s), or every built-in profile with 3+ strong seeds (auto)\n"
        "--rpc                tables rpc_interfaces, rpc_procs, rpc_params, rpc_calls: the RPC / COM-RPC interfaces of the module with their\n"
        "                     decoded procedure signatures and client call sites (`reverseme rpc`, docs/RPC.md)\n"
        "--map FILE           table map_symbols (rva, name, demangled, flags, obj, lib, size, section) from an MSVC link map: which object file or\n"
        "                     library each symbol came from. Filled automatically after `names <m> import-map ... --apply` (docs/XEX.md)\n"
        "--hermes BUNDLE      NOT a module: build the standalone Hermes bundle database (hermes_strings, hermes_funcs,\n"
        "                     hermes_xrefs, hermes_modules, hermes_deps, hermes_urls; `help hermes-tables`; docs/HERMES.md);\n"
        "                     --win DIR instead of a path finds the Xbox app's bundle; query it with `sql --hermes BUNDLE`\n"
        "--winapp DIR         NOT a module: build the standalone Windows app-stack database of the Windows\n"
        "                     installation DIR (tables wa_files, wa_services, wa_com_*, wa_winrt_*, wa_activation,\n"
        "                     wa_packages...; `help winapp-tables`; docs/WINAPP.md). Takes --only LIST (which parts),\n"
        "                     --scan DIR (more PE folders, recursive), --hive/--software FILE, --out F, --jobs N;\n"
        "                     query it with `sql --winapp DIR`\n"
        "--jobs N, -j N       threads for the per-site scan (default: cores - 2)\n"
        "--json               print the meta table as JSON instead of the summary\n"
        "--quiet, -q          no [db] progress lines\n",
        "Generates a read-only query layer from what the other verbs already compute: the funcs\n"
        "list, the analysis index's call graph (direct + indirect edges), every call / data\n"
        "reference site, strings, imports and their call sites, exports, RTTI classes and\n"
        "vtables, names and annotation records, the type DB and the user types, and library\n"
        "signature matches. Values agree with funcs, callers, strings, imports, names, classes,\n"
        "types and `sigs match`.\n"
        "\n"
        "The database is keyed by the build's sha256 and records its inputs in table meta (the\n"
        "index, the names store and project file, the user types, the signature sets, the type\n"
        "facts cache, the schema and tool versions). `sql` rebuilds it automatically when any of\n"
        "them changed, so running `db` first is optional. Imported tables (bytecmp, semantic,\n"
        "equiv, emit, insns, immediates, field_access, sdk_*) are carried over by a rebuild. `--import-emit`\n"
        "also fills functions.probe, frame, eha, gs, callee_regs, tail, ret_width, lang, opt,\n"
        "region_tag, helpers, ret_void and ret_narrowed (NULL without an emit tree).\n"
        "\n"
        "Rebuild ledger: after the imports, `SELECT * FROM ledger_v` is one row per function\n"
        "with its best status (byte-exact, byte-exact-except-relocs, equivalent, compiles, ...),\n"
        "the bytecmp / equiv / semantic results and the emit manifest's flags; see `howto\n"
        "track-rebuild`. The PE resource tree and Rich header are tables `resources` and\n"
        "`rich_header` (always present; `help resources`).\n"
        "Inferred types are included when the type facts are cached (after one `types <m>\n"
        "stats`); otherwise only user types are in `types` (see --types).\n"
        "Cost: reach_tag_test.exe (102k functions) ~4 s and 95 MB without inferred types, ~6 s\n"
        "and 146 MB with them; haloreach.dll ~1 s and 25 MB (~2.5 s, 44 MB with types).\n"
        "Exit: 0 ok, 2 module not found / bad usage, 3 build failed, 4 import failed.\n",
        "stderr: `[db] <s>s  <step>` progress while building. stdout: the database path, whether\n"
        "it was built now or was up to date, its size, and the row count of every table.\n",
        "reverseme db mylib.dll\n"
        "reverseme db reach_tag_test.exe --import-bytecmp out/rtt/rows.json\n"
        "    (example on reach_tag_test.exe) adds table bytecmp; `sql ... \"SELECT avg(sim)\n"
        "    FROM bytecmp\"` then reads it\n"
        "reverseme db mylib.dll --import-bytecmp rows.json --import-equiv eq.jsonl --import-emit out/emit\n"
        "    then: reverseme sql mylib.dll \"SELECT status, count(*) FROM ledger_v GROUP BY status\"\n"
        "    (example on haloreach.dll: compiles 28666; byte-exact 2242; byte-exact-except-relocs\n"
        "    2217; equivalent 390; not-emitted 35)\n"
        "reverseme db mylib.dll --out /tmp/mylib.sqlite --force\n",
        "sql index types resources topic:database howto:sql-csv howto:track-rebuild",
        "all"});

    v.push_back({"sql", "", "query",
        "run SQL over the whole analysis of a module (read-only SQLite)",
        "reverseme sql <module> \"<query>\" [\"<query>\"...] [--json | --csv] [--limit N]\n"
        "reverseme sql <module> --attach NAME=FILE.csv \"<query>\"\n"
        "reverseme sql <module> -f queries.sql | - (read the query from stdin)\n"
        "reverseme sql --winapp <windows-dir> \"<query>\"...           (the Windows app-stack database of `db --winapp`)\n"
        "reverseme sql --hermes <bundle> | --win <windows-dir> \"<query>\"...   (the Hermes bundle database of `db --hermes`)\n",
        "<module>   the binary's file name\n"
        "<query>    one or more SQL statements separated by `;`, and/or dot commands on lines\n"
        "           of their own: .tables (tables + row counts), .schema [table], .help\n",
        "--json               rows as JSON objects (addresses as \"0x..\" strings)\n"
        "--csv                CSV with a header row\n"
        "--format F           table (default), csv or json: the same as no flag, --csv, --json\n"
        "--limit N            rows printed per statement (default 200 for the table, all for\n"
        "                     --json/--csv; 0 = all); alias --max\n"
        "--raw                print address columns as plain integers, not 0x hex\n"
        "--attach NAME=FILE   load a CSV (or tab-separated) file as TEMP table NAME: header row\n"
        "                     = column names; a column whose values are all 0x-hex becomes an\n"
        "                     INTEGER column (the text stays in <col>_text), all-decimal ->\n"
        "                     INTEGER, numeric -> REAL. Repeatable\n"
        "-f FILE, --file FILE read the query text from FILE\n"
        "--hermes BUNDLE      no module: query the Hermes bundle database of BUNDLE (built on first use by `db --hermes`;\n"
        "                     tables hermes_*, see docs/HERMES.md); --win DIR instead finds the Xbox app's bundle\n"
        "--winapp DIR         no module: query the Windows app-stack database of installation DIR (built on first\n"
        "                     use by `db --winapp DIR`; tables wa_*, see docs/WINAPP.md)\n"
        "--db FILE            query this database (a `db --out` file) instead of the default\n"
        "--code-db FILE       attach this code index instead of the default (<cache>/code.sqlite);\n"
        "                     --no-code attaches none (see `help code`)\n"
        "--quiet, -q          no [db]/[sql] lines on stderr\n",
        "Answers cross-cutting questions in one query instead of a chain of verbs. The database\n"
        "is the one `db` builds; it is built or refreshed first when missing or stale (any input\n"
        "changed: names, user types, index, signature sets, type facts). It is opened READ-ONLY:\n"
        "statements that would write it fail, and ATTACH / VACUUM INTO are refused. TEMP tables\n"
        "(for --attach and your own scratch tables) live in memory.\n"
        "\n"
        "Functions available in every query: tohex(x) -> '0x1A2B'; fromhex('0x1a2b') -> 6699;\n"
        "rva(x) -> the RVA of an RVA, a VA, a '0x..' string or a sub_<VA> name (so a CSV of\n"
        "VAs joins with rva(t.va) = f.rva). Plus SQLite's own: printf, like, glob, json_*, math.\n"
        "All addresses are INTEGER RVAs: write them as 0x1A2B in a query (SQLite reads hex\n"
        "literals). A small model can be given `reverseme help sql` as the schema.\n"
        "\n"
        "Source and decompiled text: when a code index exists (`reverseme code index`), it is attached read-only as\n"
        "schema `code`; temp views code_files, code_lines, code_symbols, code_refs and fn_text (this module's\n"
        "decompiled functions: id, rva, name, text) are ready, and the FTS tables are code.code_fts and\n"
        "code.fn_fts (howto code-search-together). Table answers / view answers_v hold what `ask` got from the classifier.\n",
        "", // output: SqlOutputText() below
        "reverseme sql mylib.dll \"SELECT display, size FROM unnamed_v ORDER BY size DESC LIMIT 10\"\n"
        "reverseme sql reach_tag_test.exe \"SELECT caller_name, kind FROM callers_v WHERE\n"
        "    func_name = 'c_assert_handler_instance::halt_execution'\"\n"
        "    (example on reach_tag_test.exe) the two this-typed virtual call sites that may reach\n"
        "    it, the same edges `callers` lists as indirect\n"
        "reverseme sql mylib.dll --attach their=symbols.csv \"SELECT t.rva, t.name, f.name FROM\n"
        "    their t JOIN functions f ON f.rva = rva(t.rva) WHERE t.name <> f.name\"\n"
        "reverseme sql mylib.dll \".tables\" \".schema xrefs\"\n",
        "db funcs callers xref strings names types topic:database howto:sql-csv howto:sql-vtable-callers",
        "all"});
    v.back().output = SqlOutputText().c_str();
}

void AddTopicsSql(std::vector<Topic>& v) {
    static const std::string body =
        "`reverseme db <module>` turns the analysis of one binary into a SQLite database and\n"
        "`reverseme sql <module> \"<query>\"` queries it (read-only); see `help db`, `help sql`.\n"
        "Every table is generated from the structures the verbs print from, so a row agrees with\n"
        "funcs / callers / strings / imports / names / classes / types / sigs match.\n"
        "\n"
        "Addresses are INTEGER RVAs everywhere (va = image base + rva): join on them directly,\n"
        "write them as 0x1A2B, print with tohex(). Names: functions.name is the name in effect\n"
        "(NULL = unnamed), functions.display what `funcs` prints. The call graph is table xrefs\n"
        "(kind call/tail/... ; see below) and the views callers_v / callees_v.\n"
        "\n"
        + rmsql::SchemaDoc()
        + "Recipes: howto sql-csv, howto sql-unnamed-strings, howto sql-vtable-callers,\n"
        "howto sql-no-callers, howto track-rebuild.\n";
    v.push_back({"database", "The SQL database: tables, views and how to query them", body.c_str()});
    static const std::string wbody =
        "`reverseme db --winapp <windows-dir>` builds a separate database about a Windows installation (an offline, mounted\n"
        "volume): its PE files, services, COM registrations, WinRT metadata and activation, and the installed packages.\n"
        "`reverseme sql --winapp <windows-dir> \"<query>\"` queries it (read-only; built on first use). The per-module\n"
        "databases are unchanged. Schema version " + std::to_string(rmsql::kSchemaVersion) + ". Tables (docs/WINAPP.md):\n\n" + rmsql::WinappSchemaDoc();
    v.push_back({"winapp-tables", "The Windows app-stack database (db --winapp): tables and joins", wbody.c_str()});
    static const std::string hbody =
        "`reverseme db --hermes <bundle>` builds a separate database about a Hermes bytecode bundle (the Xbox app's\n"
        "Bundle/index.bundle, or any React Native Hermes bundle): strings, functions, string-to-function references, Metro\n"
        "modules and their dependencies, and the endpoint inventory. `reverseme sql --hermes <bundle> \"<query>\"` queries it\n"
        "(read-only; built on first use; `--win DIR` finds the Xbox app's bundle). The per-module databases are unchanged.\n"
        "Tables (docs/HERMES.md):\n\n" + rmsql::HermesSchemaDoc();
    v.push_back({"hermes-tables", "The Hermes bundle database (db --hermes): tables and joins", hbody.c_str()});
}

} // namespace rmhelp
