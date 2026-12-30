#pragma once
// sql/Schema.h -- the SQL schema of `reverseme db` (docs/SQL.md). ONE place: Build.h creates
// the tables from kTables[].ddl, `help sql` / `help database` print kTables[].doc and
// .example, and kSchemaVersion is part of every database's staleness check (meta table).
// Plain data, no I/O: the help files include it too (help opens no file).
//
// Conventions: addresses are INTEGER RVAs (va = image base + rva), so joins are exact and
// the `sql` verb prints them as 0x hex. Text columns that have no value are NULL, not "".
#include <cctype>
#include <cstring>
#include <string>

namespace rmsql {

// Bump when a table, column, index or view changes meaning: every existing database is then
// rebuilt on its next open.
static const int kSchemaVersion = 16;   // 16: bytecmp.regs_only + behave* columns (behavecmp verdicts), ledger_v behave / status tiers;  4: table answers + view answers_v (`ask`); 5: table inline_sites (`inlines`); 6: templates, template_instances (`templates`); 7: optional sdk_* tables (`sdk`); 8: table vcall_sites (`devirt`); 9: the standalone wa_* database of `db --winapp` (WinappSchema.h; module databases unchanged); 10: optional rpc_* tables (`rpc`, db --rpc); 11: optional etw_* tables (`db --etw`) and drv_* tables (`db --driver`); 13: tables class_defs + class_members and view class_methods_v (the class association layer: `class`, `classes --members`); 14: optional table map_symbols (link-map object/library attribution: `names import-map`, `db --map`); 12: wa_rpc_nodes / wa_rpc_edges + view wa_rpc_topology in the winapp database (`db --winapp --rpc`), rpc_procs.name_src, rpc_calls.label / label_src; 15: optional table sdk_versions (per-library version identification: `sdk detect|members|auto --version`, docs/SDK.md "version detection")

struct TableDoc {
    const char* name;
    const char* ddl;       // CREATE TABLE / CREATE VIEW (views reference tables above them)
    const char* doc;       // column notes, "<col>  text" lines, <= 92 columns
    const char* example;   // one query (a single line)
    bool optional;         // only present after `db --import-...`
};

static const TableDoc kTables[] = {
{ "meta",
  "CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT)",
  "key, value   module, path, sha256, image_base, index_version, tool_version,\n"
  "             schema_version, built_utc, build_seconds, fp_* (the inputs the staleness\n"
  "             check compares)\n",
  "SELECT key, value FROM meta WHERE key NOT LIKE 'fp_%';", false },
{ "sections",
  "CREATE TABLE sections(name TEXT, rva INTEGER, va INTEGER, vsize INTEGER, raw_size INTEGER, "
  "characteristics INTEGER, exec INTEGER, write INTEGER)",
  "name         .text, .rdata, ... (as in `sections`)\n"
  "exec, write  1/0 from the section characteristics\n",
  "SELECT name, rva, vsize, exec FROM sections;", false },
{ "functions",
  "CREATE TABLE functions(rva INTEGER PRIMARY KEY, va INTEGER, size INTEGER, end INTEGER, name TEXT, "
  "display TEXT, name_source TEXT, name_by TEXT, confidence TEXT, is_guess INTEGER, is_thunk INTEGER, "
  "is_stub INTEGER, is_import_thunk INTEGER, section TEXT, n_insns INTEGER, n_blocks INTEGER, "
  "in_index INTEGER, probe INTEGER, frame INTEGER, eha INTEGER, gs INTEGER, callee_regs TEXT, tail TEXT, "
  "ret_width INTEGER, lang TEXT, opt TEXT, region_tag TEXT, helpers INTEGER, ret_void INTEGER, ret_narrowed TEXT)",
  "rva, size    exactly the `funcs` list (.pdata + discovered + named code); end = rva + size\n"
  "name         the name in effect (project > store > export), NULL when unnamed\n"
  "display      what `funcs` prints: name (a guess carries `?`) or sub_<VA>\n"
  "name_source  project | store | export;  name_by = the store's `by` (label, sig:<set>, ...)\n"
  "confidence   high | med | low | NULL;  is_guess = low confidence or a _PROP name\n"
  "is_thunk     a single `jmp imm`;  is_stub = body is `ret` or returns a constant\n"
  "is_import_thunk  a single `jmp [iat]`\n"
  "n_insns      instructions in the indexed range; n_blocks = basic-block leaders in it\n"
  "in_index     1 when the analysis index has this range (traits, xrefs from it)\n"
  "probe .. ret_narrowed   NULL until `db --import-emit DIR` ran, then the emit manifest's facts\n"
  "             (docs/EMIT.md): probe = stack probe N, frame, eha, gs (cookie), callee_regs, tail\n"
  "             (direct | indirect), ret_width, lang, opt (region flags), region_tag, helpers (count\n"
  "             of file-local helper candidates), ret_void / ret_narrowed (a deliberate prototype\n"
  "             change: no caller reads the result / every caller reads eax at most)\n",
  "SELECT display, size FROM functions WHERE name IS NULL ORDER BY size DESC LIMIT 20;", false },
{ "names",
  "CREATE TABLE names(rva INTEGER PRIMARY KEY, name TEXT, display TEXT, source TEXT, by TEXT, "
  "confidence TEXT, is_guess INTEGER, is_function INTEGER, section TEXT)",
  "every name in effect (functions AND data), as `names <m> list` resolves them\n"
  "source       project | store | export;  by = the store's writer\n",
  "SELECT by, count(*) FROM names GROUP BY by ORDER BY 2 DESC;", false },
{ "annotations",
  "CREATE TABLE annotations(rva INTEGER PRIMARY KEY, name TEXT, tags TEXT, note TEXT, "
  "confidence TEXT, evidence TEXT, by TEXT, ts TEXT)",
  "the annotation store's records for this build (last write wins), as `show` prints them\n"
  "tags         space-separated\n",
  "SELECT rva, name, tags FROM annotations WHERE tags LIKE '%verified%';", false },
{ "exports",
  "CREATE TABLE exports(rva INTEGER, ordinal INTEGER, name TEXT, forwarder TEXT)",
  "the PE export directory, as `exports` prints it\n",
  "SELECT ordinal, name, rva FROM exports ORDER BY ordinal;", false },
{ "resources",
  "CREATE TABLE resources(type TEXT, name TEXT, lang INTEGER, rva INTEGER, size INTEGER, codepage INTEGER)",
  "the PE resource directory, one row per leaf, as `resources <m> list` prints it\n"
  "type         VERSION | MANIFEST | ICON | STRING | RCDATA ... (a named type keeps its name,\n"
  "             an unknown id is #<n>);  name = the id as text or the resource's own name\n"
  "lang         the language id (1033 = 0x0409);  rva/size = the data;  codepage as stored\n",
  "SELECT type, count(*), sum(size) FROM resources GROUP BY type;", false },
{ "rich_header",
  "CREATE TABLE rich_header(prodid INTEGER, build INTEGER, count INTEGER, product TEXT, toolset TEXT)",
  "the PE Rich header (what built each object file: tool id, compiler build, object count), as\n"
  "`resources <m> rich` prints it. Empty when the linker wrote none.\n"
  "product      Utc C | Utc C++ | Utc LTCG C++ | Linker | Masm ... (NULL: id not in the table)\n"
  "toolset      a hint from the build number (27050 = VS2017 15.9, 14.16)\n",
  "SELECT product, build, sum(count) FROM rich_header GROUP BY prodid, build ORDER BY 3 DESC;", false },
{ "xrefs",
  "CREATE TABLE xrefs(src_func INTEGER, src_rva INTEGER, dst INTEGER, kind TEXT, aux INTEGER, slot INTEGER)",
  "one row per reference; src_func = the indexed function holding the site (NULL: data)\n"
  "src_rva      the instruction (for vtable_slot: the slot cell); dst = target rva\n"
  "kind         call | tail | jump        direct `call imm`, `jmp imm` leaving the function,\n"
  "                                       `jcc` leaving it (call + tail = `callers --direct`)\n"
  "             data_read | data_write    a RIP-relative operand on data (not IAT slots)\n"
  "             addr_taken                lea of data, or a function's address taken (index)\n"
  "             vcall | this_typed        virtual call: exact vtable / this-typed candidate\n"
  "             fnptr_table | vtable_slot fn-ptr table entry; RTTI vtable slot (no src_func)\n"
  "             data_ptr                  an 8-byte pointer to the function stored in data\n"
  "                                       outside RTTI vtables (no src_func; src_rva = cell;\n"
  "                                       aux = the pointer run's first cell, slot = index)\n"
  "aux, slot    vtable / table rva and slot index for the indirect kinds\n",
  "SELECT kind, count(*) FROM xrefs GROUP BY kind ORDER BY 2 DESC;", false },
{ "strings",
  "CREATE TABLE strings(rva INTEGER, va INTEGER, text TEXT, encoding TEXT, length INTEGER, section TEXT)",
  "every literal `strings <m>` lists (min 4 chars, ascii + utf16, readable non-code sections)\n"
  "encoding     ascii | utf16\n",
  "SELECT rva, text FROM strings WHERE text LIKE '%assert%' LIMIT 20;", false },
{ "string_refs",
  "CREATE TABLE string_refs(func INTEGER, rva INTEGER, string_rva INTEGER, offset INTEGER)",
  "code that references a string (RIP-relative lea/mov); func NULL = no function\n"
  "offset       0 = the start of the string; N > 0 = a `lea` into its middle (string_rva is\n"
  "             still the string's start, the address referenced is string_rva + offset)\n",
  "SELECT s.text, count(*) n FROM string_refs r JOIN strings s ON s.rva = r.string_rva "
  "GROUP BY s.rva ORDER BY n DESC LIMIT 10;", false },
{ "imports",
  "CREATE TABLE imports(dll TEXT, name TEXT, ordinal INTEGER, iat_rva INTEGER PRIMARY KEY, iat_va INTEGER)",
  "the import table, as `imports` prints it; name NULL = imported by ordinal\n",
  "SELECT dll, count(*) FROM imports GROUP BY dll;", false },
{ "import_refs",
  "CREATE TABLE import_refs(func INTEGER, rva INTEGER, iat_rva INTEGER, import TEXT, kind TEXT)",
  "every `call [iat]` / `jmp [iat]` (the sites `imports --sites` counts)\n"
  "import       dll!name (dll!#ordinal);  kind = call | jmp;  func = the containing function\n",
  "SELECT import, count(*) FROM import_refs GROUP BY import ORDER BY 2 DESC LIMIT 10;", false },
{ "globals",
  "CREATE TABLE globals(rva INTEGER PRIMARY KEY, va INTEGER, name TEXT, section TEXT, size INTEGER, "
  "ctype TEXT, type_origin TEXT, is_string INTEGER)",
  "data addresses: every non-code target code reads/writes/leas, every named data address,\n"
  "every typed global. name NULL = unnamed; ctype/size from user types (type_origin user)\n"
  "or the type DB (inferred); is_string = a strings row starts here\n",
  "SELECT g.rva, g.name, count(*) w FROM globals g JOIN xrefs x ON x.dst = g.rva "
  "AND x.kind = 'data_write' GROUP BY g.rva ORDER BY w DESC LIMIT 10;", false },
{ "vtables",
  "CREATE TABLE vtables(rva INTEGER PRIMARY KEY, class TEXT, n_slots INTEGER, offset INTEGER, col INTEGER)",
  "RTTI vtables (as `classes` / `class` print them); offset = subobject offset, col = COL rva\n",
  "SELECT class, rva, n_slots FROM vtables ORDER BY n_slots DESC LIMIT 10;", false },
{ "vtable_slots",
  "CREATE TABLE vtable_slots(vtable INTEGER, slot INTEGER, func INTEGER)",
  "slot i (0-based; byte offset 8*i) of each vtable holds func\n",
  "SELECT v.class, s.slot FROM vtable_slots s JOIN vtables v ON v.rva = s.vtable "
  "WHERE s.func = 0x1234;", false },
{ "classes",
  "CREATE TABLE classes(name TEXT PRIMARY KEY, kind TEXT, decorated TEXT, n_vtables INTEGER, "
  "n_bases INTEGER, n_derived INTEGER)",
  "RTTI classes (`classes`); kind = class | struct\n",
  "SELECT name, n_derived FROM classes ORDER BY n_derived DESC LIMIT 10;", false },
{ "class_bases",
  "CREATE TABLE class_bases(class TEXT, base TEXT, direct INTEGER, offset INTEGER, virtual INTEGER)",
  "every ancestor of each class (BCD order); offset = mdisp; virtual = a virtual base\n",
  "SELECT class FROM class_bases WHERE base = 'c_game_engine' AND direct = 1;", false },
{ "class_defs",
  "CREATE TABLE class_defs(name TEXT PRIMARY KEY, kind TEXT, bases TEXT, vtables TEXT, size INTEGER, source TEXT, confidence TEXT, user INTEGER, "
  "n_members INTEGER, n_virtual INTEGER, n_ctors INTEGER, n_dtors INTEGER, note TEXT)",
  "the class association layer's classes (`classes --members`): RTTI classes, classes found by their constructors, classes named\n"
  "`Class::method`, and the ones you defined, merged (docs/CLASSES.md). Unlike `classes` (RTTI only) this includes classes without RTTI\n"
  "bases        direct bases, comma separated;  vtables = vtable rvas, comma separated (primary first)\n"
  "source       rtti | ctor-scan | name | prefix | user | import;  user = 1 when a record of yours decided the entry\n"
  "size         sizeof the class when known (0 otherwise);  n_* = counts of members (virtual, constructors, destructors)\n",
  "SELECT name, source, n_members FROM class_defs WHERE source <> 'rtti' ORDER BY n_members DESC LIMIT 10;", false },
{ "class_members",
  "CREATE TABLE class_members(func INTEGER, class TEXT, role TEXT, slot INTEGER, vtable INTEGER, source TEXT, confidence TEXT, by TEXT, user INTEGER, "
  "shadowed INTEGER, evidence TEXT)",
  "which function belongs to which class, in what role (docs/CLASSES.md); every source in one table. A function can have several rows\n"
  "(shared code, a guess you overrode): the first by (user, confidence) is the one `func` shows, shadowed = 1 marks the others\n"
  "role         ctor | dtor | deleting-dtor | method | virtual | static | operator | thunk;  slot = virtual slot (else -1)\n"
  "source       rtti | vtable | ctor-scan | call | name | prefix | user | import;  by = user | infer | import;  user = 1 for your records\n"
  "evidence     why (\"stores vtable 0x... at [this+0]\", \"called with this by 3 member(s)\")\n",
  "SELECT class, role, count(*) FROM class_members WHERE shadowed = 0 GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 10;", false },
{ "types",
  "CREATE TABLE types(name TEXT PRIMARY KEY, size INTEGER, origin TEXT, seed TEXT, n_fields INTEGER, "
  "size_exact INTEGER, n_funcs INTEGER)",
  "struct types (`types <m> list`). origin = user (types import) | rtti | tagdefs | inferred\n"
  "             (rtti/tagdefs/inferred come from the type DB: present when its facts are\n"
  "             cached, i.e. after one `types <m> stats`, or with `db --types`)\n"
  "seed         the RTTI class / tag struct a type was anchored to; n_funcs = fns using it\n",
  "SELECT origin, count(*) FROM types GROUP BY origin;", false },
{ "fields",
  "CREATE TABLE fields(type TEXT, offset INTEGER, size INTEGER, name TEXT, ctype TEXT, count INTEGER, "
  "flags TEXT)",
  "members of each type (user types: as written, anonymous aggregates flattened);\n"
  "size = one element, count = array elements; flags: conflict seed array base\n",
  "SELECT offset, name, ctype FROM fields WHERE type = 's_tls' ORDER BY offset;", false },
{ "func_types",
  "CREATE TABLE func_types(func INTEGER PRIMARY KEY, prototype TEXT, ret TEXT, n_params INTEGER, "
  "origin TEXT)",
  "a prototype per function: the type DB's signature with user-applied args/returns on top\n"
  "origin       user (anything applied) | inferred\n",
  "SELECT prototype FROM func_types WHERE origin = 'user';", false },
{ "params",
  "CREATE TABLE params(func INTEGER, idx INTEGER, ctype TEXT, origin TEXT)",
  "one row per parameter of func_types; idx 0-based (a1 = 0)\n",
  "SELECT func FROM params WHERE ctype LIKE '%s_player%' AND idx = 0;", false },
{ "user_applied",
  "CREATE TABLE user_applied(kind TEXT, func INTEGER, which TEXT, ctype TEXT)",
  "what `types <m> apply|set-*` stored: kind = arg | ret | global | local | tls\n"
  "func         the function (global/tls: the global's rva); which = a1 / v3 / ''\n",
  "SELECT kind, count(*) FROM user_applied GROUP BY kind;", false },
{ "sig_matches",
  "CREATE TABLE sig_matches(func INTEGER, lib TEXT, name TEXT, decorated TEXT, len INTEGER, "
  "concrete INTEGER, verified INTEGER)",
  "library signature hits (`sigs <m> match`) over every set found; lib = the set\n",
  "SELECT m.func, m.name, f.name FROM sig_matches m JOIN functions f ON f.rva = m.func "
  "WHERE f.name IS NOT m.name;", false },
{ "templates",
  "CREATE TABLE templates(id INTEGER PRIMARY KEY, scope TEXT, name TEXT, arity INTEGER, n_instances INTEGER, "
  "min_size INTEGER, max_size INTEGER)",
  "C++ templates seen in the module (`templates`): scope + name + number of template arguments;\n"
  "n_instances = distinct functions (and vtables) that instantiate it; sizes are code bytes\n",
  "SELECT name, arity, n_instances, min_size, max_size FROM templates ORDER BY n_instances DESC LIMIT 10;", false },
{ "template_instances",
  "CREATE TABLE template_instances(template_id INTEGER, rva INTEGER, args TEXT, size INTEGER, name TEXT, "
  "demangled TEXT, member TEXT, source TEXT, kind TEXT)",
  "one row per function of a template: args = the concrete arguments (comma separated), name = the\n"
  "name as stored / demangled, demangled = its compact display form, member = the member function\n"
  "(ctor, dtor, get, vf3, ...), source = names | sig | rtti, kind = function | vtable\n",
  "SELECT i.rva, i.args, i.size FROM template_instances i JOIN templates t ON t.id = i.template_id "
  "WHERE t.name = 'c_static_array' AND i.member = 'get';", false },
{ "bytecmp",
  "CREATE TABLE bytecmp(rva INTEGER, va INTEGER, name TEXT, orig_size INTEGER, new_size INTEGER, "
  "exact INTEGER, exact_reloc INTEGER, sim REAL, ni_orig INTEGER, ni_new INTEGER, regs_only INTEGER, "
  "behave TEXT, behave_why TEXT, behave_cov INTEGER, behave_seeds INTEGER, behave_stubs INTEGER)",
  "rows of `bytecmp` / `behavecmp` (rows.json), imported with `db <m> --import-bytecmp F`\n"
  "exact_reloc  identical outside relocation fields;  sim = instruction-sequence similarity\n"
  "regs_only    the same instructions with only the registers chosen differently\n"
  "behave       behavecmp: ok | partial (ok, but under 50% of the original ran or < 4 worlds) |\n"
  "             differs | uncheckable; NULL = not checked.  behave_why = its detail line\n"
  "behave_cov   % of the original's instructions the compared worlds ran;  behave_seeds = worlds\n"
  "             compared;  behave_stubs = distinct callees the check stubbed (never executed)\n",
  "SELECT count(*), sum(exact), avg(sim) FROM bytecmp;", true },
{ "semantic",
  "CREATE TABLE semantic(rva INTEGER PRIMARY KEY, status TEXT, seeds_compared INTEGER, "
  "seeds_run INTEGER, mismatched INTEGER, reason TEXT)",
  "`compare <m> ... --semantic [--verbose]` output; `db <m> --import-semantic F` imports it\n"
  "status       ok | MISMATCH | uncheckable | error (lines not printed are not imported)\n",
  "SELECT status, count(*) FROM semantic GROUP BY status;", true },
{ "equiv",
  "CREATE TABLE equiv(rva INTEGER PRIMARY KEY, verdict TEXT, class TEXT, seeds INTEGER, detail TEXT)",
  "rows of an equivalence test (jsonl: rva, cls, seeds, detail), `db <m> --import-equiv F`\n"
  "class        the test's cls: eq | ~ret-unused | ~ret-upper-undef | ... | mem | ret | uncheckable ...\n"
  "verdict      equivalent (eq) | equivalent-soft (~class: differs only where the ABI leaves it\n"
  "             undefined) | uncheckable | not-run (nounit / nocompile / noload) | differs\n",
  "SELECT verdict, class, count(*) FROM equiv GROUP BY 1, 2 ORDER BY 3 DESC;", true },
{ "emit",
  "CREATE TABLE emit(rva INTEGER PRIMARY KEY, name TEXT, file TEXT, emitted INTEGER, compiled INTEGER, "
  "errors INTEGER, err_class TEXT, err_first TEXT, probe INTEGER, frame INTEGER, callee_regs TEXT, tail TEXT, "
  "tail_to INTEGER, ret_type TEXT, ret_width INTEGER, lang TEXT, opt TEXT, region_tag TEXT, eha INTEGER, "
  "gs INTEGER, tls TEXT, why TEXT, helpers INTEGER, ret_void INTEGER, ret_narrowed TEXT, ret_reason TEXT, "
  "params_narrowed INTEGER)",
  "an emit tree's manifest.jsonl + compile.jsonl (`decompile-all` / `emit`), imported with\n"
  "`db <m> --import-emit DIR`. One row per function the tree knows about.\n"
  "emitted      1 = a body was written;  why = the reason when not (a linker/CRT stub)\n"
  "compiled     1/0 from compile.jsonl (its ok), NULL when the tree has no compile.jsonl\n"
  "errors, err_class, err_first   the compile diagnostics for that function\n"
  "probe, frame, callee_regs, tail, tail_to, ret_type, ret_width, eha, gs, tls, lang, opt,\n"
  "region_tag, helpers   the manifest's per-function facts, as docs/EMIT.md describes them\n"
  "ret_void, ret_narrowed, ret_reason, params_narrowed   deliberate prototype changes (docs/EMIT.md):\n"
  "             ret_void 1 = void because no caller reads the result; ret_narrowed = 'int' when\n"
  "             every caller reads eax at most; ret_reason says why; params_narrowed = how many\n"
  "             parameters print narrower than 8 bytes\n",
  "SELECT lang, emitted, compiled, count(*) FROM emit GROUP BY 1, 2, 3;", true },
{ "answers",
  "CREATE TABLE answers(question_id TEXT, question_set_version TEXT, qhash TEXT, rva INTEGER, choice TEXT, prob REAL, "
  "p_yes REAL, score REAL, evidence REAL, model TEXT, input_tokens INTEGER, trimmed TEXT, with_text INTEGER, ts TEXT, "
  "PRIMARY KEY(question_id, question_set_version, qhash, rva))",
  "what `ask <m> ...` got back from the classifier, one row per (question, function); written by `ask`, carried over\n"
  "by a rebuild, and the cache that makes a re-run ask only what is missing\n"
  "question_id  the library id (unhandled-exception, ...) or your own; question_set_version = the question\n"
  "             set that defined it; qhash = a hash of the question text, options and wording, so an\n"
  "             edited question (or another classifier, Jev aside) is a new question\n"
  "choice       the option the classifier picked (yes | no | unclear, or your own options);  prob = its probability\n"
  "p_yes        the probability of the FIRST option (the one the question hunts): rank by this\n"
  "score        the evidence score (how much the digest shows), evidence = score / max score, 0..1\n"
  "model (the model that answered), input_tokens, trimmed (non-NULL: the digest was shortened to fit, and how),\n"
  "with_text (1: the decompiled C went with the digest), ts (UTC)\n",
  "SELECT f.display, a.p_yes FROM answers a JOIN functions f ON f.rva = a.rva WHERE a.question_id = "
  "'unhandled-exception' AND a.choice = 'yes' ORDER BY a.p_yes DESC LIMIT 20;", true },
{ "insns",
  "CREATE TABLE insns(func INTEGER, rva INTEGER, mnemonic TEXT, op1_kind TEXT, op1_reg TEXT, op2_kind TEXT, "
  "op2_reg TEXT, imm INTEGER, disp INTEGER, size INTEGER)",
  "one row per instruction of every function (capstone), built by `db <m> --insns` (LARGE: haloreach.dll\n"
  "2.35M rows, +158 MB, 6 s; see docs/SQL.md). func = the function range holding it\n"
  "op1_kind, op2_kind   reg | imm | mem | NULL (no such operand);  op1_reg, op2_reg = the register's\n"
  "             name (reg) or the BASE register of the memory operand (mem; rip for RIP-relative)\n"
  "imm          the immediate operand's value (signed; the first immediate: `imul r, r/m, 0xf0`\n"
  "             has it as its third operand; call/jmp targets are rvas)\n"
  "disp         the memory operand's displacement (signed; for RIP-relative the raw disp32);  size = bytes\n",
  "SELECT func, imm FROM insns WHERE mnemonic = 'sub' AND op1_reg = 'rsp' AND op2_kind = 'imm' AND imm >= 0x1000;", true },
{ "immediates",
  "CREATE TABLE immediates(func INTEGER, rva INTEGER, mnemonic TEXT, imm INTEGER, width INTEGER)",
  "the instructions of `insns` that carry an immediate (not call/jmp/jcc), small: `db <m> --insns`\n"
  "builds it, `db <m> --immediates` builds only this one. width = the operand size in bytes\n",
  "SELECT func, rva FROM immediates WHERE mnemonic = 'cmp' AND imm = 0x10;", true },
{ "field_access",
  "CREATE TABLE field_access(func INTEGER, site INTEGER, struct TEXT, offset INTEGER, size INTEGER, rw TEXT, "
  "member TEXT, line INTEGER)",
  "struct-field accesses of the typed decompile, `db <m> --fieldio DIR` (DIR = a `decompile-all\n"
  "--types` tree; `--fieldio-for S` keeps struct S only). One row per `p->member` written in the C\n"
  "func         the function;  struct = the type of the pointer (member chains: the type at each step)\n"
  "offset, size the member's byte offset in its struct (summed along a chain) and width\n"
  "rw           r | w | rw (compound assignment, ++) | addr (&p->member);  line = line in the C text\n"
  "site         NULL (the C text has no instruction addresses; line + func locate the access)\n",
  "SELECT func, line FROM field_access WHERE struct = 't_tls' AND offset = 0x188 AND rw = 'w';", true },
{ "inline_sites",
  "CREATE TABLE inline_sites(func INTEGER, start_rva INTEGER, end_rva INTEGER, kind TEXT, template INTEGER, "
  "template_start INTEGER, template_name TEXT, conf INTEGER, tmpl_len INTEGER, matched INTEGER, skipped INTEGER, "
  "exact INTEGER, ev INTEGER, ev_total INTEGER, calls INTEGER, fuzzy INTEGER, collapsible INTEGER, bindings TEXT, "
  "template_callers INTEGER)",
  "inlined bodies `reverseme inlines <m>` finds, built by `db <m> --inlines` (`help inlines`)\n"
  "func         the function holding the region;  start_rva..end_rva = the region (end exclusive)\n"
  "kind         function (the template is a function of the module: it was inlined here) |\n"
  "             repeated (a region repeated across the module with no function of its own:\n"
  "             template = a function holding the first copy, template_start = that copy)\n"
  "template     the template function's rva;  template_name = its name in effect (NULL: unnamed)\n"
  "conf         2 every field access / call of the template is repeated here and most operand shapes agree\n"
  "             (precision about 80% on the PDB ground truth);  1 at least 70% of them (about 74%);  0 less\n"
  "tmpl_len     instructions of the template (frame set-up and returns stripped);  matched = how many the\n"
  "             region repeats;  skipped = other instructions inside the region;  exact = matched with\n"
  "             identical operand shapes;  ev / ev_total = field accesses and calls repeated / in the template\n"
  "calls        calls inside the match;  fuzzy 1 = found by the event alignment (not the strict renaming)\n"
  "collapsible  1 = the region can be replaced by a call of the template (--collapse-inlines)\n"
  "bindings     \"rcx<-rsi rdx<-r8d | rax->eax\": the template's input registers in the caller's registers,\n"
  "             and where its result went\n"
  "template_callers  direct call / tail-jump sites of the template in the module plus `lea` of its address in\n"
  "             code; a function nothing uses that way (a script callback in a data table, a twin of its\n"
  "             neighbour) caps conf at 0: an inlined function with an out-of-line copy is still used\n"
  "             somewhere\n",
  "SELECT template_name, count(*) FROM inline_sites WHERE conf >= 1 GROUP BY template ORDER BY 2 DESC LIMIT 20;", true },
// ---- SDK extraction (`db <m> --sdk <name>|auto`; SCHEMA VERSION 6 -- the whole `sdk` addition lives in this block) ----
{ "sdk_members",
  "CREATE TABLE sdk_members(func INTEGER, sdk TEXT, conf REAL, tier TEXT, evidence TEXT, detail TEXT, file TEXT, class TEXT, name TEXT, size INTEGER)",
  "functions `reverseme sdk members <m> <sdk>` attributes to an embedded SDK, built by `db <m> --sdk <name>|auto`\n"
  "func         the member function;  sdk = profile name;  conf = 0..1 (noisy-OR of the evidence)\n"
  "tier         direct (a string / source path / name / signature / range matched) | run | extend | callers |\n"
  "             table | reflection: the strongest piece of evidence;  evidence = every kind, comma separated\n"
  "detail       the strongest evidence's text (the string or assert path)\n"
  "file         where `sdk extract` puts it (classes/<Class>.c, source/<dir>.c, ranges/<rva>.c)\n"
  "class        the reflected class it belongs to (Havok), else NULL;  name = the name in effect or proposed\n",
  "SELECT sdk, count(*), sum(size) FROM sdk_members WHERE conf >= 0.8 GROUP BY sdk;", true },
{ "sdk_classes",
  "CREATE TABLE sdk_classes(sdk TEXT, class TEXT, parent TEXT, size INTEGER, class_obj INTEGER, vtable INTEGER, typeinfo INTEGER, class_init INTEGER, n_members INTEGER)",
  "classes recovered from an SDK's reflection tables (profiles with `reflect hkclass`)\n"
  "class_obj, vtable, typeinfo   rvas of the hkClass object, the vtable and the hkTypeInfo (0 = not found)\n"
  "class_init   the static initialiser that builds the hkClass;  n_members = reflected data members\n",
  "SELECT class, parent, printf('0x%x', size) FROM sdk_classes ORDER BY size DESC LIMIT 10;", true },
{ "sdk_fields",
  "CREATE TABLE sdk_fields(sdk TEXT, class TEXT, offset INTEGER, name TEXT, type TEXT, enum TEXT)",
  "the reflected data members of sdk_classes with their byte offsets\n"
  "type         e.g. hkpSimulation*, hkArray<void*>, vector4, hkEnum<Name,int8>;  enum = its enum name or NULL\n",
  "SELECT printf('0x%x', offset), name, type FROM sdk_fields WHERE class = 'hkpWorld' ORDER BY offset;", true },
{ "sdk_edges",
  "CREATE TABLE sdk_edges(sdk TEXT, caller INTEGER, callee INTEGER, kind TEXT)",
  "direct call edges that cross or stay inside an SDK boundary\n"
  "kind         in (an outside function calls an SDK function: the entry points) | out (an SDK function calls\n"
  "             an outside function: callbacks, allocator, assert) | internal\n",
  "SELECT f.display, count(*) FROM sdk_edges e JOIN functions f ON f.rva = e.callee WHERE e.kind = 'in' GROUP BY e.callee ORDER BY 2 DESC LIMIT 10;", true },
{ "sdk_versions",
  "CREATE TABLE sdk_versions(sdk TEXT, tier TEXT, value TEXT, evidence TEXT, runner_up_value TEXT, runner_up_evidence TEXT)",
  "per-library version identification for the TARGET binary (docs/SDK.md \"version detection\"), one row\n"
  "per SDK recorded by `db <m> --sdk <name>|auto`\n"
  "tier         confirmed (a version string literally embedded and referenced by a member function) |\n"
  "             probable (best match against a cached `sdk refbuild` reference) | era (a generation guess with\n"
  "             no exact number) | unknown;  value = the version / era string, or NULL for unknown\n"
  "evidence     why (the matched string, or the reference match counts, or the era reasoning)\n"
  "runner_up_*  tier=probable only: the second-best reference candidate and its own match count, or NULL\n",
  "SELECT sdk, tier, value FROM sdk_versions ORDER BY sdk;", true },
{ "vcall_sites",
  "CREATE TABLE vcall_sites(site INTEGER, func INTEGER, slot INTEGER, status TEXT, technique TEXT, receiver TEXT, class TEXT, "
  "vtable INTEGER, target INTEGER, n_cands INTEGER, rewritten INTEGER, guard INTEGER, why TEXT, cands TEXT, target_name TEXT)",
  "every indirect call site and what the decompiler's devirtualisation proved, built by `db <m> --devirt` (`help devirt`)\n"
  "site         the call instruction's rva;  func = the function holding it\n"
  "slot         vtable slot (byte offset / 8) for a call through a vtable;  NULL for a plain function-pointer call\n"
  "status       exact (one target proven) | sole (the one implementation in the class family: CLOSED WORLD) |\n"
  "             candidates (a small set, see cands) | table (reserved) | unknown\n"
  "technique    local-vtable | rtti-slot-cell | cha-this | ctor-summary | caller-agree | global-singleton |\n"
  "             fnptr-table;  NULL when unknown\n"
  "receiver     where the object comes from: this | param | this-field | field | global-ptr | global-obj | frame |\n"
  "             call-result | phi | fn-ptr | other\n"
  "class        the static class (RTTI name) when known;  vtable = the vtable (exact) / the class's primary vtable\n"
  "target       the resolved function (exact / sole);  target_name = its name in effect;  n_cands, cands =\n"
  "             the candidate functions (comma separated rvas) for a candidates row\n"
  "rewritten    1 = the decompiler turns the call into a direct call at this level (the sweep's --devirt level);\n"
  "guard        1 = reached through the CFG dispatch stub;  why = the first thing that stopped an unknown site\n",
  "SELECT status, technique, count(*) FROM vcall_sites GROUP BY 1, 2 ORDER BY 3 DESC;", true },
// ---- RPC / COM-RPC interface recovery (db <m> --rpc, docs/RPC.md) --------------------------
{ "rpc_interfaces",
  "CREATE TABLE rpc_interfaces(uuid TEXT, version TEXT, kind TEXT, name TEXT, syntax TEXT, rva INTEGER, info INTEGER, stub_desc INTEGER, proc_format INTEGER, "
  "type_format INTEGER, n_procs INTEGER, n_decoded INTEGER, n_params_undecoded INTEGER, endpoints TEXT, registered_at TEXT, midl TEXT, count_basis TEXT)",
  "the RPC_SERVER_INTERFACE / RPC_CLIENT_INTERFACE structures and COM proxy/stub interfaces of the module, built by `db <m> --rpc` (`help rpc`)\n"
  "kind         server | client | com (an entry of a ProxyFileInfo: IID, name from the proxy name table, method slots)\n"
  "rva          the interface structure (com: the IID);  info = MIDL_SERVER_INFO / MIDL_STUBLESS_PROXY_INFO;  stub_desc, proc_format, type_format = MIDL tables\n"
  "n_procs      procedures with a format string;  n_decoded = those whose every parameter was decoded;  endpoints = 'protseq:endpoint ...'\n"
  "registered_at  functions that pass the interface to RpcServerRegisterIf*, as 0x hex rvas\n",
  "SELECT kind, uuid, version, n_procs, n_decoded, endpoints FROM rpc_interfaces ORDER BY n_procs DESC LIMIT 10;", true },
{ "rpc_procs",
  "CREATE TABLE rpc_procs(uuid TEXT, kind TEXT, opnum INTEGER, server_rva INTEGER, name TEXT, signature TEXT, stack_size INTEGER, handle TEXT, fmt_offset INTEGER, "
  "decoded INTEGER, undecodable TEXT, ndr64 TEXT, name_src TEXT)",
  "one row per procedure (com: per method slot with a format string of its own)\n"
  "server_rva   the server routine (server interfaces);  NULL otherwise;  name = the generic name `rpc <m> --names` proposes, or the label of its client wrapper\n"
  "name_src     'label' when name is the label string / TraceLogging event of an RPC client wrapper (rpc labels, docs/RPC.md); NULL for a generic name\n"
  "signature    MIDL-like text decoded from the NDR32 format strings;  decoded = 1 when every parameter was decoded, else undecodable says why\n"
  "ndr64        agrees | differs | none: the NDR64 twin of the procedure compared on parameter count, direction and stack offsets\n",
  "SELECT i.name, p.opnum, p.signature FROM rpc_procs p JOIN rpc_interfaces i ON i.uuid = p.uuid AND i.kind = p.kind WHERE p.decoded = 0 LIMIT 10;", true },
{ "rpc_params",
  "CREATE TABLE rpc_params(uuid TEXT, kind TEXT, opnum INTEGER, idx INTEGER, type TEXT, attrs TEXT, stack_offset INTEGER, is_return INTEGER, undecoded INTEGER, note TEXT)",
  "the parameters of rpc_procs (idx counts from 1; the return value has is_return = 1);  attrs = in, out, string, size_is(a2), context_handle, ...\n",
  "SELECT type, count(*) FROM rpc_params GROUP BY 1 ORDER BY 2 DESC LIMIT 10;", true },
{ "rpc_calls",
  "CREATE TABLE rpc_calls(site INTEGER, func INTEGER, api TEXT, uuid TEXT, opnum INTEGER, how TEXT, table_rva INTEGER, label TEXT, label_src TEXT)",
  "call sites of NdrClientCall2/3/4, NdrAsyncClientCall, Ndr64AsyncClientCall: which interface and procedure each reaches\n"
  "site         the call instruction's rva;  func = the function holding it (the client stub);  uuid/opnum NULL when not recovered\n"
  "how          what identified them (proxy info + opnum | stub descriptor + proc format | ...);  table_rva = the table the call names\n"
  "label        the identifier-like string (or TraceLogging event name) of the client stub, label_src = string | callee-string | etw (NULL when none)\n",
  "SELECT func, uuid, opnum FROM rpc_calls WHERE uuid IS NOT NULL ORDER BY func LIMIT 10;", true },
// ---- ETW providers and kernel-driver analysis (`db <m> --etw`, `db <m> --driver`; SCHEMA VERSION 10 -- the whole addition lives in this block) ----
{ "etw_providers",
  "CREATE TABLE etw_providers(pid INTEGER, kind TEXT, guid TEXT, name TEXT, group_guid TEXT, source TEXT, n_events INTEGER, rva INTEGER)",
  "the ETW providers of the module, built by `db <m> --etw` (`help etw`)\n"
  "kind         manifest (a WEVT_TEMPLATE resource) | tracelogging (self-describing metadata in the image)\n"
  "pid          the key etw_events / etw_sites refer to;  group_guid = TraceLogging provider group, or NULL\n"
  "rva          tracelogging: the provider metadata blob;  manifest: NULL\n",
  "SELECT kind, name, guid, n_events FROM etw_providers ORDER BY n_events DESC;", true },
{ "etw_events",
  "CREATE TABLE etw_events(eid INTEGER, pid INTEGER, kind TEXT, event_id INTEGER, version INTEGER, name TEXT, level INTEGER, level_name TEXT, "
  "channel INTEGER, channel_name TEXT, opcode INTEGER, opcode_name TEXT, task INTEGER, task_name TEXT, keywords TEXT, message TEXT, template TEXT, rva INTEGER)",
  "every event: manifest events have event_id / version / message / template (GUID), TraceLogging events have a name\n"
  "eid          the key etw_fields / etw_sites refer to;  keywords = hex mask\n"
  "rva          tracelogging: the event metadata blob;  manifest: NULL\n",
  "SELECT p.name, e.event_id, e.name, e.level, e.message FROM etw_events e JOIN etw_providers p USING(pid) LIMIT 20;", true },
{ "etw_fields",
  "CREATE TABLE etw_fields(eid INTEGER, idx INTEGER, name TEXT, in_type TEXT, out_type TEXT, map TEXT, flags INTEGER, count INTEGER, length INTEGER, rule TEXT)",
  "the payload fields of etw_events in order\n"
  "in_type, out_type   the TDH types (UInt32/hexInt32, UnicodeString/string, ...);  map = the value/bit map name\n"
  "rule         manifest: struct | [N] | [count=Field] | len N | len=Field;  TraceLogging: [N] for a fixed array\n",
  "SELECT e.name, f.idx, f.name, f.in_type FROM etw_fields f JOIN etw_events e USING(eid) WHERE e.name LIKE '%Failed%' LIMIT 20;", true },
{ "etw_sites",
  "CREATE TABLE etw_sites(eid INTEGER, pid INTEGER, role TEXT, func INTEGER, insn INTEGER, calls_write INTEGER)",
  "the functions that use an event or register a provider (RIP-relative lea of the event blob / descriptor / provider GUID)\n"
  "role         emit (event metadata or descriptor referenced) | register (provider registered);  eid NULL for register\n"
  "func, insn   the function and the referencing instruction;  calls_write = the function itself calls an EventWrite import\n",
  "SELECT f.display, e.name FROM etw_sites s JOIN etw_events e USING(eid) JOIN functions f ON f.rva = s.func WHERE s.role = 'emit' LIMIT 20;", true },
// ---- link-map attribution (`names import-map --apply` or `db <m> --map FILE`; SCHEMA VERSION 14 -- the whole addition lives in this block) ----
{ "map_symbols",
  "CREATE TABLE map_symbols(rva INTEGER, name TEXT, demangled TEXT, flags TEXT, obj TEXT, lib TEXT, size INTEGER, section TEXT)",
  "the symbols of an MSVC link map that landed in the image, with the object file / library each came from (`help names`, docs/XEX.md)\n"
  "name         the decorated name exactly as the linker printed it (it encodes the parameter and return types: the signature hint)\n"
  "demangled    the name in effect for this rva (store / project), NULL when none;  flags = f (function) and/or i (inline)\n"
  "obj, lib     the Lib:Object column split at its first ':' (lib '' = a loose object);  size = .pdata size, else distance to the next symbol\n",
  "SELECT obj, count(*) n FROM map_symbols WHERE flags LIKE '%f%' GROUP BY obj ORDER BY n DESC LIMIT 20;", true },
{ "drv_dispatch",
  "CREATE TABLE drv_dispatch(mj INTEGER, name TEXT, handler INTEGER, store INTEGER, func INTEGER)",
  "DRIVER_OBJECT->MajorFunction[] assignments found in DriverEntry, built by `db <m> --driver` (`help driver`)\n"
  "mj, name     IRP_MJ_* index and name;  handler = the dispatch routine;  store = the mov instruction;  func = the function holding it\n"
  "             DriverUnload / StartIo / AddDevice are listed with name = the field and mj = -1\n",
  "SELECT name, printf('0x%x', handler) FROM drv_dispatch ORDER BY mj;", true },
{ "drv_ioctls",
  "CREATE TABLE drv_ioctls(code INTEGER, device_type INTEGER, function INTEGER, method INTEGER, access INTEGER, ctl_code TEXT, handler INTEGER, "
  "func INTEGER, source TEXT, callees TEXT, imports TEXT)",
  "IoControlCode values the device-control handlers compare against, decoded as CTL_CODE\n"
  "method       0 buffered, 1 in-direct, 2 out-direct, 3 neither;  access 0 any, 1 read, 2 write, 3 both\n"
  "handler      the first instruction of the code that runs for the value;  func = the function holding the comparison\n"
  "source       irp (IRP_MJ_DEVICE_CONTROL) | wdf (EvtIoDeviceControl) | table (jump table);  callees = comma separated rvas;  imports = kernel APIs\n",
  "SELECT printf('0x%08x', code), ctl_code, printf('0x%x', handler) FROM drv_ioctls ORDER BY code;", true },
{ "drv_callbacks",
  "CREATE TABLE drv_callbacks(api TEXT, role TEXT, site INTEGER, func INTEGER, target INTEGER, resolved INTEGER)",
  "routines handed to kernel registration APIs (PsSetCreateProcessNotifyRoutineEx, ObRegisterCallbacks, FltRegisterFilter,\n"
  "WdfIoQueueCreate, KeInitializeDpc, ...)\n"
  "api, role    the registering API and what the routine is (CreateProcessNotifyRoutineEx, EvtIoDeviceControl, PreOperation IRP_MJ_CREATE)\n"
  "target       the routine (NULL when the call was seen but the routine not resolved: resolved = 0);  site = the call, func = its caller\n",
  "SELECT api, role, printf('0x%x', target) FROM drv_callbacks WHERE resolved = 1;", true },
// ---- views (common joins) -----------------------------------------------------------------
{ "callers_v",
  "CREATE VIEW callers_v AS SELECT x.dst AS func, f.display AS func_name, x.src_func AS caller, "
  "c.display AS caller_name, x.kind, x.src_rva AS site FROM xrefs x LEFT JOIN functions f ON f.rva = x.dst "
  "LEFT JOIN functions c ON c.rva = x.src_func "
  "WHERE x.kind IN ('call','tail','vcall','this_typed','fnptr_table')",
  "VIEW: one row per call edge into func (direct call/tail + virtual + fn-ptr table);\n"
  "`callers` additionally lists addr_taken and vtable_slot references\n",
  "SELECT DISTINCT caller_name FROM callers_v WHERE func_name = 'tag_get';", false },
{ "callees_v",
  "CREATE VIEW callees_v AS SELECT x.src_func AS func, c.display AS func_name, x.dst AS callee, "
  "f.display AS callee_name, x.kind, x.src_rva AS site FROM xrefs x LEFT JOIN functions f ON f.rva = x.dst "
  "LEFT JOIN functions c ON c.rva = x.src_func "
  "WHERE x.kind IN ('call','tail','vcall','this_typed','fnptr_table')",
  "VIEW: the same edges keyed by the calling function\n",
  "SELECT callee_name, count(*) FROM callees_v GROUP BY callee ORDER BY 2 DESC LIMIT 10;", false },
{ "game_code_v",
  "CREATE VIEW game_code_v AS SELECT * FROM functions WHERE rva NOT IN (SELECT func FROM sdk_members)",
  "VIEW: the functions NOT attributed to an embedded SDK, the C runtime, the C++ library or an unknown library: the game code a\n"
  "decompile / rebuild project has to do itself. Needs `db <m> --sdk auto` (sdk_members is empty otherwise, and then this is every\n"
  "function). Same list as `reverseme sdk residual <m>`; `decompile-all --residual` / `emit --residual` take it as their selector.\n",
  "SELECT count(*), sum(size) FROM game_code_v;", false },
{ "class_methods_v",
  "CREATE VIEW class_methods_v AS SELECT m.class, m.role, m.slot, m.func, f.display AS func_name, f.size, m.source, m.confidence, m.user, m.evidence "
  "FROM class_members m LEFT JOIN functions f ON f.rva = m.func WHERE m.shadowed = 0",
  "VIEW: class_members joined to functions (name, size), without the guesses you overrode\n",
  "SELECT class, func_name, role FROM class_methods_v WHERE role = 'ctor' LIMIT 10;", false },
{ "unnamed_v",
  "CREATE VIEW unnamed_v AS SELECT * FROM functions WHERE name IS NULL",
  "VIEW: functions with no name in effect\n",
  "SELECT count(*), sum(size) FROM unnamed_v;", false },
{ "string_users_v",
  "CREATE VIEW string_users_v AS SELECT r.func, f.display AS func_name, f.size AS func_size, "
  "r.rva AS site, r.string_rva, s.text FROM string_refs r JOIN strings s ON s.rva = r.string_rva "
  "LEFT JOIN functions f ON f.rva = r.func",
  "VIEW: string_refs with the text and the referencing function\n",
  "SELECT DISTINCT func_name FROM string_users_v WHERE text LIKE '%.scenario%';", false },
{ "import_users_v",
  "CREATE VIEW import_users_v AS SELECT r.func, f.display AS func_name, r.rva AS site, r.import, r.kind "
  "FROM import_refs r LEFT JOIN functions f ON f.rva = r.func",
  "VIEW: import_refs with the calling function's name\n",
  "SELECT DISTINCT func_name FROM import_users_v WHERE import LIKE '%!CreateFileW';", false },
{ "import_calls_v",
  "CREATE VIEW import_calls_v AS SELECT func, import, 'direct' AS via FROM import_refs WHERE func IS NOT NULL "
  "UNION SELECT x.src_func, i.import, 'thunk' FROM xrefs x JOIN import_refs i ON i.func = x.dst "
  "WHERE x.kind IN ('call','tail') AND x.src_func IS NOT NULL",
  "VIEW: the imports a function calls, directly (`call [iat]`) or through an import thunk (a call to a\n"
  "function that is only `jmp [iat]`, which is how most imports are reached): func, import, via\n",
  "SELECT DISTINCT func FROM import_calls_v WHERE import LIKE '%!RaiseException';", false },
{ "no_callers_v",
  "CREATE VIEW no_callers_v AS SELECT f.* FROM functions f WHERE NOT EXISTS "
  "(SELECT 1 FROM xrefs x WHERE x.dst = f.rva AND x.kind <> 'data_read' AND x.kind <> 'data_write') "
  "AND NOT EXISTS (SELECT 1 FROM exports e WHERE e.rva = f.rva)",
  "VIEW: functions nothing references (no call/tail/jump, vtable slot, fn-ptr table,\n"
  "data pointer, address-taken or virtual-call edge) and not exported: entry points,\n"
  "functions reached only through computed pointers, or dead code\n",
  "SELECT display, size FROM no_callers_v ORDER BY size DESC LIMIT 20;", false },
{ "ledger_v",
  "CREATE VIEW ledger_v AS SELECT f.rva, f.size, f.name, f.name_source, f.is_stub, f.is_thunk, f.is_import_thunk, "
  "e.compiled AS compiles, q.verdict AS equivalent, q.class AS equiv_class, "
  "CASE WHEN b.exact = 1 THEN 'exact' WHEN b.exact_reloc = 1 THEN 'exact-except-relocs' "
  "WHEN b.rva IS NOT NULL THEN 'similar' END AS byte_match, b.sim AS similarity, m.status AS semantic, "
  "b.regs_only, b.behave, b.behave_cov, b.behave_seeds, b.behave_stubs, "
  "e.probe, e.eha, e.gs, e.tls, e.callee_regs, e.tail, e.ret_width, e.lang, e.opt, e.region_tag, "
  "CASE WHEN b.exact = 1 THEN 'byte-exact' WHEN b.exact_reloc = 1 THEN 'byte-exact-except-relocs' "
  "WHEN b.behave = 'differs' THEN 'differs' WHEN b.regs_only = 1 THEN 'regs-only' "
  "WHEN b.behave = 'ok' THEN 'behaves' WHEN b.behave = 'partial' THEN 'behaves-partial' "
  "WHEN q.verdict IN ('equivalent','equivalent-soft') THEN 'equivalent' WHEN e.compiled = 1 THEN 'compiles' "
  "WHEN e.compiled = 0 THEN 'compile-fails' WHEN e.emitted = 1 THEN 'decompiled' WHEN e.emitted = 0 THEN 'not-emitted' "
  "WHEN f.is_stub OR f.is_thunk OR f.is_import_thunk THEN (CASE WHEN f.name IS NULL THEN 'unnamed-stub' ELSE 'stub' END) "
  "ELSE 'untracked' END AS status "
  "FROM functions f LEFT JOIN emit e ON e.rva = f.rva LEFT JOIN equiv q ON q.rva = f.rva "
  "LEFT JOIN (SELECT rva, max(exact) AS exact, max(exact_reloc) AS exact_reloc, max(sim) AS sim, max(regs_only) AS regs_only, "
  "CASE max(CASE behave WHEN 'differs' THEN 4 WHEN 'ok' THEN 3 WHEN 'partial' THEN 2 WHEN 'uncheckable' THEN 1 END) "
  "WHEN 4 THEN 'differs' WHEN 3 THEN 'ok' WHEN 2 THEN 'partial' WHEN 1 THEN 'uncheckable' END AS behave, "
  "min(behave_cov) AS behave_cov, min(behave_seeds) AS behave_seeds, max(behave_stubs) AS behave_stubs FROM bytecmp GROUP BY rva) b "
  "ON b.rva = f.rva LEFT JOIN semantic m ON m.rva = f.rva",
  "VIEW: the per-function rebuild ledger, one row per `functions` row (docs/SQL.md). Needs no import:\n"
  "every imported column is NULL until its `db --import-...` ran.\n"
  "compiles     emit.compiled (the emit tree compiles that function);  equivalent/equiv_class =\n"
  "             equiv.verdict / .class;  byte_match = exact | exact-except-relocs | similar\n"
  "             (bytecmp; similarity = its sim);  semantic = the `compare --semantic` status\n"
  "regs_only, behave, behave_cov, behave_seeds, behave_stubs   bytecmp / behavecmp (see bytecmp)\n"
  "probe .. region_tag  the emit manifest's flags (tls = thread-local variables used)\n"
  "status       the best state reached: byte-exact > byte-exact-except-relocs > differs (behavecmp\n"
  "             found a difference: outranks everything below) > regs-only > behaves >\n"
  "             behaves-partial > equivalent >\n"
  "             compiles > compile-fails > decompiled (emitted, no compile data) > not-emitted\n"
  "             > unnamed-stub / stub (no emit row; body is a stub or thunk) > untracked\n",
  "SELECT status, count(*) FROM ledger_v GROUP BY status ORDER BY 2 DESC;", false },
{ "answers_v",
  "CREATE VIEW answers_v AS SELECT a.question_id, a.choice, a.prob, a.p_yes, a.evidence, a.rva, f.display AS func_name, "
  "f.size, f.is_thunk, f.is_stub, a.question_set_version, a.model, a.trimmed, a.ts FROM answers a "
  "LEFT JOIN functions f ON f.rva = a.rva",
  "VIEW: answers with the function's name and size, for triage lists and joins\n",
  "SELECT question_id, choice, count(*) FROM answers_v GROUP BY 1, 2;", false },
};

// Indexes, created after the bulk insert.
static const char* const kIndexes[] = {
    "CREATE INDEX functions_name ON functions(name)",
    "CREATE INDEX functions_display ON functions(display)",
    "CREATE INDEX names_name ON names(name)",
    "CREATE INDEX xrefs_dst ON xrefs(dst, kind)",
    "CREATE INDEX xrefs_src_func ON xrefs(src_func)",
    "CREATE INDEX xrefs_src_rva ON xrefs(src_rva)",
    "CREATE INDEX strings_rva ON strings(rva)",
    "CREATE INDEX string_refs_string ON string_refs(string_rva)",
    "CREATE INDEX string_refs_func ON string_refs(func)",
    "CREATE INDEX import_refs_func ON import_refs(func)",
    "CREATE INDEX import_refs_iat ON import_refs(iat_rva)",
    "CREATE INDEX vtable_slots_func ON vtable_slots(func)",
    "CREATE INDEX vtable_slots_vtable ON vtable_slots(vtable, slot)",
    "CREATE INDEX fields_type ON fields(type, offset)",
    "CREATE INDEX params_func ON params(func)",
    "CREATE INDEX sig_matches_func ON sig_matches(func)",
    "CREATE INDEX template_instances_template ON template_instances(template_id)",
    "CREATE INDEX template_instances_rva ON template_instances(rva)",
    "CREATE INDEX class_bases_class ON class_bases(class)",
    "CREATE INDEX class_bases_base ON class_bases(base)",
    nullptr
};

// Columns the `sql` verb prints as 0x hex: these names, and any name ending in _rva / _va.
inline bool IsAddressColumn(std::string c) {
    for (auto& ch : c) ch = (char)tolower((unsigned char)ch);
    static const char* const k[] = { "rva", "va", "end", "dst", "src_func", "func", "caller", "callee",
        "site", "vtable", "aux", "col", "image_base", "addr", "address", nullptr };
    for (int i = 0; k[i]; ++i) if (c == k[i]) return true;
    auto ends = [&](const char* s) { size_t n = strlen(s); return c.size() > n && c.compare(c.size() - n, n, s) == 0; };
    return ends("_rva") || ends("_va");
}

// The schema as `help sql` prints it: per table its columns (from the DDL), the notes and one
// example query. Lines stay within 92 columns (the help text convention).
inline std::string ColumnList(const char* ddl) {
    const char* p = strchr(ddl, '('); if (!p || !strncmp(ddl, "CREATE VIEW", 11)) return "";
    std::string in(p + 1), out; if (!in.empty() && in.back() == ')') in.pop_back();
    size_t a = 0;
    while (a < in.size()) {
        size_t c = in.find(',', a); std::string col = in.substr(a, c == std::string::npos ? std::string::npos : c - a);
        while (!col.empty() && col[0] == ' ') col.erase(0, 1);
        size_t sp = col.find(' '); std::string nm = col.substr(0, sp);
        if (!out.empty()) out += ", ";
        out += nm;
        if (col.find("PRIMARY KEY") != std::string::npos) out += " (key)";
        if (c == std::string::npos) break; a = c + 1;
    }
    return out;
}
inline std::string SchemaDoc(bool optionalToo = true) {
    std::string o;
    for (const TableDoc& t : kTables) {
        if (t.optional && !optionalToo) continue;
        bool view = !strncmp(t.ddl, "CREATE VIEW", 11);
        std::string cols = ColumnList(t.ddl), head = std::string(t.name) + (view ? "  (view)" : !strcmp(t.name, "answers") ? "  (written by ask)" : t.optional ? "  (imported)" : "");
        o += head + "\n";
        if (!cols.empty()) {   // wrap the column list at 88
            std::string line = "  ";
            size_t a = 0;
            while (a < cols.size()) {
                size_t c = cols.find(", ", a); std::string w = cols.substr(a, c == std::string::npos ? std::string::npos : c + 2 - a);
                if (line.size() + w.size() > 90) { o += line + "\n"; line = "  "; }
                line += w; if (c == std::string::npos) break; a = c + 2;
            }
            o += line + "\n";
        }
        for (const char* d = t.doc; *d; ) { const char* e = strchr(d, '\n'); if (!e) e = d + strlen(d);
            o += "  " + std::string(d, e) + "\n"; d = *e ? e + 1 : e; }
        std::string ex = t.example, line = "  e.g. ";   // wrap the example at spaces
        size_t a = 0;
        while (a < ex.size()) {
            size_t c = ex.find(' ', a); std::string w = ex.substr(a, c == std::string::npos ? std::string::npos : c + 1 - a);
            if (line.size() + w.size() > 91 && line.size() > 8) { o += line + "\n"; line = "       "; }
            line += w; if (c == std::string::npos) break; a = c + 1;
        }
        while (!line.empty() && line.back() == ' ') line.pop_back();
        o += line + "\n\n";
    }
    return o;
}

} // namespace rmsql
