// HelpCore.cpp -- renders the help registry (HelpData.h): the overview, `help`, `help <verb>`,
// topics, `howto`, `apropos`, `docs`, `help --markdown|--man|--selfcheck`, and the usage-error
// / unknown-verb messages the dispatcher prints. No module, store or cache is ever touched.
#include "help/Help.h"
#include "help/HelpData.h"
#include "rm_version.h"      // build/gen: RM_VERSION_STR ...
#include "rm_help_gen.h"     // build/gen: kDispatchVerbs[], kEnvReads[] (grepped from src/)
#include "rm_docs.h"         // build/gen: kEmbeddedDocs[] (docs/release/*.md)

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>
#include <csignal>
#ifndef _WIN32
#include <unistd.h>
#include <sys/wait.h>
#endif

namespace rmhelp {

// ---- registry ---------------------------------------------------------------------------
struct Category { const char* id; const char* title; const char* blurb; };
static const Category kCategories[] = {
    {"decompile", "Decompile & read code",        "pseudo-C, summaries and per-function facts"},
    {"navigate",  "Navigate & search",            "functions, addresses, sections, strings, bytes, imports/exports"},
    {"xrefs",     "Xrefs & call graph",           "who calls what, who references an address"},
    {"flow",      "Control flow & reachability",  "is it reachable, under which conditions, switch cases, call arguments"},
    {"data",      "Struct fields & globals",      "who reads/writes a field offset, raw bytes, stores, TLS, pointer chains"},
    {"classes",   "Classes, vtables & RTTI",      "C++ classes, vtable slots, virtual-call targets"},
    {"types",     "Types",                        "whole-program struct types, tag layouts"},
    {"names",     "Names & annotations",          "names, tags, imports from IDA/Ghidra, library signatures"},
    {"winapp",    "Windows app stack",            "offline registry, services, WinRT metadata, COM, packages, token envelopes, RPC interfaces of a Windows install"},
    {"whole",     "Whole binary",                 "decompile everything, emit compiling C, the analysis index"},
    {"query",     "SQL queries",                  "the whole analysis as one read-only SQLite database"},
    {"compare",   "Compare & verify",             "score against IDA/Ghidra, semantic check, match two builds"},
    {"live",      "Live process",                 "attach to a running process: read/write memory, breakpoints, hooks, calls"},
    {"crash",     "Crash dumps",                  "minidump analysis"},
    {"unreal",    "Unreal Engine",                "UE reflection data from the file"},
    {"script",    "Scripting & batch",            "many queries in one process"},
    {"misc",      "Help & misc",                  "this help, recipes, search, built-in docs, version"},
};

const std::vector<VerbDoc>& Verbs() {
    static const std::vector<VerbDoc> v = [] {
        std::vector<VerbDoc> r;
        AddVerbsDecompile(r); AddVerbsNavigate(r); AddVerbsXrefs(r); AddVerbsFlow(r);
        AddVerbsData(r); AddVerbsClasses(r); AddVerbsTypes(r); AddVerbsNames(r); AddVerbsTeam(r); AddVerbsTriage(r); AddVerbsPatch(r); AddVerbsCrypto(r); AddVerbsYara(r); AddVerbsAi(r); AddVerbsHybrid(r); AddVerbsSdk(r); AddVerbsWinapp(r); AddVerbsWaAppx(r); AddVerbsWaToken(r); AddVerbsRpc(r); AddVerbsEtw(r); AddVerbsXex(r); AddVerbsPpc(r); AddVerbsHermes(r); AddVerbsLua(r); AddVerbsWasm(r); AddVerbsPdb(r); AddVerbsProto(r); AddVerbsDriver(r); AddVerbsImport(r); AddVerbsDwarf(r);
        AddVerbsWhole(r); AddVerbsCompare(r); AddVerbsLive(r); AddVerbsCrash(r);
        AddVerbsUnreal(r); AddVerbsScript(r); AddVerbsSql(r); AddVerbsCode(r); AddVerbsMisc(r);
        return r;
    }();
    return v;
}
const std::vector<Topic>& Topics() {
    static const std::vector<Topic> v = [] { std::vector<Topic> r; AddTopics(r); AddTopics2(r); AddTopicsSql(r); AddTopicsCode(r); AddTopicsAsk(r); return r; }();
    return v;
}
const std::vector<Recipe>& Recipes() {
    static const std::vector<Recipe> v = [] {
        std::vector<Recipe> r; AddRecipes1(r); AddRecipes2(r); AddRecipes3(r); AddRecipesSql(r); AddRecipesAsk(r); AddRecipesInstr(r); AddRecipesImport(r); return r; }();
    return v;
}
const std::vector<EnvVar>& EnvVars() {
    static const std::vector<EnvVar> v = [] { std::vector<EnvVar> r; AddEnvVars(r); return r; }();
    return v;
}

// ---- small text helpers -----------------------------------------------------------------
static std::string Lower(std::string s) { for (auto& c : s) c = (char)std::tolower((unsigned char)c); return s; }
static std::vector<std::string> Words(const std::string& s) {
    std::vector<std::string> out; std::string w;
    for (char c : s) {
        if (std::isalnum((unsigned char)c) || c == '_' || c == '-' || c == '+') w += (char)std::tolower((unsigned char)c);
        else if (!w.empty()) { out.push_back(w); w.clear(); }
    }
    if (!w.empty()) out.push_back(w);
    return out;
}
static std::vector<std::string> Split(const char* s) {   // whitespace-separated tokens
    std::vector<std::string> out; std::istringstream is(s ? s : ""); std::string t;
    while (is >> t) out.push_back(t);
    return out;
}
static std::vector<std::string> Lines(const char* s) {
    std::vector<std::string> out; std::string cur;
    for (const char* p = s ? s : ""; *p; ++p) { if (*p == '\n') { out.push_back(cur); cur.clear(); } else cur += *p; }
    if (!cur.empty()) out.push_back(cur);
    return out;
}
static bool Empty(const char* s) { return !s || !*s; }
// Print every line of `s` with `ind` spaces in front (blank lines stay blank).
static void Indent(std::ostream& o, const char* s, int ind) {
    for (const auto& l : Lines(s)) { if (l.empty()) o << "\n"; else o << std::string(ind, ' ') << l << "\n"; }
}

// ---- lookups ----------------------------------------------------------------------------
static const VerbDoc* FindVerb(const std::string& name) {
    const std::string n = Lower(name);
    for (const auto& v : Verbs()) if (Lower(v.name) == n) return &v;
    for (const auto& v : Verbs()) for (const auto& a : Split(v.aliases)) if (Lower(a) == n) return &v;
    return nullptr;
}
static const Topic* FindTopic(const std::string& id) {
    const std::string n = Lower(id);
    for (const auto& t : Topics()) if (Lower(t.id) == n) return &t;
    return nullptr;
}
static const Recipe* FindRecipe(const std::string& id) {
    const std::string n = Lower(id);
    for (const auto& r : Recipes()) if (Lower(r.id) == n) return &r;
    return nullptr;
}
static const Category* FindCategory(const std::string& id) {
    for (const auto& c : kCategories) if (Lower(c.id) == Lower(id)) return &c;
    return nullptr;
}
bool IsKnownVerb(const char* verb) { return verb && FindVerb(verb) != nullptr; }

std::vector<std::pair<std::string, std::string>> EmbeddedDocList() {
    std::vector<std::pair<std::string, std::string>> r;
    for (size_t i = 0; i < kEmbeddedDocsN; ++i) r.push_back({ kEmbeddedDocs[i].name, kEmbeddedDocs[i].title });
    return r;
}

// The flags an OPTIONS block declares: on each unindented line, the flag column (up to the
// first run of two spaces), split at ", " / " | ", first word of each piece that starts '-'.
static std::vector<std::string> DeclaredFlags(const char* options) {
    std::vector<std::string> out;
    for (const auto& l : Lines(options)) {
        if (l.empty() || l[0] != '-') continue;
        size_t gap = l.find("  "); std::string col = l.substr(0, gap);
        size_t at = 0;
        while (at < col.size()) {
            size_t c = col.find(", ", at), b = col.find(" | ", at), e = std::min(c, b);
            std::string piece = col.substr(at, e == std::string::npos ? std::string::npos : e - at);
            size_t sp = piece.find_first_of(" =");
            std::string w = piece.substr(0, sp);
            if (w.size() > 1 && w[0] == '-') out.push_back(w);
            if (e == std::string::npos) break;
            at = e + (e == c ? 2 : 3);
        }
    }
    return out;
}
bool VerbOwnsFlag(const char* verb, const char* flag) {
    const VerbDoc* v = FindVerb(verb ? verb : "");
    if (!v || !flag) return false;
    for (const auto& f : DeclaredFlags(v->options)) if (f == flag) return true;
    return false;
}

static size_t EditDistance(const std::string& a, const std::string& b) {
    std::vector<size_t> prev(b.size() + 1), cur(b.size() + 1);
    for (size_t j = 0; j <= b.size(); ++j) prev[j] = j;
    for (size_t i = 1; i <= a.size(); ++i) {
        cur[0] = i;
        for (size_t j = 1; j <= b.size(); ++j)
            cur[j] = std::min({prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] == b[j - 1] ? 0u : 1u)});
        std::swap(prev, cur);
    }
    return prev[b.size()];
}

// "Did you mean": verbs/aliases/topics/recipes within a small edit distance, or containing the
// word (or contained in it). Returns display strings like "callers" or "topic addresses".
static std::vector<std::string> Suggest(const std::string& word, bool verbsOnly = false) {
    const std::string w = Lower(word);
    std::vector<std::pair<size_t, std::string>> c;   // (rank, text)
    std::set<std::string> seen;
    auto consider = [&](const std::string& key, const std::string& shown) {
        const std::string k = Lower(key);
        size_t d = EditDistance(w, k);
        size_t rank = 100;
        if (d <= (w.size() <= 4 ? 1u : 2u)) rank = d;
        else if (w.size() >= 3 && (k.find(w) != std::string::npos || (k.size() >= 3 && w.find(k) != std::string::npos))) rank = 3;
        if (rank < 100 && seen.insert(shown).second) c.push_back({rank, shown});
    };
    for (const auto& v : Verbs()) {
        consider(v.name, v.name);
        for (const auto& a : Split(v.aliases)) consider(a, std::string(v.name) + " (alias " + a + ")");
    }
    if (!verbsOnly) {
        for (const auto& t : Topics()) consider(t.id, std::string("help ") + t.id);
        for (const auto& r : Recipes()) consider(r.id, std::string("howto ") + r.id);
    }
    std::stable_sort(c.begin(), c.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
    std::vector<std::string> out;
    for (const auto& p : c) { if (out.size() >= 6) break; out.push_back(p.second); }
    return out;
}

// ---- one verb, full entry ---------------------------------------------------------------
// Word-wrap one paragraph at 92 columns: first line indented `ind`, the rest `cont`.
static void Wrap(std::ostream& o, const std::string& text, int ind, int cont) {
    std::istringstream is(text); std::string w, line(ind, ' ');
    bool empty = true;
    while (is >> w) {
        if (!empty && line.size() + 1 + w.size() > 92) { o << line << "\n"; line.assign(cont, ' '); empty = true; }
        if (!empty) line += ' ';
        line += w; empty = false;
    }
    if (!empty) o << line << "\n";
}
static std::string SeeAlsoText(const char* s) {
    std::string out;
    for (const auto& t : Split(s)) {
        if (!out.empty()) out += ", ";
        if (t.rfind("topic:", 0) == 0) out += "help " + t.substr(6);
        else if (t.rfind("howto:", 0) == 0) out += "howto " + t.substr(6);
        else out += t;
    }
    return out;
}

static void PrintVerb(std::ostream& o, const VerbDoc& v) {
    const Category* cat = FindCategory(v.category);
    o << "NAME\n    " << v.name << " - " << v.summary << "\n";
    if (!Empty(v.aliases)) {
        o << "    aliases: ";
        bool first = true;
        for (const auto& a : Split(v.aliases)) { o << (first ? "" : ", ") << a; first = false; }
        o << "\n";
    }
    o << "    category: " << (cat ? cat->title : v.category) << "\n";
    Wrap(o, std::string("platforms: ") + (Empty(v.platforms) ? "all" : v.platforms), 4, 6);
    o << "\nSYNOPSIS\n"; Indent(o, v.synopsis, 4);
    if (!Empty(v.args))        { o << "\nARGUMENTS\n";   Indent(o, v.args, 4); }
    if (!Empty(v.options))     { o << "\nOPTIONS\n";     Indent(o, v.options, 4); }
    if (!Empty(v.description)) { o << "\nDESCRIPTION\n"; Indent(o, v.description, 4); }
    if (!Empty(v.output))      { o << "\nOUTPUT\n";      Indent(o, v.output, 4); }
    if (!Empty(v.examples))    { o << "\nEXAMPLES\n";    Indent(o, v.examples, 4); }
    o << "\nSEE ALSO\n";
    if (!Empty(v.see_also)) Wrap(o, SeeAlsoText(v.see_also), 4, 4);
    {   // the two references every verb needs, unless the entry already lists them
        const std::string sa = Empty(v.see_also) ? "" : v.see_also;
        std::string tail;
        if (sa.find("topic:addresses") == std::string::npos) tail += "help addresses (how to write <module>/<fn>)";
        if (sa.find("topic:output") == std::string::npos) tail += std::string(tail.empty() ? "" : ", ") + "help output (--json, --out)";
        if (!tail.empty()) o << "    " << tail << "\n";
    }
}

// ---- `reverseme` with no arguments ------------------------------------------------------
void PrintOverview() {
    std::printf(
"reverseme %s - offline reverse engineering of Windows x64 .exe/.dll files\n"
"Decompiles functions, follows cross-references, finds strings, C++ classes and struct\n"
"fields, straight from the file on disk (no IDA/Ghidra). It can also attach to a process.\n"
"\n"
"Usage: reverseme <verb> <module> <target> [options]     (module = file name, e.g. mylib.dll)\n"
"\n"
"Common commands\n"
"  funcs      mylib.dll Widget            list functions whose name contains \"Widget\"\n"
"  func       mylib.dll CreateWidget      decompile one function to C\n"
"  explain    mylib.dll+0x1A30            one-page summary: calls, callers, strings, fields\n"
"  findstr    mylib.dll \"out of memory\"   strings and the functions that use them\n"
"  callers    mylib.dll CreateWidget      who calls it    (callees: what it calls)\n"
"  xref       mylib.dll 0x180001A30       every call site and data reference to it\n"
"  fieldio    mylib.dll 0x1CC --in Fn     who reads / writes struct field +0x1CC in Fn\n"
"  class      mylib.dll c_widget          C++ class: bases, vtable slots, methods\n"
"  digest     mylib.dll --where calls:memchr --list    find functions by what they do\n"
"  readstatic mylib.dll 0x180A28D40 32    bytes and pointers at an address in the file\n"
"  sql        mylib.dll \"SELECT ...\"      one SQL query over everything (help sql)\n"
"  code       search \"__readgsqword\"      full-text + symbol search of your source and decompiled code\n"
"  ask        mylib.dll \"can it throw?\" --where ...   a question about many functions, ranked (classifier)\n"
"  resources  mylib.dll version           PE version info, manifest, icons, Rich header\n"
"  trace      game.exe 'Widget*'          log live calls, args and results; instrument = scripts\n"
"  mcp        (no module)                 serve every verb as tools to AI agents (help mcp)\n"
"  script     queries.rms                 run many commands in one process\n"
"\n"
"First time with a file:  reverseme funcs mylib.dll --dll /path/to/mylib.dll\n"
"  (--dll records the path for that name in .reverseme/dllpaths.txt; later runs just\n"
"   say mylib.dll. See `reverseme help modules` before pointing it at another build.)\n"
"\n"
"Addresses: mylib.dll+0x1A30 (RVA), mylib.dll 0x180001A30 (VA: at or above the image\n"
"  base), a function name, or sub_180001A30. Numbers need the 0x prefix. -> help addresses\n"
"\n"
"More help\n"
"  reverseme help                 all verbs, grouped by category\n"
"  reverseme help <verb>          full reference for one verb (= reverseme <verb> --help)\n"
"  reverseme help topics          concepts: addresses, names, output, caches, env vars\n"
"  reverseme howto                step-by-step recipes (\"who calls X\", \"find by string\")\n"
"  reverseme apropos <words>      search every help text, e.g. reverseme apropos vtable\n"
"  reverseme docs                 the user guides built into this binary\n",
        RM_VERSION_STR);
}

// ---- `reverseme help` (all verbs) -------------------------------------------------------
static void PrintVerbList(std::ostream& o) {
    o << "reverseme " << RM_VERSION_STR << " - every verb, by category.\n"
         "`reverseme help <verb>` (or `reverseme <verb> --help`) prints the full reference.\n";
    for (const auto& c : kCategories) {
        bool any = false;
        for (const auto& v : Verbs()) if (std::strcmp(v.category, c.id) == 0) { any = true; break; }
        if (!any) continue;
        o << "\n" << c.title << "  (" << c.blurb << ")\n";
        for (const auto& v : Verbs()) {
            if (std::strcmp(v.category, c.id) != 0) continue;
            std::string n = v.name;
            o << "  " << n << std::string(n.size() < 15 ? 15 - n.size() : 1, ' ') << v.summary << "\n";
        }
    }
    o << "\nConcepts:  reverseme help topics      Recipes:  reverseme howto\n"
         "Search:    reverseme apropos <words>   Guides:   reverseme docs\n";
}

// ---- topics -----------------------------------------------------------------------------
static void PrintTopicList(std::ostream& o) {
    o << "Concept topics. `reverseme help <topic>` prints one.\n\n";
    for (const auto& t : Topics()) {
        std::string id = t.id;
        o << "  " << id << std::string(id.size() < 14 ? 14 - id.size() : 1, ' ') << t.title << "\n";
    }
    o << "\nTask recipes: reverseme howto     Search: reverseme apropos <words>\n";
}

static void PrintEnvTable(std::ostream& o) {
    std::vector<std::string> groups;
    for (const auto& e : EnvVars()) if (std::find(groups.begin(), groups.end(), e.group) == groups.end()) groups.push_back(e.group);
    for (const auto& g : groups) {
        o << "\n" << g << "\n";
        for (const auto& e : EnvVars()) {
            if (g != e.group) continue;
            std::string n = e.name;
            o << "  " << n << "\n";
            Indent(o, e.text, 6);
        }
    }
}

static void PrintTopic(std::ostream& o, const Topic& t) {
    o << t.title << "\n" << std::string(std::strlen(t.title) < 80 ? std::strlen(t.title) : 80, '=') << "\n\n";
    Indent(o, t.body, 0);
    if (std::strcmp(t.id, "environment") == 0) PrintEnvTable(o);
    if (std::strcmp(t.id, "output") == 0) {   // generated, so it cannot drift from the verb entries
        o << "\nVerbs whose OPTIONS list --json:\n ";
        size_t col = 1;
        for (const auto& v : Verbs()) {
            if (!v.options || !std::strstr(v.options, "--json")) continue;
            std::string n = std::string(" ") + v.name;
            if (col + n.size() > 90) { o << "\n "; col = 1; }
            o << n; col += n.size();
        }
        o << "\n";
        o << "\nVerbs whose OPTIONS declare their own --out (there, --out-file saves stdout):\n ";
        for (const auto& v : Verbs()) if (VerbOwnsFlag(v.name, "--out")) o << " " << v.name;
        o << "\n";
    }
    if (const Category* c = FindCategory(t.id)) {   // a topic that is also a category: list its verbs
        o << "\nVerbs (" << c->title << "):\n";
        for (const auto& v : Verbs()) if (!std::strcmp(v.category, c->id)) {
            std::string n = v.name; o << "  " << n << std::string(n.size() < 15 ? 15 - n.size() : 1, ' ') << v.summary << "\n"; }
    }
}

// ---- recipes ----------------------------------------------------------------------------
static void PrintRecipeList(std::ostream& o) {
    o << "Task recipes. `reverseme howto <id>` prints the steps; `reverseme howto <words>`\n"
         "searches them (e.g. reverseme howto vtable).\n\n";
    for (const auto& r : Recipes()) {
        std::string id = r.id;
        o << "  " << id << std::string(id.size() < 20 ? 20 - id.size() : 1, ' ') << r.title << "\n";
    }
}
static void PrintRecipe(std::ostream& o, const Recipe& r) {
    o << "HOW TO: " << r.title << "\n" << std::string(std::strlen(r.title) + 8, '=') << "\n\n";
    Indent(o, r.body, 0);
    o << "\n(Every recipe: `reverseme help <verb>` explains a step's options and output.)\n";
}

// ---- apropos: offline ranked search ------------------------------------------------------
struct Hit { int score; std::string kind, id, title, how; };

// 2 = the word itself, 1 = a longer/shorter form (vtable ~ vtables, call ~ calls), 0 = no.
static int WordIn(const std::set<std::string>& toks, const std::string& w) {
    if (toks.count(w)) return 2;
    for (const auto& t : toks) {
        if (w.size() >= 4 && t.size() > w.size() && t.compare(0, w.size(), w) == 0) return 1;   // vtable -> vtables
        if (t.size() >= 4 && w.size() > t.size() && w.size() - t.size() <= 2 && w.compare(0, t.size(), t) == 0) return 1;
    }
    return 0;
}
static bool StopWord(const std::string& w) {
    static const std::set<std::string> k = {"a","an","the","to","of","in","on","for","and","or","by","is","it",
        "its","with","from","this","that","what","how","do","does","i","my","me","x","can","get","use","which"};
    return k.count(w) > 0;
}
static std::set<std::string> TokSet(std::initializer_list<const char*> parts) {
    std::set<std::string> s;
    for (const char* p : parts) for (auto& w : Words(p ? p : "")) s.insert(w);
    return s;
}
// Score one item: fields are (text, weight); every query word must match some field.
static int ScoreItem(const std::vector<std::string>& q, const std::vector<std::pair<std::set<std::string>, int>>& fields, bool& all) {
    int score = 0; all = true;
    for (const auto& w : q) {
        int best = 0;
        for (const auto& f : fields) {
            int m = WordIn(f.first, w);
            best += m == 2 ? f.second * 5 : m == 1 ? f.second * 2 : 0;   // a near form counts 40%
        }
        if (!best) all = false;
        score += best;
    }
    return score;
}

// Extra words people type when they look for a verb (apropos only; never printed).
static const char* VerbKeywords(const char* verb) {
    static const std::map<std::string, const char*> k = {
        {"callers", "who calls caller callers called incoming xrefs references users this function"},
        {"callargs", "call arguments argument values memset memcpy length size variable constant tainted abstract symbolic"},
        {"symeq", "symbolic equivalence equivalent compare diff differential prove proof same identical rebuilt recompiled clone functions formulas paths"},
        {"callees", "outgoing call called functions made"},
        {"comment", "comment note annotate remark eol end of line instruction address explain line"},
        {"comments", "list comments notes annotations imported ida ghidra"},
        {"numfmt", "number format radix hex decimal signed char character binary display convert representation operand"},
        {"team", "team collaborate collaboration share sync shared names server members idb teams lumina multi user"},
        {"team-server", "team server collaboration host self-hosted members users tokens roles"},
        {"pool", "shared names share team lumina bsim database names across builds binaries patch library port transfer collaborate"},
        {"typediff", "compare types two builds update patch offsets moved fields changed structs classes enum unreal unity il2cpp mod broke vtable slot"},
        {"protobuf", "protocol buffers proto protoc grpc message schema descriptor filedescriptorproto definitions extract pbtk"},
        {"il2cpp", "unity il2cpp game c# csharp gameassembly global-metadata.dat metadata classes methods fields offsets dumper"},
        {"delphi", "delphi free pascal lazarus object pascal borland embarcadero vcl dfm form forms event handler onclick vmt classes rtti published"},
        {"go", "golang go binary pclntab stripped function names goroutine runtime gosym types structs interfaces itab source lines"},
        {"rust", "rust rustc cargo crate crates versions dependencies panic location source file line stripped"},
        {"lua", "lua luac luajit bytecode script game disassemble 5.1 5.2 5.3 5.4 5.5"},
        {"elf", "linux android so shared object arm aarch64 mips firmware embedded disassemble"},
        {"emulate", "emulate emulator run execute unicorn simulate inputs arguments what does it return writes concrete"},
        {"behaves", "behaviour behavior recognise identify library functions stripped no symbols different compiler optimisation match names emulate fingerprint similarity bsim fnprint"},
        {"calltree", "call tree hierarchy graph"},
        {"callpath", "path from reach chain route how gets"},
        {"xref", "who calls references uses call sites xrefs cross-references"},
        {"entry", "which function contains address where owner containing start"},
        {"addr", "convert address rva va file offset where section"},
        {"funcs", "find function name list search names lookup"},
        {"findstr", "string text message log error find references uses"},
        {"strings", "string text literal list hidden obfuscated encoded encrypted decoded stack strings"},
        {"func", "decompile pseudocode source read code disassembly"},
        {"explain", "summary overview understand what does do"},
        {"digest", "find search functions behaviour traits filter where"},
        {"fieldwrite", "struct field member offset write writes store who"},
        {"fieldread", "struct field member offset read reads load who"},
        {"fieldio", "struct field member offset read write who access"},
        {"ripxref", "global variable address references who uses"},
        {"xrefdata", "global variable address references who uses data"},
        {"dataxref", "global table pointer data references"},
        {"readstatic", "read bytes memory dump hex pointer value"},
        {"bytesearch", "search bytes pattern signature hex value constant find"},
        {"class", "class c++ inheritance base derived methods virtual"},
        {"classes", "class c++ list rtti"},
        {"vtable", "virtual methods slots table"},
        {"vcalls", "virtual call indirect target resolve"},
        {"cases", "switch case jump table enum handled dispatch"},
        {"callsites", "arguments values passed parameters constant"},
        {"reach", "dead unused reachable orphan stripped"},
        {"guards", "conditions why nothing happen precondition"},
        {"slice", "only relevant lines depends affects dataflow where value comes from backward forward program slicing"},
        {"names", "rename names import export ida ghidra symbols"},
        {"label", "rename name function set"},
        {"tag", "note comment annotate record"},
        {"tagdefs", "struct size layout tag halo fields"},
        {"types", "struct type layout prototype size"},
        {"script", "batch many queries file automate"},
        {"compare", "ida ghidra quality correct check accuracy"},
        {"builddiff", "two builds versions diff match port names"},
        {"sections", "pe sections layout segments"},
        {"imports", "imported api dll functions iat"},
        {"exports", "exported api functions"},
        {"resources", "pe resource version info manifest icon rich header toolchain stringtable file version company"},
        {"attach", "live process running game debugger"},
        {"hook", "log calls arguments live trace"},
        {"bp", "breakpoint debugger watchpoint pause"},
        {"crash", "crash dump minidump dmp exception"},
    };
    auto it = k.find(verb);
    return it == k.end() ? "" : it->second;
}

static std::vector<Hit> Search(const std::vector<std::string>& q, bool recipesOnly = false) {
    std::vector<Hit> and_, or_;
    auto add = [&](int s, bool all, Hit h) { if (s <= 0) return; h.score = s; (all ? and_ : or_).push_back(h); };
    bool all = false;
    if (!recipesOnly) for (const auto& v : Verbs()) {
        std::string an = std::string(v.name) + " " + v.aliases;
        int s = ScoreItem(q, {{TokSet({v.name}), 30}, {TokSet({v.aliases}), 20}, {TokSet({VerbKeywords(v.name)}), 12}, {TokSet({v.summary}), 10},
                              {TokSet({v.synopsis, v.options}), 3}, {TokSet({v.description, v.output, v.args}), 1},
                              {TokSet({v.examples}), 1}}, all);
        add(s, all, {0, "verb", v.name, v.summary, std::string("reverseme help ") + v.name});
    }
    for (const auto& r : Recipes()) {
        int s = ScoreItem(q, {{TokSet({r.id}), 15}, {TokSet({r.title}), 12}, {TokSet({r.keywords}), 8}, {TokSet({r.body}), 1}}, all);
        add(s, all, {0, "howto", r.id, r.title, std::string("reverseme howto ") + r.id});
    }
    if (!recipesOnly) {
        for (const auto& t : Topics()) {
            int s = ScoreItem(q, {{TokSet({t.id}), 20}, {TokSet({t.title}), 10}, {TokSet({t.body}), 1}}, all);
            add(s, all, {0, "topic", t.id, t.title, std::string("reverseme help ") + t.id});
        }
        for (const auto& e : EnvVars()) {
            int s = ScoreItem(q, {{TokSet({e.name}), 20}, {TokSet({e.group}), 4}, {TokSet({e.text}), 2}}, all);
            add(s, all, {0, "env", e.name, e.text, "reverseme help environment"});
        }
    }
    std::vector<Hit>& r = and_.empty() ? or_ : and_;
    std::stable_sort(r.begin(), r.end(), [](const Hit& a, const Hit& b) { return a.score > b.score; });
    return r;
}

static void PrintHits(std::ostream& o, const std::vector<Hit>& hits, size_t max) {
    for (size_t i = 0; i < hits.size() && i < max; ++i) {
        const Hit& h = hits[i];
        std::string title = Lines(h.title.c_str()).empty() ? "" : Lines(h.title.c_str())[0];
        if (title.size() > 58) title = title.substr(0, 55) + "...";
        std::string id = h.id;
        o << "  " << h.kind << std::string(7 - std::min<size_t>(h.kind.size(), 6), ' ')
          << id << std::string(id.size() < 22 ? 22 - id.size() : 1, ' ') << title << "\n"
          << std::string(9, ' ') << "-> " << h.how << "\n";
    }
}

int RunApropos(int argc, char** argv) {
    // `apropos <words>` and `help search <words>` both land here with the words from argv[2].
    std::vector<std::string> q;
    for (int i = 2; i < argc; ++i) for (auto& w : Words(argv[i])) q.push_back(w);
    { std::vector<std::string> k; for (auto& w : q) if (!StopWord(w)) k.push_back(w); if (!k.empty()) q.swap(k); }
    if (q.empty()) {
        std::fprintf(stderr, "usage: reverseme apropos <word> [word...]\n  e.g. reverseme apropos vtable slot\n"
                             "see `reverseme help apropos`\n");
        return 2;
    }
    auto hits = Search(q);
    std::ostringstream o;
    if (hits.empty()) {
        o << "nothing in the help mentions";
        for (auto& w : q) o << " '" << w << "'";
        o << ".\nTry fewer or other words, `reverseme help` (all verbs) or `reverseme howto` (recipes).\n";
        std::fputs(o.str().c_str(), stdout);
        return 1;
    }
    o << "// apropos";
    for (auto& w : q) o << " " << w;
    o << ": " << hits.size() << " match(es), best first" << (hits.size() > 20 ? " (top 20)" : "") << "\n";
    PrintHits(o, hits, 20);
    std::fputs(o.str().c_str(), stdout);
    return 0;
}

// ---- pager ------------------------------------------------------------------------------
// Long text goes through $PAGER (default `less -R`) when stdout is a terminal; plain otherwise.
static void Page(const std::string& text, bool noPager) {
#ifndef _WIN32
    if (!noPager && isatty(1)) {
        const char* p = std::getenv("PAGER");
        std::string cmd = (p && *p) ? p : "less -R";
        std::fflush(stdout);
        void (*old)(int) = std::signal(SIGPIPE, SIG_IGN);   // quitting the pager early is not an error
        if (FILE* f = popen(cmd.c_str(), "w")) {
            std::fwrite(text.data(), 1, text.size(), f);
            int st = pclose(f);
            std::signal(SIGPIPE, old);
            if (st != -1 && !(WIFEXITED(st) && WEXITSTATUS(st) == 127)) return;   // 127: pager not found
        } else std::signal(SIGPIPE, old);
    }
#else
    (void)noPager;
#endif
    std::fwrite(text.data(), 1, text.size(), stdout);
}

// ---- generated references: markdown + man ------------------------------------------------
static void Fence(std::ostream& o, const char* s) { o << "```\n"; Indent(o, s, 0); o << "```\n"; }

static void Markdown(std::ostream& o) {
    o << "# ReverseMe command reference\n\n"
         "Generated by `reverseme help --markdown` (reverseme " RM_VERSION_STR "). Do not edit by hand:\n"
         "change `src/help/` and regenerate. The same text is printed by `reverseme help <verb>`,\n"
         "`reverseme help <topic>` and `reverseme howto <recipe>`.\n\n## Contents\n\n";
    for (const auto& c : kCategories) {
        o << "- **" << c.title << "**:";
        for (const auto& v : Verbs()) if (!std::strcmp(v.category, c.id)) o << " [" << v.name << "](#" << v.name << ")";
        o << "\n";
    }
    o << "- **Concepts**:";
    for (const auto& t : Topics()) o << " [" << t.id << "](#topic-" << t.id << ")";
    o << "\n- **Recipes**:";
    for (const auto& r : Recipes()) o << " [" << r.id << "](#howto-" << r.id << ")";
    o << "\n";
    for (const auto& c : kCategories) {
        o << "\n## " << c.title << "\n\n" << c.blurb << ".\n";
        for (const auto& v : Verbs()) {
            if (std::strcmp(v.category, c.id)) continue;
            o << "\n<a id=\"" << v.name << "\"></a>\n### " << v.name << "\n\n" << v.summary << ".";
            if (!Empty(v.aliases)) o << " Aliases: `" << v.aliases << "`.";
            o << " Platforms: " << (Empty(v.platforms) ? "all" : v.platforms) << ".\n\n";
            Fence(o, v.synopsis);
            if (!Empty(v.args))        { o << "\n**Arguments**\n\n"; Fence(o, v.args); }
            if (!Empty(v.options))     { o << "\n**Options**\n\n"; Fence(o, v.options); }
            if (!Empty(v.description)) { o << "\n**Description**\n\n"; Fence(o, v.description); }
            if (!Empty(v.output))      { o << "\n**Output**\n\n"; Fence(o, v.output); }
            if (!Empty(v.examples))    { o << "\n**Examples**\n\n"; Fence(o, v.examples); }
            if (!Empty(v.see_also))    o << "\nSee also: " << SeeAlsoText(v.see_also) << ".\n";
        }
    }
    o << "\n## Concepts\n";
    for (const auto& t : Topics()) {
        o << "\n<a id=\"topic-" << t.id << "\"></a>\n### " << t.title << " (`help " << t.id << "`)\n\n";
        std::ostringstream b; PrintTopic(b, t);
        std::string s = b.str(); size_t p = s.find("\n\n"); Fence(o, p == std::string::npos ? s.c_str() : s.c_str() + p + 2);
    }
    o << "\n## Recipes\n";
    for (const auto& r : Recipes()) {
        o << "\n<a id=\"howto-" << r.id << "\"></a>\n### " << r.title << " (`howto " << r.id << "`)\n\n";
        Fence(o, r.body);
    }
}

static void ManText(std::ostream& o, const char* s) {   // a preformatted block, roff-escaped
    o << ".nf\n";
    for (auto l : Lines(s)) {
        std::string e;
        for (char c : l) { if (c == '\\') e += "\\e"; else e += c; }
        if (!e.empty() && (e[0] == '.' || e[0] == '\'')) e = "\\&" + e;
        o << e << "\n";
    }
    o << ".fi\n";
}

static void Man(std::ostream& o) {
    o << ".\\\" Generated by `reverseme help --man`. Do not edit: change src/help/ and regenerate.\n"
         ".TH REVERSEME 1 \"" RM_DATE_STR "\" \"reverseme " RM_VERSION_STR "\" \"User Commands\"\n"
         ".SH NAME\nreverseme \\- offline reverse engineering of Windows x64 PE files\n"
         ".SH SYNOPSIS\n.B reverseme\n.I verb module target\n[\\fIoptions\\fR]\n.br\n"
         ".B reverseme help\n[\\fIverb\\fR|\\fItopic\\fR]\n.br\n.B reverseme howto\n[\\fIrecipe\\fR]\n.br\n"
         ".B reverseme apropos\n.I words\n"
         ".SH DESCRIPTION\n"
         "reverseme reads a Windows x64 .exe or .dll from disk and answers questions about it:\n"
         "which functions exist, what one does (decompiled to C), who calls it, which data it\n"
         "touches, how it is reached, which classes and switch cases it has. The Linux and Windows\n"
         "builds can also attach to a running process. Everything below is also printed by the\n"
         "program itself: \\fBreverseme help\\fR, \\fBreverseme help\\fR \\fIverb\\fR,\n"
         "\\fBreverseme help topics\\fR, \\fBreverseme howto\\fR, \\fBreverseme apropos\\fR \\fIwords\\fR.\n";
    for (const auto& c : kCategories) {
        bool any = false;
        for (const auto& v : Verbs()) if (!std::strcmp(v.category, c.id)) any = true;
        if (!any) continue;
        o << ".SH \"" << c.title << "\"\n";
        for (const auto& v : Verbs()) {
            if (std::strcmp(v.category, c.id)) continue;
            o << ".SS " << v.name << "\n" << v.summary << ".";
            if (!Empty(v.aliases)) o << " Aliases: " << v.aliases << ".";
            o << " Platforms: " << (Empty(v.platforms) ? "all" : v.platforms) << ".\n.PP\n";
            ManText(o, v.synopsis);
            auto sec = [&](const char* h, const char* s) { if (!Empty(s)) { o << ".PP\n\\fB" << h << "\\fR\n"; ManText(o, s); } };
            sec("Arguments", v.args); sec("Options", v.options); sec("Description", v.description);
            sec("Output", v.output); sec("Examples", v.examples);
            if (!Empty(v.see_also)) o << ".PP\nSee also: " << SeeAlsoText(v.see_also) << ".\n";
        }
    }
    o << ".SH CONCEPTS\n";
    for (const auto& t : Topics()) {
        if (!std::strcmp(t.id, "environment")) continue;
        o << ".SS \"" << t.title << "\"\n"; ManText(o, t.body);
    }
    o << ".SH ENVIRONMENT\n";
    for (const auto& e : EnvVars()) { o << ".TP\n.B " << e.name << "\n"; ManText(o, e.text); }
    o << ".SH RECIPES\nStep-by-step recipes, printed by \\fBreverseme howto\\fR \\fIid\\fR:\n";
    for (const auto& r : Recipes()) o << ".TP\n.B " << r.id << "\n" << r.title << "\n";
    o << ".SH FILES\n.TP\n.B .reverseme/\nthe store: annotations/ (names, tags), cache/ (analysis index),\n"
         "profile and dllpaths.txt (where modules live). See \\fBreverseme help store\\fR.\n";
}

// ---- selfcheck: the registry against the dispatcher and the environment reads -------------
static bool IsHelpRef(const std::string& t) {
    if (t.rfind("topic:", 0) == 0) return FindTopic(t.substr(6)) != nullptr;
    if (t.rfind("howto:", 0) == 0) return FindRecipe(t.substr(6)) != nullptr;
    return FindVerb(t) != nullptr;
}
// Every command-looking "reverseme <verb>" in a text block must name a documented verb. A
// command is an occurrence at the start of a line in examples/synopsis (`atLineStart`), on a
// line indented by 2+ spaces, after a backtick, or after "$ ". Prose ("reverseme reads ...")
// is not checked.
static void CheckCommands(const std::string& where, const char* text, std::vector<std::string>& fails,
                          bool atLineStart = false) {
    const std::string s = text ? text : "";
    for (size_t p = 0; (p = s.find("reverseme ", p)) != std::string::npos; p += 10) {
        size_t ls = s.rfind('\n', p == 0 ? 0 : p - 1);
        ls = (ls == std::string::npos || p == 0) ? 0 : ls + 1;
        if (p == 0) ls = 0;
        const std::string pre = s.substr(ls, p - ls);
        const bool spaces = pre.find_first_not_of(' ') == std::string::npos;
        bool cmd = (spaces && pre.size() >= 2) || (spaces && atLineStart) ||
                   (!pre.empty() && pre.back() == '`') || (pre.size() >= 2 && pre.compare(pre.size() - 2, 2, "$ ") == 0);
        if (!cmd) continue;
        size_t b = p + 10, e = b;
        while (e < s.size() && !std::isspace((unsigned char)s[e]) && s[e] != '`' && s[e] != ')' && s[e] != ',') ++e;
        std::string verb = s.substr(b, e - b);
        if (verb.empty() || verb[0] == '<' || verb[0] == '.' || std::isdigit((unsigned char)verb[0]) ||
            verb.rfind("__", 0) == 0 || verb == "--version" || verb == "version") continue;
        if (!FindVerb(verb)) fails.push_back(where + ": command 'reverseme " + verb + "' names no documented verb");
    }
}

static int SelfCheck() {
    std::vector<std::string> fails, warns;
    std::set<std::string> dispatched;
    for (const char* const* p = kDispatchVerbs; *p; ++p) if (std::strncmp(*p, "__", 2) != 0) dispatched.insert(*p);
    std::map<std::string, std::string> owner;   // spelling -> entry
    for (const auto& v : Verbs()) {
        std::vector<std::string> sp = Split(v.aliases); sp.insert(sp.begin(), v.name);
        for (const auto& s : sp) {
            if (owner.count(s)) fails.push_back("'" + s + "' is listed by both " + owner[s] + " and " + v.name);
            owner[s] = v.name;
            if (!dispatched.count(s)) fails.push_back(std::string(v.name) + ": '" + s + "' is documented but the dispatcher does not accept it");
        }
        const std::string w = std::string("verb ") + v.name;
        if (!FindCategory(v.category)) fails.push_back(w + ": unknown category '" + v.category + "'");
        if (Empty(v.summary)) fails.push_back(w + ": no summary");
        if (Empty(v.description)) fails.push_back(w + ": no description");
        if (Empty(v.output)) fails.push_back(w + ": no OUTPUT section");
        if (Empty(v.examples)) fails.push_back(w + ": no examples");
        for (const auto& l : Lines(v.synopsis))
            if (l.rfind("reverseme ", 0) != 0 && !l.empty() && l[0] != ' ') fails.push_back(w + ": synopsis line does not start with 'reverseme ': " + l);
        for (const auto& t : Split(v.see_also)) if (!IsHelpRef(t)) fails.push_back(w + ": see-also '" + t + "' resolves to nothing");
        CheckCommands(w + " synopsis", v.synopsis, fails, true);
        CheckCommands(w + " examples", v.examples, fails, true);
        CheckCommands(w + " description", v.description, fails);
        for (const char* f : {v.synopsis, v.args, v.options, v.description, v.output, v.examples})
            if (f && std::strstr(f, "ReverseMe.exe")) fails.push_back(w + ": says ReverseMe.exe (the program is `reverseme`)");
    }
    for (const auto& d : dispatched) if (!owner.count(d)) fails.push_back("dispatcher verb '" + d + "' has no help entry (add it to src/help/)");
    std::set<std::string> ids;
    for (const auto& t : Topics()) {
        if (!ids.insert(t.id).second || FindVerb(t.id)) fails.push_back(std::string("topic ") + t.id + ": id collides with another topic or a verb");
        CheckCommands(std::string("topic ") + t.id, t.body, fails);
    }
    for (const auto& r : Recipes()) {
        if (FindRecipe(r.id) != &r) fails.push_back(std::string("recipe ") + r.id + ": duplicate id");
        CheckCommands(std::string("recipe ") + r.id, r.body, fails);
        if (!std::strstr(r.body, "reverseme ")) fails.push_back(std::string("recipe ") + r.id + ": has no command");
    }
    std::set<std::string> envDoc;
    for (const auto& e : EnvVars()) envDoc.insert(e.name);
    std::set<std::string> envRead;
    for (const char* const* p = kEnvReads; *p; ++p) envRead.insert(*p);
    for (const auto& e : envRead) if (!envDoc.count(e)) fails.push_back("environment variable " + e + " is read by the code but not documented (src/help/HelpEnv.cpp)");
    for (const auto& e : envDoc) if (!envRead.count(e)) warns.push_back("environment variable " + e + " is documented but no getenv() for it was found");
    for (const auto& w : warns) std::printf("WARN  %s\n", w.c_str());
    for (const auto& f : fails) std::printf("FAIL  %s\n", f.c_str());
    std::printf("// help selfcheck: %zu verbs (%zu spellings, %zu dispatched), %zu topics, %zu recipes, "
                "%zu env vars (%zu read by the code): %zu failure(s), %zu warning(s)\n",
                Verbs().size(), owner.size(), dispatched.size(), Topics().size(), Recipes().size(),
                envDoc.size(), envRead.size(), fails.size(), warns.size());
    return fails.empty() ? 0 : 1;
}

// ---- entry points -----------------------------------------------------------------------
static void Out(const std::ostringstream& o) { std::fputs(o.str().c_str(), stdout); }

static int NoSuchHelp(const std::string& what) {
    std::fprintf(stderr, "reverseme: no verb, topic or recipe called '%s'.\n", what.c_str());
    auto s = Suggest(what);
    if (!s.empty()) {
        std::fprintf(stderr, "did you mean:");
        for (auto& x : s) std::fprintf(stderr, "  %s", x.c_str());
        std::fprintf(stderr, "\n");
    }
    auto hits = Search(Words(what));
    if (!hits.empty()) {
        std::ostringstream o; o << "help text that mentions it:\n"; PrintHits(o, hits, 5);
        std::fputs(o.str().c_str(), stderr);
    }
    std::fprintf(stderr, "`reverseme help` lists every verb, `reverseme help topics` the concepts, "
                         "`reverseme howto` the recipes.\n");
    return 2;
}

int RunHelp(int argc, char** argv) {
    std::ostringstream o;
    if (argc < 3) { PrintVerbList(o); Out(o); return 0; }
    const std::string a = argv[2];
    if (a == "--selfcheck") return SelfCheck();
    if (a == "--markdown") { Markdown(o); Out(o); return 0; }
    if (a == "--man") { Man(o); Out(o); return 0; }
    if (a == "--list") {   // machine-readable: every accepted spelling -> its entry
        for (const auto& v : Verbs()) {
            o << v.name << "\t" << v.name << "\t" << v.category << "\n";
            for (const auto& al : Split(v.aliases)) o << al << "\t" << v.name << "\t" << v.category << "\n";
        }
        Out(o); return 0;
    }
    if (a == "--help" || a == "-h") { PrintVerb(o, *FindVerb("help")); Out(o); return 0; }
    if (a == "search") return RunApropos(argc - 1, argv + 1);
    if (a == "topics" || a == "concepts") { PrintTopicList(o); Out(o); return 0; }
    if (a == "recipes") { PrintRecipeList(o); Out(o); return 0; }
    if (a == "env" || a == "environment" || a == "variables") { PrintTopic(o, *FindTopic("environment")); Out(o); return 0; }
    if (const VerbDoc* v = FindVerb(a)) { PrintVerb(o, *v); Out(o); return 0; }
    if (const Topic* t = FindTopic(a)) { PrintTopic(o, *t); Out(o); return 0; }
    if (const Recipe* r = FindRecipe(a)) { PrintRecipe(o, *r); Out(o); return 0; }
    if (const Category* c = FindCategory(a)) {
        o << c->title << "  (" << c->blurb << ")\n";
        for (const auto& v : Verbs()) if (!std::strcmp(v.category, c->id)) {
            std::string n = v.name; o << "  " << n << std::string(n.size() < 15 ? 15 - n.size() : 1, ' ') << v.summary << "\n"; }
        Out(o); return 0;
    }
    return NoSuchHelp(a);
}

int RunHowto(int argc, char** argv) {
    std::ostringstream o;
    if (argc < 3) { PrintRecipeList(o); Out(o); return 0; }
    if (argc == 3) {
        if (const Recipe* r = FindRecipe(argv[2])) { PrintRecipe(o, *r); Out(o); return 0; }
    }
    std::vector<std::string> q;
    for (int i = 2; i < argc; ++i) for (auto& w : Words(argv[i])) q.push_back(w);
    { std::vector<std::string> k; for (auto& w : q) if (!StopWord(w)) k.push_back(w); if (!k.empty()) q.swap(k); }
    auto hits = Search(q, /*recipesOnly*/true);
    if (hits.empty()) {
        std::fprintf(stderr, "no recipe matches. `reverseme howto` lists them all; `reverseme apropos <words>` "
                             "searches verbs and topics too.\n");
        return 1;
    }
    if (hits.size() == 1 || hits[0].score >= 2 * hits[1].score) {   // one clear winner: show it
        PrintRecipe(o, *FindRecipe(hits[0].id));
        if (hits.size() > 1) { o << "\nOther recipes that match:\n"; std::vector<Hit> rest(hits.begin() + 1, hits.end()); PrintHits(o, rest, 4); }
        Out(o); return 0;
    }
    o << "recipes that match (best first); `reverseme howto <id>` prints one:\n";
    PrintHits(o, hits, 10);
    Out(o); return 0;
}

int RunDocs(int argc, char** argv) {
    bool noPager = false; std::string name;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--no-pager" || a == "-P") noPager = true;
        else if (name.empty()) name = a;
    }
    std::ostringstream o;
    if (name.empty()) {
        o << "Guides built into this binary. `reverseme docs <name>` prints one "
             "(through $PAGER / less -R on a terminal; --no-pager for plain output).\n\n";
        for (size_t i = 0; i < kEmbeddedDocsN; ++i) {
            std::string n = kEmbeddedDocs[i].name;
            o << "  " << n << std::string(n.size() < 12 ? 12 - n.size() : 1, ' ') << kEmbeddedDocs[i].title << "\n";
        }
        o << "  commands    Command reference (every verb, topic and recipe; = help --markdown)\n";
        Out(o); return 0;
    }
    std::string n = Lower(name);
    if (n.size() > 3 && n.compare(n.size() - 3, 3, ".md") == 0) n.resize(n.size() - 3);
    if (n == "commands") { Markdown(o); Page(o.str(), noPager); return 0; }
    for (size_t i = 0; i < kEmbeddedDocsN; ++i)
        if (n == kEmbeddedDocs[i].name) { Page(kEmbeddedDocs[i].text, noPager); return 0; }
    std::fprintf(stderr, "reverseme: no built-in document '%s'. `reverseme docs` lists them.\n", name.c_str());
    return 2;
}

int UnknownSub(const char* verb, const std::string& sub, const std::vector<std::string>& subs, const char* synopsis) {
    const std::string w = Lower(sub);
    std::vector<std::pair<size_t, std::string>> c;
    size_t best = (size_t)-1; std::string nearest;
    for (const auto& k : subs) {
        size_t d = EditDistance(w, Lower(k));
        if (d < best) { best = d; nearest = k; }
        bool close = d <= (w.size() <= 4 ? 1u : 2u) || (w.size() >= 3 && Lower(k).find(w) != std::string::npos);
        if (close) c.push_back({ d, k });
    }
    std::sort(c.begin(), c.end());
    std::string sug;
    for (size_t i = 0; i < c.size() && i < 3; ++i) sug += (i ? ", " : "") + c[i].second;
    if (sug.empty()) sug = nearest;
    std::fprintf(stderr, "reverseme %s: unknown subcommand '%s' for %s; did you mean: %s?\n", verb, sub.c_str(), verb, sug.c_str());
    std::fprintf(stderr, "usage: %s   (`reverseme help %s` for the full entry)\n", synopsis, verb);
    return 2;
}

bool MaybeVerbHelp(int argc, char** argv, int& rc) {
    if (argc < 3) return false;
    const std::string cmd = argv[1];
    if (cmd == "help" || cmd == "--help" || cmd == "-h") return false;   // RunHelp handles its own
    const VerbDoc* v = FindVerb(cmd);
    if (!v) return false;
    bool ask = false;
    for (int i = 2; i < argc; ++i) if (!std::strcmp(argv[i], "--help") || !std::strcmp(argv[i], "-h")) ask = true;
    if (!ask) return false;
    std::ostringstream o; PrintVerb(o, *v); Out(o);
    rc = 0;
    return true;
}

int UsageHint(const char* verb) {
    const VerbDoc* v = FindVerb(verb ? verb : "");
    std::fprintf(stderr, "see `reverseme help %s` for the arguments, options, output and examples.\n", v ? v->name : verb);
    return 2;
}

int UsageError(const char* verb) {
    const VerbDoc* v = FindVerb(verb ? verb : "");
    if (!v) return UnknownVerb(verb);
    std::fprintf(stderr, "reverseme %s: missing or wrong arguments.\nusage:\n", v->name);
    for (const auto& l : Lines(v->synopsis)) std::fprintf(stderr, "  %s\n", l.c_str());
    return UsageHint(v->name);
}

int UnknownVerb(const char* verb) {
    const std::string w = verb ? verb : "";
    std::fprintf(stderr, "reverseme: unknown command '%s'.\n", w.c_str());
    const std::string lw = Lower(w);
    if (lw.size() > 4 && (lw.compare(lw.size() - 4, 4, ".dll") == 0 || lw.compare(lw.size() - 4, 4, ".exe") == 0))
        std::fprintf(stderr, "the verb comes first: reverseme <verb> %s ...   (e.g. reverseme funcs %s)\n", w.c_str(), w.c_str());
    auto s = Suggest(w, /*verbsOnly*/false);
    if (!s.empty()) {
        std::fprintf(stderr, "did you mean:");
        for (auto& x : s) std::fprintf(stderr, "  %s", x.c_str());
        std::fprintf(stderr, "\n");
    }
    std::fprintf(stderr, "`reverseme help` lists every verb; `reverseme apropos <word>` searches the help.\n");
    return 2;
}

} // namespace rmhelp
