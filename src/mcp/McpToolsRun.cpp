// McpToolsRun.cpp -- tools/call: argument checking, the command line each tool
// runs, and turning the child's output into an MCP CallToolResult (structured
// JSON for --json verbs, paged text otherwise, isError + the CLI's message on
// failure). list_modules is answered in-process (it only reads two small files
// and lists directories).
#include "mcp/McpInternal.h"
#include "StoreAnchor.h"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <sstream>

namespace rmmcp {

namespace {

// What one tool call runs and how its output is presented.
struct Plan {
    std::vector<std::string> argv;   // verb + arguments (the executable is added by RunSelf)
    bool json = false;               // stdout is one JSON document
    std::string tempFile;            // removed after the run (types_apply records)
};

struct Page { long long limit = 100, offset = 0; };

long long IntArg(const Value& a, const char* k, long long d) {
    const Value& v = a[k];
    return v.isNum() ? (long long)v.n : d;
}
bool BoolArg(const Value& a, const char* k) { return a[k].boolean(false); }

// A value that lands in a positional slot must not read as a flag (no option
// injection through `function: "--dll=..."`) and must be a single line.
bool Safe(const std::string& v, const char* k, std::string& err) {
    if (!v.empty() && v[0] == '-') { err = std::string("`") + k + "` may not start with '-': " + v; return false; }
    if (v.find('\n') != std::string::npos || v.find('\0') != std::string::npos) {
        err = std::string("`") + k + "` must be one line"; return false; }
    return true;
}
// Models mix up `function`, `target` and `address`. Each takes a name, an RVA or a VA, so any of them will do when the one
// this tool asks for is missing. Not `name`: in names_set that is the new name.
const Value& SameThing(const Value& a, const std::string& k) {
    static const char* const group[] = { "function", "target", "address" };
    if (k == "function" || k == "target" || k == "address")
        for (const char* g : group) if (k != g && a[g].isStr() && !a[g].s.empty()) return a[g];
    return a[k.c_str()];
}
bool Need(const Value& a, const char* k, std::string& out, std::string& err) {
    const Value& v = a[k].isNull() ? SameThing(a, k) : a[k];
    if (v.isNum()) { err = std::string("`") + k + "` must be a string, e.g. \"0x180001A30\""; return false; }
    if (!v.isStr() || v.s.empty()) { err = std::string("missing required string argument `") + k + "`"; return false; }
    out = v.s;
    return Safe(out, k, err);
}
bool Opt(const Value& a, const char* k, std::string& out, std::string& err) {
    const Value& v = a[k];
    out.clear();
    if (v.isNull()) return true;
    if (!v.isStr()) { err = std::string("`") + k + "` must be a string"; return false; }
    out = v.s;
    return out.empty() || Safe(out, k, err);
}
bool StrList(const Value& a, const char* k, std::vector<std::string>& out, std::string& err, bool checkSafe) {
    const Value& v = a[k];
    out.clear();
    if (v.isNull()) return true;
    if (!v.isArr()) { err = std::string("`") + k + "` must be an array of strings"; return false; }
    for (const auto& e : v.a) {
        if (!e.isStr()) { err = std::string("`") + k + "` must contain only strings"; return false; }
        if (checkSafe && !Safe(e.s, k, err)) return false;
        out.push_back(e.s);
    }
    return true;
}

Value TextBlock(const std::string& s) {
    Object o; o["type"] = Value("text"); o["text"] = Value(s);
    return Value(o);
}
Value ErrorResult(const std::string& msg) {
    Object r; r["content"] = Value(Array{ TextBlock(msg) }); r["isError"] = Value(true);
    return Value(r);
}

} // namespace

// ---- list_modules (in-process) ----------------------------------------------
namespace {

std::string U8(const std::filesystem::path& p) { auto s = p.u8string(); return std::string(s.begin(), s.end()); }
std::string BaseName(const std::string& p) {
    size_t s = p.find_last_of("/\\");
    return s == std::string::npos ? p : p.substr(s + 1);
}
bool IsPeName(const std::string& n) {
    std::string l = n;
    for (auto& c : l) c = (char)std::tolower((unsigned char)c);
    auto ends = [&](const char* x) { size_t k = std::strlen(x); return l.size() > k && l.compare(l.size() - k, k, x) == 0; };
    return ends(".dll") || ends(".exe") || ends(".sys") || ends(".ocx") || ends(".efi");
}

Value ListModules() {
    namespace fs = std::filesystem;
    Array mods;
    std::set<std::string> seen;   // lower-cased basename: the first source wins, as in the CLI
    auto add = [&](const std::string& path, const char* source) {
        std::string bn = BaseName(path), key = bn;
        for (auto& c : key) c = (char)std::tolower((unsigned char)c);
        if (bn.empty() || !seen.insert(key).second) return;
        std::error_code ec;
        Object m;
        m["module"] = Value(bn); m["path"] = Value(path); m["source"] = Value(source);
        m["exists"] = Value(fs::is_regular_file(FsPath(path), ec));
        mods.push_back(Value(m));
    };
    // 1. the profile (REVERSEME_PROFILE, else the store's profile), `dll=<path>` lines
    std::string prof;
    if (const char* e = std::getenv("REVERSEME_PROFILE"); e && *e) prof = e;
    else for (const std::string& c : { std::string(".reverseme/profile"), rmstore::SubDir("profile") }) {
        std::error_code ec;
        if (fs::is_regular_file(FsPath(c), ec)) { prof = c; break; }
    }
    if (!prof.empty()) {
        std::ifstream f(FsPath(prof)); std::string l;
        while (std::getline(f, l)) {
            while (!l.empty() && (l.back() == '\r' || l.back() == ' ')) l.pop_back();
            if (l.rfind("dll=", 0) == 0) add(l.substr(4), "profile");
        }
    }
    // 2. dllpaths.txt: `<basename>\t<path>` lines remembered from --dll
    { std::ifstream f(FsPath(rmstore::SubDir("dllpaths.txt"))); std::string l;
      while (std::getline(f, l)) {
          while (!l.empty() && l.back() == '\r') l.pop_back();
          size_t tab = l.find('\t');
          if (tab != std::string::npos) add(l.substr(tab + 1), "dllpaths");
      } }
    // 3. REVERSEME_DLL_ROOTS, two directory levels deep (the CLI's search depth)
    if (const char* r = std::getenv("REVERSEME_DLL_ROOTS"); r && *r) {
#ifdef _WIN32
        const char sep = ';';
#else
        const char sep = ':';
#endif
        std::stringstream ss(r); std::string root;
        while (std::getline(ss, root, sep)) {
            if (root.empty()) continue;
            std::error_code ec;
            for (auto it = fs::recursive_directory_iterator(FsPath(root), fs::directory_options::skip_permission_denied, ec);
                 !ec && it != fs::recursive_directory_iterator() && mods.size() < 2000; it.increment(ec)) {
                if (it.depth() >= 2) it.disable_recursion_pending();
                std::error_code e2;
                if (it->is_regular_file(e2) && IsPeName(U8(it->path().filename())))
                    add(U8(it->path()), "dll_roots");
            }
        }
    }
    Object o;
    o["modules"] = Value(mods);
    o["store"] = Value(rmstore::SubDir(""));
    o["hint"] = Value("Pass `module` (the file name) to the other tools. A binary that is not listed: "
                      "add a `dll=<absolute path>` line to the profile, or set REVERSEME_DLL_ROOTS "
                      "before starting the server.");
    Object r;
    r["structuredContent"] = Value(o);
    r["content"] = Value(Array{ TextBlock(rmjson::Dump(Value(o))) });
    r["isError"] = Value(false);
    return Value(r);
}

} // namespace

// ---- the command line of each tool -------------------------------------------
namespace {

std::string N(long long v) { return std::to_string(v); }

bool BuildPlan(const std::string& tool, const Value& a, Plan& p, Page& pg, std::string& err) {
    std::string m, x, y;
    auto& v = p.argv;
    const long long want = pg.offset + pg.limit + 1;      // one extra row tells "there is more"
    const bool needsModule = tool != "help" && tool != "howto" && tool != "run" && tool != "sql_schema" &&
                             tool != "attach" && tool != "read" && tool != "write" && tool != "bp" &&
                             tool != "hook" && tool != "call" && tool != "status" && tool != "detach" &&
                             tool != "trace" && tool != "instrument";
    if (needsModule && !Need(a, "module", m, err)) return false;

    if (tool == "functions") {
        if (!Opt(a, "pattern", x, err)) return false;
        v = { "funcs", m }; if (!x.empty()) v.push_back(x);
        v.insert(v.end(), { "--json", "--max", N(want) });
        p.json = true; return true;
    }
    if (tool == "decompile" || tool == "disasm") {
        if (!Need(a, "function", x, err)) return false;
        v = { "func", m, x };
        if (tool == "decompile" && BoolArg(a, "types")) v.push_back("--types");
        if (tool == "decompile" && BoolArg(a, "linemap")) v.push_back("--linemap");
        if (tool == "disasm") {
            v.push_back("--raw");
            if (!Opt(a, "around", y, err)) return false;
            if (!y.empty()) { v.insert(v.end(), { "--around", y, "--ctx", N(IntArg(a, "context", 20)) }); }
        }
        return true;
    }
    if (tool == "xrefs") {
        if (!Need(a, "target", x, err)) return false;
        v = { "xref", m, x, "--json", "--max", N(want) };
        if (BoolArg(a, "all")) v.push_back("--all");
        if (BoolArg(a, "direct")) v.push_back("--direct");
        p.json = true; return true;
    }
    if (tool == "callers" || tool == "callees") {
        if (!Need(a, "function", x, err)) return false;
        v = { tool, m, x, "--json" };
        if (BoolArg(a, "direct")) v.push_back("--direct");
        p.json = true; return true;
    }
    if (tool == "calltree") {
        if (!Need(a, "function", x, err)) return false;
        v = { "calltree", m, x, "--depth", N(IntArg(a, "depth", 3)), "--max", N(IntArg(a, "max_nodes", 200)) };
        if (a["direction"].str() == "up") v.push_back("--in");
        if (BoolArg(a, "direct")) v.push_back("--direct");
        return true;
    }
    if (tool == "explain") {
        if (!Need(a, "target", x, err)) return false;
        v = { "explain", m, x, "--json" };
        if (a["max_writers"].isNum()) v.insert(v.end(), { "--max", N(IntArg(a, "max_writers", 24)) });
        p.json = true; return true;
    }
    if (tool == "table") {
        if (!Need(a, "address", x, err)) return false;
        v = { "table", m, x, "--json" };
        if (a["count"].isNum()) v.insert(v.end(), { "--count", N(IntArg(a, "count", 1)) });
        p.json = true; return true;
    }
    if (tool == "strings") {
        if (!Opt(a, "pattern", x, err) || !Opt(a, "section", y, err)) return false;
        v = { "strings", m }; if (!x.empty()) v.push_back(x);
        if (a["min_length"].isNum()) v.insert(v.end(), { "--min", N(IntArg(a, "min_length", 4)) });
        if (a["encoding"].str() == "ascii") v.push_back("--ascii");
        if (a["encoding"].str() == "utf16") v.push_back("--utf16");
        if (!y.empty()) v.insert(v.end(), { "--section", y });
        v.insert(v.end(), { "--max", N(want + 8) });         // + the header/footer lines
        return true;
    }
    if (tool == "sql") {
        const Value& q = a["query"];
        if (!q.isStr() || q.s.empty()) { err = "missing required string argument `query`"; return false; }
        if (q.s[0] == '-') { err = "`query` may not start with '-' (put a comment after the statement)"; return false; }
        v = { "sql", m, q.s, "--json", "--limit", N(want), "-q" };
        p.json = true; return true;
    }
    return false;   // not handled here: BuildPlan2
}

bool BuildPlan2(const std::string& tool, const Value& a, Plan& p, Page& pg, std::string& err) {
    std::string m, x, y;
    std::vector<std::string> list;
    auto& v = p.argv;
    const long long want = pg.offset + pg.limit + 1;
    if (tool == "sql_schema") {
        if (!Opt(a, "module", m, err) || !Opt(a, "table", x, err)) return false;
        if (m.empty()) { v = { "help", "database" }; return true; }
        v = { "sql", m, x.empty() ? std::string(".tables\n.schema") : ".schema " + x, "-q" };
        return true;
    }
    if (!Need(a, "module", m, err)) return false;
    if (tool == "names_list") {
        if (!Opt(a, "pattern", x, err) || !Opt(a, "source", y, err)) return false;
        v = { "names", m, "list" }; if (!x.empty()) v.push_back(x);
        if (!y.empty()) v.insert(v.end(), { "--source", y });
        v.insert(v.end(), { "--json", "--max", N(want) });
        p.json = true; return true;
    }
    if (tool == "names_resolve" || tool == "types_show") {
        if (!StrList(a, "items", list, err, true)) return false;
        if (list.empty()) { err = "`items` needs at least one entry"; return false; }
        v = tool == "names_resolve" ? std::vector<std::string>{ "names", m, "resolve" }
                                    : std::vector<std::string>{ "types", m, "show" };
        v.insert(v.end(), list.begin(), list.end());
        return true;
    }
    if (tool == "names_set") {
        if (!Need(a, "target", x, err) || !Need(a, "name", y, err)) return false;
        if (!StrList(a, "tags", list, err, true)) return false;
        v = { "tag", m, x };
        v.insert(v.end(), list.begin(), list.end());
        v.insert(v.end(), { "--name", y, "--by", "mcp", "--json" });
        for (const char* k : { "note", "confidence", "evidence" }) {
            std::string s; if (!Opt(a, k, s, err)) return false;
            if (!s.empty()) { v.push_back(std::string("--") + k); v.push_back(s); }
        }
        p.json = true; return true;
    }
    if (tool == "fieldio") {
        if (!Need(a, "disp", x, err) || !Opt(a, "in", y, err)) return false;
        std::string mode = a["mode"].str("both"), via;
        if (!Opt(a, "via", via, err)) return false;
        const char* verb = mode == "reads" ? "fieldread" : mode == "writes" ? "fieldwrite" : "fieldio";
        if (!via.empty() && std::strcmp(verb, "fieldio") != 0) { err = "`via` works with mode=both only"; return false; }
        v = { verb, m, x };
        if (!y.empty()) v.insert(v.end(), { "--in", y });
        if (!via.empty()) v.insert(v.end(), { "--via", via });
        v.insert(v.end(), { "--json", "--limit", N(want) });
        p.json = true; return true;
    }
    if (tool == "bytesearch") {
        if (!Need(a, "pattern", x, err) || !Opt(a, "range", y, err)) return false;
        v = { "bytesearch", m, x };
        if (!y.empty()) v.insert(v.end(), { "--range", y });
        v.push_back("--json");
        p.json = true; return true;
    }
    if (tool == "readstatic") {
        if (!Need(a, "address", x, err)) return false;
        v = { "readstatic", m, x };
        if (a["size"].isNum()) v.push_back(N(IntArg(a, "size", 64)));
        return true;
    }
    if (tool == "sigs_match") {
        if (!Opt(a, "lib", x, err)) return false;
        v = { "sigs", m, "match", "--json" };
        if (!x.empty()) v.insert(v.end(), { "--lib", x });
        if (BoolArg(a, "list")) v.push_back("--list");
        p.json = true; return true;
    }
    if (tool == "templates") {
        if (!Opt(a, "pattern", x, err) || !Opt(a, "instances", y, err)) return false;
        v = { "templates", m }; if (!x.empty()) v.push_back(x);
        if (!y.empty()) v.insert(v.end(), { "--instances", y });
        if (BoolArg(a, "members")) v.push_back("--members");
        v.push_back("--json"); p.json = true; return true;
    }
    if (tool == "inlines") {
        std::string f, tp;
        if (!Opt(a, "function", f, err) || !Opt(a, "template", tp, err)) return false;
        v = { "inlines", m };
        if (!f.empty()) v.push_back(f);
        if (!tp.empty()) v.insert(v.end(), { "--of", tp });
        if (BoolArg(a, "all")) v.push_back("--all");
        v.push_back("--json");
        p.json = true; return true;
    }
    if (tool == "sdk") {
        std::string act = a["action"].str("detect"), sdkn, cls, ss, sp, sn, sr;
        if (!Opt(a, "sdk", sdkn, err) || !Opt(a, "class", cls, err) || !Opt(a, "seed_string", ss, err) || !Opt(a, "seed_source", sp, err) ||
            !Opt(a, "seed_name", sn, err) || !Opt(a, "seed_range", sr, err)) return false;
        std::string from, refdir, truth; if (!Opt(a, "from", from, err) || !Opt(a, "ref", refdir, err) || !Opt(a, "truth", truth, err)) return false;
        if (act != "list" && act != "detect" && act != "members" && act != "classes" && act != "entry" && act != "names" && act != "auto" && act != "residual" && act != "types" && act != "version") {
            err = "`action` must be list, detect, members, classes, entry, names, auto, residual, types or version"; return false; }
        if (act == "list") { v = { "sdk", "list", "--json" }; p.json = true; return true; }
        if (act == "detect") { v = { "sdk", "detect", m, "--json" }; if (BoolArg(a, "no_version")) v.push_back("--no-version"); p.json = true; return true; }
        if (act == "auto" || act == "residual") { v = { "sdk", act, m, "--json" }; if (act == "residual" && BoolArg(a, "drop_unknown")) v.push_back("--drop-unknown"); if (act == "residual" && BoolArg(a, "no_stubs")) v.push_back("--no-stubs");
            if (act == "auto" && BoolArg(a, "no_version")) v.push_back("--no-version");
            if (a["min_conf"].isNum()) v.insert(v.end(), { "--min", std::to_string(a["min_conf"].num()) }); p.json = true; return true; }
        if (sdkn.empty()) { err = "`sdk` is required for action " + act; return false; }
        if (act == "version") { v = { "sdk", "members", m, sdkn, "--version", "--json" }; p.json = true; return true; }
        v = { "sdk", act, m, sdkn };
        if (act == "members" && BoolArg(a, "no_version")) v.push_back("--no-version");
        if (act == "classes" && !cls.empty()) v.push_back(cls);
        if (a["min_conf"].isNum()) v.insert(v.end(), { "--min", std::to_string(a["min_conf"].num()) });
        if (!ss.empty()) v.insert(v.end(), { "--seed-string", ss });
        if (!sp.empty()) v.insert(v.end(), { "--seed-source", sp });
        if (!sn.empty()) v.insert(v.end(), { "--seed-name", sn });
        if (!sr.empty()) v.insert(v.end(), { "--seed-range", sr });
        if (act == "entry" && a["top"].isNum()) v.insert(v.end(), { "--top", N(IntArg(a, "top", 25)) });
        if (!from.empty() && (act == "names" || act == "entry" || act == "members" || act == "types" || act == "classes")) v.insert(v.end(), { "--from", from });
        if (act == "names" && !refdir.empty()) { v.insert(v.end(), { "--ref", refdir }); if (!truth.empty()) v.insert(v.end(), { "--truth", truth }); if (a["min_sim"].isNum()) v.insert(v.end(), { "--min-sim", std::to_string(a["min_sim"].num()) }); }
        if (act == "names" && a["holdout"].isNum()) { if (refdir.empty()) { err = "`holdout` needs `ref` (the hold-out against a reference build)"; return false; } v.insert(v.end(), { "--holdout", std::to_string(a["holdout"].num()) }); p.json = false; return true; }
        if (act == "entry" && BoolArg(a, "digest")) { v.push_back("--digest"); p.json = false; return true; }
        if (act == "types") { p.json = false; return true; }
        if (act != "classes" || cls.empty()) v.push_back("--json");
        p.json = act != "classes" || cls.empty(); return true;
    }
    if (tool == "class") {
        std::string act = a["action"].str("show"), cls, pat, mc;
        if (!Opt(a, "class", cls, err) || !Opt(a, "pattern", pat, err) || !Opt(a, "min_conf", mc, err)) return false;
        const std::string cap = N(want + 1);
        if (act == "list") { v = { "classes", m, "--members" }; if (!pat.empty()) v.push_back(pat); v.insert(v.end(), { "--max", cap, "--json" }); p.json = true; return true; }
        if (act == "infer") { v = { "class", "infer", m }; if (!cls.empty()) v.push_back(cls); if (!mc.empty()) v.insert(v.end(), { "--min-conf", mc }); if (BoolArg(a, "all")) v.push_back("--all"); v.insert(v.end(), { "--max", cap, "--json" }); p.json = true; return true; }
        if (act == "eval") { v = { "class", "infer", m, "--eval", "--json" }; p.json = true; return true; }
        if (act == "export") { v = { "class", "export", m }; if (!cls.empty()) v.push_back(cls); v.push_back("--auto"); p.json = true; return true; }
        static const std::set<std::string> kShow = { "show", "methods", "ctors", "dtors", "tree", "layout" };
        if (!kShow.count(act)) { err = "`action` must be list, show, methods, ctors, dtors, tree, layout, infer, eval or export"; return false; }
        if (cls.empty()) { err = "`class` is required for action " + act; return false; }
        v = { "class", m, cls, "--json" };
        if (act == "methods" || act == "show") v.push_back("--methods");
        if (act == "ctors") v.push_back("--ctors");
        if (act == "dtors") v.push_back("--dtors");
        if (act == "tree") v.push_back("--tree");
        if (act == "layout") v.push_back("--layout");
        if (BoolArg(a, "all")) v.push_back("--all");
        p.json = true; return true;
    }
    if (tool == "class_set") {
        std::string op = a["op"].str(""), cls, role, nm, nn, file;
        if (!Opt(a, "class", cls, err) || !Opt(a, "role", role, err) || !Opt(a, "name", nm, err) || !Opt(a, "new_name", nn, err) || !Opt(a, "file", file, err)) return false;
        std::vector<std::string> fns, bases, vts; if (!StrList(a, "functions", fns, err, true) || !StrList(a, "bases", bases, err, true) || !StrList(a, "vtables", vts, err, true)) return false;
        static const std::set<std::string> kOps = { "define", "assign", "unassign", "rename", "delete", "import", "infer_apply" };
        if (!kOps.count(op)) { err = "`op` must be define, assign, unassign, rename, delete, import or infer_apply"; return false; }
        if (op == "infer_apply") { v = { "class", "infer", m }; if (!cls.empty()) v.push_back(cls); v.insert(v.end(), { "--apply", "--json" }); }
        else if (op == "import") { if (file.empty()) { err = "`file` is required for import"; return false; } v = { "class", "import", m, file, "--by", "mcp", "--json" }; }
        else {
            if (cls.empty() && op != "unassign") { err = "`class` is required for " + op; return false; }
            v = { "class", op, m };
            if (op == "assign" || op == "unassign") { if (fns.empty()) { err = "`functions` is required for " + op; return false; } std::string j; for (auto& f : fns) j += (j.empty() ? "" : ",") + f; v.push_back(j); }
            if (!cls.empty()) v.push_back(cls);
            if (op == "rename") { if (nn.empty()) { err = "`new_name` is required for rename"; return false; } v.push_back(nn); }
            if (op == "assign") { if (!role.empty()) v.insert(v.end(), { "--role", role }); if (BoolArg(a, "rename")) v.push_back("--rename"); if (!nm.empty()) v.insert(v.end(), { "--name", nm }); }
            if (op == "unassign" && BoolArg(a, "forget")) v.push_back("--forget");
            if (op == "define") { for (auto& b : bases) v.insert(v.end(), { "--base", b }); for (auto& t : vts) v.insert(v.end(), { "--vtable", t }); if (a["size"].isNum()) v.insert(v.end(), { "--size", N(IntArg(a, "size", 0)) }); }
            v.push_back("--json");
        }
        if (BoolArg(a, "dry_run") && op != "infer_apply" && op != "import") v.push_back("--dry-run");
        if (BoolArg(a, "dry_run") && op == "import") v.push_back("--dry-run");
        if (BoolArg(a, "dry_run") && op == "infer_apply") v.erase(std::find(v.begin(), v.end(), std::string("--apply")));
        p.json = true; return true;
    }
    if (tool == "devirt") {
        std::string f, st, cl;
        if (!Opt(a, "function", f, err) || !Opt(a, "status", st, err) || !Opt(a, "class", cl, err)) return false;
        v = { "devirt", m };
        if (!f.empty()) v.push_back(f);
        if (!st.empty()) v.insert(v.end(), { "--status", st });
        if (!cl.empty()) v.insert(v.end(), { "--class", cl });
        if (BoolArg(a, "summary")) v.push_back("--summary");
        if (BoolArg(a, "local")) v.push_back("--local");
        v.push_back("--json");
        p.json = true; return true;
    }
    if (tool == "resources") {
        std::string sec = a["section"].str("list");
        if (sec != "list" && sec != "version" && sec != "manifest" && sec != "strings" && sec != "icons" && sec != "rich") {
            err = "`section` must be list, version, manifest, strings, icons or rich"; return false; }
        if (!Opt(a, "type", x, err)) return false;
        if (m.find_first_of("/\\") != std::string::npos) { err = "`module` is the binary's file name, not a path"; return false; }
        v = { "resources", m, sec, "--json" };
        if (!x.empty() && sec == "list") v.insert(v.end(), { "--type", x });
        if (sec == "strings") v.insert(v.end(), { "--max", N(want) });
        p.json = true; return true;
    }
    if (tool == "yara_scan" || tool == "yara_gen") {
        if (m.find_first_of("/\\") != std::string::npos) { err = "`module` is the binary's file name, not a path"; return false; }
        if (tool == "yara_scan") {
            std::string rules = a["rules"].str(""); if (rules.empty()) { err = "`rules` is required"; return false; }
            v = { "yara", "scan", m, rules, "--json" }; p.json = true; return true;
        }
        v = { "yara", "gen", m };
        if (BoolArg(a, "strings")) v.push_back("--strings");
        else { for (auto& f : a["functions"].a) v.push_back(f.str("")); if (v.size() == 3) { err = "give `functions` or strings=true"; return false; } }
        std::string nm = a["name"].str(""); if (!nm.empty()) v.insert(v.end(), { "--name", nm });
        p.json = false; return true;
    }
    if (tool == "crypto") {
        if (m.find_first_of("/\\") != std::string::npos) { err = "`module` is the binary's file name, not a path"; return false; }
        v = { "crypto", m, "--json" }; if (BoolArg(a, "all")) v.push_back("--all");
        p.json = true; return true;
    }
    if (tool == "triage") {
        if (m.find_first_of("/\\") != std::string::npos) { err = "`module` is the binary's file name, not a path"; return false; }
        v = { "triage", m, "--json", "--cols", "48" };
        p.json = true; return true;
    }
    if (tool == "types_apply") return false;   // BuildTypesApply
    err = "no command line for tool " + tool;
    return false;
}

bool BuildTypesApply(const Value& a, Plan& p, std::string& err) {
    std::string m, op = a["op"].str(), t, slot, type;
    if (!Need(a, "module", m, err) || !Opt(a, "target", t, err) || !Opt(a, "slot", slot, err)) return false;
    if (!a["type"].isNull() && !Opt(a, "type", type, err)) return false;
    auto need = [&](bool ok, const char* what) { if (!ok) err = std::string("op=") + op + " needs " + what; return ok; };
    auto& v = p.argv;
    if (op == "set-arg" || op == "set-local") {
        if (!need(!t.empty() && !slot.empty() && !type.empty(), "target, slot and type")) return false;
        v = { "types", m, op, t, slot, type };
    } else if (op == "set-ret" || op == "set-global") {
        if (!need(!t.empty() && !type.empty(), "target and type")) return false;
        v = { "types", m, op, t, type };
    } else if (op == "unset") {
        if (!need(!t.empty(), "target")) return false;
        v = { "types", m, "unset", t }; if (!slot.empty()) v.push_back(slot);
    } else if (op == "apply") {
        if (!need(a["records"].isObj() || a["records"].isArr(), "records (an object or array)")) return false;
        namespace fs = std::filesystem;
        std::error_code ec;
        fs::path dir = fs::temp_directory_path(ec);
        if (ec) dir = ".";
        fs::path f = dir / ("reverseme-mcp-types-" + plat::RandomHex(8) + ".json");
        { std::ofstream o(f, std::ios::binary); o << rmjson::Dump(a["records"]); if (!o) { err = "cannot write a temporary file"; return false; } }
        p.tempFile = U8(f);
        v = { "types", m, "apply", p.tempFile };
    } else { err = "unknown op `" + op + "`"; return false; }
    if (BoolArg(a, "dry_run")) v.push_back("--dry-run");
    return true;
}

bool BuildOther(const std::string& tool, const Value& a, Plan& p, std::string& err) {
    std::string x, y;
    std::vector<std::string> list;
    auto& v = p.argv;
    if (tool == "help" || tool == "howto") {
        if (!Opt(a, tool == "help" ? "topic" : "query", x, err)) return false;
        v = { tool };
        std::stringstream ss(x); std::string w;
        while (ss >> w) v.push_back(w);
        return true;
    }
    if (tool == "run") {
        if (!Need(a, "verb", x, err) || !StrList(a, "args", list, err, false)) return false;
        v = { x }; v.insert(v.end(), list.begin(), list.end());
        p.json = BoolArg(a, "json"); return true;
    }
    if (tool == "code_search" || tool == "code_symbols") {
        const bool search = tool == "code_search";
        if (!Need(a, search ? "query" : "pattern", x, err)) return false;
        v = { "code", search ? "search" : "symbols", x, "--json", "--limit", N(std::max(0LL, IntArg(a, "offset", 0)) + std::min(5000LL, std::max(1LL, IntArg(a, "limit", 20))) + 1) };
        for (const char* k : { "in", "module", "lang", "kind" }) {
            if (!Opt(a, k, y, err)) return false;
            if (!y.empty() && ((search && std::string(k) != "kind") || (!search && std::string(k) != "in"))) { v.push_back(std::string("--") + k); v.push_back(y); }
        }
        if (BoolArg(a, "exact") && !search) v.push_back("--exact");
        p.json = true; return true;
    }
    if (tool == "ask") {
        if (BoolArg(a, "list_questions")) { v = { "ask", "--list-questions", "--json" }; p.json = true; return true; }
        std::string m, qn;
        if (!Need(a, "module", m, err) || !Need(a, "question", qn, err)) return false;
        v = { "ask", m };
        if (qn.find(' ') == std::string::npos) { v.push_back("--question"); v.push_back(qn); } else { v.push_back("--question-text"); v.push_back(qn); }
        for (const char* k : { "where", "names" }) { if (!Opt(a, k, y, err)) return false; if (!y.empty()) { v.push_back(std::string("--") + k); v.push_back(y); } }
        if (!StrList(a, "functions", list, err, true)) return false;
        v.insert(v.end(), list.begin(), list.end());
        for (const char* f : { "all", "with_text", "apply", "yes", "force" }) if (BoolArg(a, f)) { std::string o = std::string("--") + f; for (auto& c : o) if (c == '_') c = '-'; v.push_back(o); }
        if (BoolArg(a, "dry_run")) v.push_back("--dry-run");
        if (a["budget_fns"].isNum()) { v.push_back("--budget-fns"); v.push_back(N(IntArg(a, "budget_fns", 1))); }
        v.push_back("--limit"); v.push_back(N(IntArg(a, "limit", 30))); v.push_back("--json");
        p.json = true; return true;
    }
    if (tool == "status" || tool == "detach") { v = { tool }; return true; }
    if (tool == "attach") { if (!Need(a, "target", x, err)) return false; v = { "attach", x }; return true; }
    if (tool == "hook") { if (!Need(a, "address", x, err)) return false; v = { "hook", x }; return true; }
    if (tool == "read") {
        if (!Need(a, "address", x, err)) return false;
        v = { "read", x, N(IntArg(a, "size", 64)) }; return true;
    }
    if (tool == "write") {
        if (!Need(a, "address", x, err) || !Need(a, "hex", y, err)) return false;
        v = { "write", x, y }; return true;
    }
    if (tool == "call") {
        if (!Need(a, "address", x, err)) return false;
        v = { "call", x, N(IntArg(a, "slot", 0)) }; return true;
    }
    if (tool == "bp") {
        if (!Need(a, "address", x, err) || !Opt(a, "cond", y, err)) return false;
        v = { "bp", x };
        std::string kind = a["kind"].str();
        if (!kind.empty() && kind != "sw" && kind != "hw" && kind != "write" && kind != "access") {
            err = "`kind` must be sw, hw, write or access"; return false; }
        if (!kind.empty()) v.push_back(kind);
        if (a["size"].isNum()) v.push_back(N(IntArg(a, "size", 1)));
        if (BoolArg(a, "auto")) v.push_back("auto");
        if (!y.empty()) v.push_back(y);
        return true;
    }
    if (tool == "trace" || tool == "instrument") {
        if (!StrList(a, "args", list, err, false)) return false;
        v = { tool }; v.insert(v.end(), list.begin(), list.end());
        return true;
    }
    err = "no command line for tool " + tool;
    return false;
}

} // namespace

// ---- shaping the output ------------------------------------------------------
namespace {

const size_t kTextCap = 120 * 1024;      // characters of text per response

// Pages text by line. `note` gets the "more: offset=" hint when the window is not the end.
std::string PageText(const std::string& text, const Page& pg, std::string& note, Object& page) {
    std::vector<size_t> starts;          // offsets of line starts
    for (size_t i = 0; i < text.size();) {
        starts.push_back(i);
        size_t e = text.find('\n', i);
        i = e == std::string::npos ? text.size() : e + 1;
    }
    const long long total = (long long)starts.size();
    long long first = std::min(pg.offset, total), last = std::min(pg.offset + pg.limit, total);
    size_t b = first < total ? starts[(size_t)first] : text.size();
    size_t e = last < total ? starts[(size_t)last] : text.size();
    if (e - b > kTextCap) {                       // too many characters: stop at a line boundary
        long long k = first;
        while (k < last && starts[(size_t)k] - b <= kTextCap) ++k;
        last = std::max(first + 1, k - 1);
        e = last < total ? starts[(size_t)last] : text.size();
        if (e - b > kTextCap) e = b + kTextCap;   // one huge line
    }
    page["offset"] = Value(first); page["returned"] = Value(last - first); page["total_lines"] = Value(total);
    if (last < total) {
        page["next_offset"] = Value(last);
        note = "[reverseme-mcp] lines " + std::to_string(first + 1) + "-" + std::to_string(last) + " of " +
               std::to_string(total) + " shown. More: call again with offset=" + std::to_string(last) + ".";
    } else if (first > 0) {
        note = "[reverseme-mcp] lines " + std::to_string(first + 1) + "-" + std::to_string(last) + " of " +
               std::to_string(total) + " (end).";
    }
    return text.substr(b, e - b);
}

// Pages every top-level array of a JSON object with the same window [offset, offset+limit).
void PageJson(Value& doc, const Page& pg, std::string& note) {
    Object info; bool more = false, any = false;
    for (auto& kv : doc.o) {
        if (!kv.second.isArr()) continue;
        Array& arr = kv.second.a;
        const long long n = (long long)arr.size();
        if (pg.offset == 0 && n <= pg.limit) continue;
        any = true;
        long long b = std::min(pg.offset, n), e = std::min(pg.offset + pg.limit, n);
        Array slice(arr.begin() + b, arr.begin() + e);
        arr.swap(slice);
        Object one; one["received"] = Value(n); one["returned"] = Value(e - b);
        if (e < n) { more = true; one["more"] = Value(true); }
        info[kv.first] = Value(one);
    }
    if (!any) return;
    Object page;
    page["offset"] = Value(pg.offset); page["limit"] = Value(pg.limit); page["arrays"] = Value(info);
    if (more) {
        page["next_offset"] = Value(pg.offset + pg.limit);
        note = "[reverseme-mcp] paged: items " + std::to_string(pg.offset) + ".." + std::to_string(pg.offset + pg.limit - 1) +
               " of each list. More: call again with offset=" + std::to_string(pg.offset + pg.limit) + ".";
    }
    doc.o["_page"] = Value(page);
}

} // namespace

// The CallToolResult for one finished child run.
namespace {
Value ShapeResult(const Options& opt, const Plan& plan, const Page& pg, const plat::ProcResult& r, int timeout) {
    std::string cmd = "reverseme";
    for (auto& a : plan.argv) cmd += " " + (a.find(' ') != std::string::npos || a.empty() ? "\"" + a + "\"" : a);
    if (r.startFailed) return ErrorResult("could not start " + opt.self + " (" + cmd + ")");
    if (r.cancelled) return ErrorResult("cancelled: " + cmd);
    if (r.timedOut)
        return ErrorResult("timed out after " + std::to_string(timeout > 0 ? timeout : opt.timeoutSec) + " s: " + cmd +
                           "\nNarrow the query, or pass a larger timeout_sec.");
    const std::string err = CleanStderr(r.err, r.exitCode == 0 ? 1 << 20 : 6000);   // (a success: cut below, where the rest is counted)
    if (r.crashed || r.exitCode != 0) {
        std::string msg = cmd + "\nfailed (" + (r.crashed ? std::string("crashed") : "exit status " + std::to_string(r.exitCode)) + ")";
        if (!err.empty()) msg += ":\n" + err;
        std::string out = Utf8Clean(r.out);
        if (!out.empty()) msg += "\n--- stdout ---\n" + (out.size() > 4000 ? out.substr(0, 4000) + "\n[...]" : out);
        return ErrorResult(msg);
    }
    Object res;
    Array content;
    std::string note;
    const std::string out = Utf8Clean(r.out);
    Value doc; std::string perr;
    if (plan.json && rmjson::Parse(out, doc, perr) && (doc.isObj() || doc.isArr())) {
        if (doc.isArr()) {           // structuredContent must be an object
            bool multi = !doc.a.empty() && doc.a[0].isArr() && plan.argv[0] == "sql";
            Object w; w[multi ? "results" : (plan.argv[0] == "sql" ? "rows" : "items")] = doc;
            doc = Value(w);
        }
        PageJson(doc, pg, note);
        content.push_back(TextBlock(rmjson::Dump(doc)));
        res["structuredContent"] = doc;
    } else {
        Object page;
        std::string text = PageText(out, pg, note, page);
        if (plan.json) note = "[reverseme-mcp] the output was not one JSON document; shown as text." + (note.empty() ? "" : "\n" + note);
        content.push_back(TextBlock(text.empty() ? std::string("(no output)") : text));
        // PageText already fills `page` (offset/returned/total_lines/next_offset) for
        // the human-readable `note` sentence above, but that structured info used to
        // be discarded afterward -- only the JSON branch attached it to the result
        // (doc.o["_page"]). A caller that only reads content[0]'s text (as the GUI's
        // decompile/disasm loaders do) had no machine-readable way to know a large
        // function's output was truncated, let alone which offset continues it --
        // only a sentence in a second, separate content block nothing was reading.
        res["_page"] = Value(page);
    }
    if (r.outTruncated) note += (note.empty() ? "" : "\n") + std::string("[reverseme-mcp] the command printed more than 64 MB; the rest was dropped.");
    if (!note.empty()) content.push_back(TextBlock(note));
    // stderr on success: only what reads as a message to the caller (notes, warnings, hints),
    // not the index/database progress the verbs print while they work.
    std::string notes;
    { std::istringstream es(err); std::string l;
      while (std::getline(es, l)) {
          std::string low = l; for (auto& ch : low) ch = (char)std::tolower((unsigned char)ch);
          for (const char* k : { "warn", "note", "error", "did you mean", "hint", "caveat", "truncat", "not found", "ambiguous" })
              if (low.find(k) != std::string::npos) { notes += l + "\n"; break; }
      } }
    if (notes.size() > 2000) {       // keep whole lines, and say how many more there were
        size_t cut = notes.rfind('\n', 2000);
        if (cut == std::string::npos) { cut = 2000; while (cut && (notes[cut] & 0xC0) == 0x80) --cut; }   // one very long line
        const long long more = std::count(notes.begin() + (long long)std::min(cut + 1, notes.size()), notes.end(), '\n');
        notes = notes.substr(0, cut) + "\n[reverseme-mcp] " + (more ? N(more) + " more line(s) of warnings not shown" : std::string("the line was cut")) +
                "; run the same command in a terminal to see them all.\n";
    }
    if (!notes.empty()) content.push_back(TextBlock("[stderr]\n" + Utf8Clean(notes)));
    res["content"] = Value(content);
    res["isError"] = Value(false);
    return Value(res);
}
} // namespace

namespace {
long long DefaultLimit(const std::string& t) {
    static const std::map<std::string, long long> k = {
        {"decompile", 400}, {"disasm", 400}, {"calltree", 400}, {"run", 400}, {"trace", 400},
        {"instrument", 400}, {"types_apply", 400}, {"callers", 200}, {"callees", 200}, {"explain", 200},
        {"strings", 200}, {"sql", 200}, {"names_list", 200}, {"sigs_match", 200}, {"inlines", 200}, {"devirt", 200}, {"table", 1000},
        {"readstatic", 2000}, {"names_resolve", 600}, {"types_show", 600}, {"help", 1000},
        {"howto", 1000}, {"sql_schema", 1000}, {"code_search", 20}, {"code_symbols", 20}, {"ask", 30} };
    auto it = k.find(t);
    return it == k.end() ? 100 : it->second;
}
// `winapp`: the offline Windows app-stack readers (docs/WINAPP.md); read-only, JSON output, paged by the generic top-level-array pager.
bool BuildWinapp(const Value& a, Plan& p, std::string& err) {
    std::string act = a["action"].str(""), path, win, name, by, match, tag, kind, type, ns, find, cmd, key, val;
    if (!Opt(a, "path", path, err) || !Opt(a, "win", win, err) || !Opt(a, "name", name, err) || !Opt(a, "by", by, err) || !Opt(a, "match", match, err) || !Opt(a, "tag", tag, err) ||
        !Opt(a, "kind", kind, err) || !Opt(a, "type", type, err) || !Opt(a, "namespace", ns, err) || !Opt(a, "find", find, err) || !Opt(a, "cmd", cmd, err) || !Opt(a, "key", key, err) || !Opt(a, "value", val, err)) return false;
    auto& v = p.argv; p.json = true;
    auto needWin = [&]() { if (win.empty()) { err = "`win` (the Windows installation folder) is required for action " + act; return false; } return true; };
    if (act == "inventory") {
        if (path.empty()) { err = "`path` is required for inventory"; return false; }
        v = { "inventory", path }; if (BoolArg(a, "recursive")) v.push_back("-r");
        if (!win.empty()) v.insert(v.end(), { "--win", win });
        if (!match.empty()) v.insert(v.end(), { "--match", match });
        if (!tag.empty()) v.insert(v.end(), { "--tag", tag });
        if (!kind.empty()) v.insert(v.end(), { "--kind", kind });
        v.push_back("--json"); return true;
    }
    if (act == "services") {
        if (!needWin()) return false;
        v = { "inventory", "services" }; if (!name.empty()) v.push_back(name);
        v.insert(v.end(), { "--win", win }); if (!by.empty()) v.insert(v.end(), { "--by", by });
        v.push_back("--json"); return true;
    }
    if (act == "winmd") {
        if (path.empty()) { err = "`path` is required for winmd (a .winmd, an assembly or a WinMetadata folder)"; return false; }
        v = { "winmd", path }; if (!type.empty()) v.insert(v.end(), { "--type", type }); if (!ns.empty()) v.insert(v.end(), { "--ns", ns });
        if (!find.empty()) v.insert(v.end(), { "--find", find }); if (!kind.empty()) v.insert(v.end(), { "--kind", kind });
        if (BoolArg(a, "activation")) v.push_back("--activation"); if (BoolArg(a, "members")) v.push_back("--members");
        if (!win.empty()) v.insert(v.end(), { "--win", win });
        v.push_back("--json"); return true;
    }
    if (act == "com") {
        if (!needWin() || name.empty()) { if (name.empty()) err = "`name` (a CLSID, IID, AppID, ProgID or text) is required for com"; return false; }
        v = { "com", name, "--win", win }; if (BoolArg(a, "permissions")) v.push_back("--sd"); v.push_back("--json"); return true;
    }
    if (act == "appx") {
        if (path.empty()) { err = "`path` is required for appx"; return false; }
        v = { "appx", path }; if (!match.empty()) v.insert(v.end(), { "--match", match }); v.push_back("--json"); return true;
    }
    if (act == "reg") {
        if (name.empty()) { err = "`name` (the hive name or file) is required for reg"; return false; }
        if (cmd != "ls" && cmd != "get" && cmd != "find" && cmd != "info" && cmd != "tree" && cmd != "sd") { err = "`cmd` must be ls, get, find, info, tree or sd"; return false; }
        if (win.empty() && name.find('/') == std::string::npos) { err = "`win` is required when `name` is a hive name"; return false; }
        v = { "reg", name, cmd };
        if (cmd == "find") { if (val.empty()) { err = "`value` (the text to search) is required for reg find"; return false; } v.push_back(val); if (!key.empty()) v.insert(v.end(), { "--under", key }); }
        else if (cmd == "get" || cmd == "sd") {
            if (key.empty() || (cmd == "sd" && val.empty())) { err = "`key` (and `value` for sd) are required for reg " + cmd; return false; }
            v.push_back(key); if (!val.empty()) v.push_back(val); }
        else if (!key.empty()) v.push_back(key);
        if (!win.empty()) v.insert(v.end(), { "--win", win }); v.push_back("--json"); return true;
    }
    err = "`action` must be inventory, services, winmd, com, appx or reg"; return false;
}
// `hermes`: Hermes bytecode bundles (docs/HERMES.md); read-only, JSON output, lists paged by the top-level-array pager.
bool BuildHermes(const Value& a, Plan& p, std::string& err) {
    std::string act = a["action"].str("info"), path, win, match, kind, fn;
    if (!Opt(a, "path", path, err) || !Opt(a, "win", win, err) || !Opt(a, "match", match, err) || !Opt(a, "kind", kind, err) || !Opt(a, "function", fn, err)) return false;
    if (path.empty() && win.empty()) { err = "`path` (the bundle file) or `win` (the Windows volume) is required"; return false; }
    auto& v = p.argv; p.json = true; v = { "hermes" };
    if (!path.empty()) v.push_back(path); else v.insert(v.end(), { "--win", win });
    static const std::set<std::string> acts = { "info", "strings", "funcs", "dis", "decomp", "xref", "modules", "urls" };
    if (!acts.count(act)) { err = "`action` must be info, strings, funcs, dis, decomp, xref, modules or urls"; return false; }
    v.push_back(act);
    if (act == "dis" || act == "decomp") { if (fn.empty()) { err = "`function` is required for " + act; return false; } v.push_back(fn); }
    if (act == "xref") { if (match.empty()) { err = "`match` (a regular expression over string contents) is required for xref"; return false; } v.push_back(match); if (BoolArg(a, "no_context")) v.push_back("--no-context"); }
    else if (!match.empty()) v.insert(v.end(), { "--match", match });
    if (act == "strings") { if (!kind.empty()) v.insert(v.end(), { "--kind", kind }); if (BoolArg(a, "refs")) v.push_back("--refs"); v.push_back("--full"); }
    if (act == "funcs") { if (a["module"].isNum()) v.insert(v.end(), { "--module", std::to_string((long long)a["module"].num(0)) }); if (a["min_size"].isNum()) v.insert(v.end(), { "--min-size", std::to_string((long long)a["min_size"].num(0)) }); }
    if (act == "modules" && a["module"].isNum()) v.push_back(std::to_string((long long)a["module"].num(0)));
    if (act == "urls" && BoolArg(a, "hosts")) v.push_back("--hosts");
    v.push_back("--json"); return true;
}
// `rpc`: RPC / ALPC / COM-RPC interface recovery (docs/RPC.md); read-only (never --apply), JSON output paged by the top-level-array pager.
bool BuildRpc(const Value& a, Plan& p, std::string& err) {
    std::string act = a["action"].str("list"), mod, iface, path, win, match;
    if (!Opt(a, "module", mod, err) || !Opt(a, "interface", iface, err) || !Opt(a, "path", path, err) || !Opt(a, "win", win, err) || !Opt(a, "match", match, err)) return false;
    auto& v = p.argv; p.json = true; v = { "rpc" };
    auto needMod = [&]() { if (mod.empty()) { err = "`module` (a module name or file path) is required for action " + act; return false; } return true; };
    if (act == "scan") {
        if (path.empty()) { err = "`path` (a directory or glob of binaries) is required for scan"; return false; }
        v = { "rpc", "scan", path, "--json" }; if (BoolArg(a, "recursive")) v.push_back("-r"); if (BoolArg(a, "procedures")) v.push_back("--procs");
        if (BoolArg(a, "strings")) v.push_back("--strings"); if (!win.empty()) v.insert(v.end(), { "--win", win }); if (!match.empty()) v.insert(v.end(), { "--match", match });
        return true;
    }
    if (act == "topology") {                                            // one graph of services, DLLs, interfaces and procedures (rpc topology)
        if (path.empty()) { err = "`path` (a directory or glob of binaries) is required for topology"; return false; }
        std::string svc, proc; if (!Opt(a, "service", svc, err) || !Opt(a, "proc", proc, err)) return false;
        v = { "rpc", "topology", path, "--json" }; if (BoolArg(a, "recursive")) v.push_back("-r"); if (!win.empty()) v.insert(v.end(), { "--win", win }); if (!match.empty()) v.insert(v.end(), { "--match", match });
        if (!iface.empty()) v.insert(v.end(), { "--iface", iface }); if (!svc.empty()) v.insert(v.end(), { "--service", svc }); if (!mod.empty()) v.insert(v.end(), { "--module", mod });
        if (!proc.empty()) v.insert(v.end(), { "--proc", proc }); if (BoolArg(a, "procedures")) v.push_back("--procs");
        return true;
    }
    if (!needMod()) return false;
    v.push_back(mod);
    if (act == "list") { if (BoolArg(a, "strings")) v.push_back("--strings"); v.insert(v.end(), { "--summary", "--json" }); }
    else if (act == "interface") { if (iface.empty()) { err = "`interface` (a UUID prefix or name) is required for action interface"; return false; } v.push_back(iface); v.push_back("--json"); }
    else if (act == "idl") { p.json = false; if (!iface.empty()) v.push_back(iface); v.push_back("--idl"); }
    else if (act == "calls") { v.push_back("--calls"); p.json = false; }
    else if (act == "names") { v.push_back("--names"); p.json = false; }                  // proposals only: the tool never writes names
    else { err = "`action` must be list, interface, idl, calls, names, scan or topology"; return false; }
    if (!win.empty()) v.insert(v.end(), { "--win", win });
    return true;
}
// `etw`: ETW provider manifests and TraceLogging metadata (docs/ETW.md); `driver`: kernel-mode driver analysis (docs/DRIVER.md).
bool BuildEtwDriver(const std::string& tool, const Value& a, Plan& p, std::string& err) {
    std::string module, path, what, glob;
    if (!Opt(a, "module", module, err) || !Opt(a, "path", path, err) || !Opt(a, "provider", what, err) || !Opt(a, "event", glob, err)) return false;
    auto& v = p.argv; p.json = true;
    if (BoolArg(a, "scan")) {
        if (path.empty()) { err = "`path` (a directory or glob) is required with scan"; return false; }
        v = { tool, "scan", path }; if (BoolArg(a, "recursive")) v.push_back("-r");
        if (tool == "etw") { if (BoolArg(a, "events")) v.push_back("--events"); if (BoolArg(a, "manifest_only")) v.push_back("--manifest"); if (BoolArg(a, "tracelogging_only")) v.push_back("--tracelogging"); }
        v.push_back("--json"); return true;
    }
    std::string target = !path.empty() ? path : module;
    if (target.empty()) { err = "`module` (a name this server can resolve) or `path` (a file on this machine) is required"; return false; }
    v = { tool, target };
    if (tool == "etw") {
        std::string q = !what.empty() ? what : glob; if (!q.empty()) v.push_back(q);
        if (BoolArg(a, "brief")) v.push_back("--brief"); if (BoolArg(a, "manifest_only")) v.push_back("--manifest"); if (BoolArg(a, "tracelogging_only")) v.push_back("--tracelogging");
        if (BoolArg(a, "no_sites")) v.push_back("--no-sites");
    } else {
        for (const char* f : { "ioctls", "dispatch", "callbacks", "imports", "devices", "wdf", "filter" }) if (BoolArg(a, f)) v.push_back(std::string("--") + f);
    }
    v.push_back("--json"); return true;
}
bool Build(const std::string& name, const Value& a, Plan& p, Page& pg, std::string& err) {
    static const std::set<std::string> k1 = { "functions", "decompile", "disasm", "xrefs", "callers", "callees",
                                              "calltree", "explain", "table", "strings", "sql" };
    static const std::set<std::string> k2 = { "sql_schema", "names_list", "names_resolve", "types_show", "names_set",
                                              "fieldio", "bytesearch", "readstatic", "sigs_match", "resources", "triage", "crypto", "yara_scan", "yara_gen", "inlines", "templates", "sdk", "devirt", "class", "class_set" };
    if (k1.count(name)) return BuildPlan(name, a, p, pg, err);
    if (k2.count(name)) return BuildPlan2(name, a, p, pg, err);
    if (name == "types_apply") return BuildTypesApply(a, p, err);
    if (name == "winapp") return BuildWinapp(a, p, err);
    if (name == "hermes") return BuildHermes(a, p, err);
    if (name == "rpc") return BuildRpc(a, p, err);
    if (name == "etw" || name == "driver") return BuildEtwDriver(name, a, p, err);
    return BuildOther(name, a, p, err);
}
} // namespace

bool CallTool(const Options& opt, const std::string& name, const Value& args,
              const std::atomic<bool>* cancel, Value& result, std::string& protoErr) {
    const ToolDef* def = nullptr;
    for (const auto& t : AllTools()) if (name == t.name) def = &t;
    if (!def || !ToolVisible(*def, opt)) {
        protoErr = "Unknown tool: " + name;
        if (def && def->access == Access::Write) protoErr += " (start the server with --allow-write to enable it)";
        if (def && def->access == Access::Live) protoErr += " (start the server with --allow-live to enable it)";
        return false;
    }
    if (!args.isNull() && !args.isObj()) { result = ErrorResult("arguments must be an object"); return true; }
    if (name == "list_modules") { result = ListModules(); return true; }

    Plan plan; Page pg; std::string err;
    pg.offset = std::max(0LL, IntArg(args, "offset", 0));
    pg.limit = std::min(5000LL, std::max(1LL, IntArg(args, "limit", DefaultLimit(name))));
    if (!Build(name, args, plan, pg, err) || plan.argv.empty()) {
        result = ErrorResult(err.empty() ? "cannot build the command" : err); return true; }

    // Defense in depth: whatever a tool builds is classified like a `run` command line.
    std::string why;
    Access acc = ClassifyCommand(plan.argv, why);
    std::string verb = CanonicalVerb(plan.argv[0]);
    bool denied = acc == Access::Blocked || (acc == Access::Write && !opt.allowWrite) ||
                  (acc == Access::Live && !opt.allowLive) || (verb == "script" && !(opt.allowWrite && opt.allowLive));
    if (denied) {
        std::string need = acc == Access::Blocked ? "" : acc == Access::Live ? (verb == "script" ? " --allow-live and --allow-write" : " --allow-live") : " --allow-write";
        result = ErrorResult("refused: " + why + (need.empty() ? "." : ". The server was started without" + need +
                             "; ask the user to restart it with that flag if this is intended."));
        if (!plan.tempFile.empty()) { std::error_code ec; std::filesystem::remove(FsPath(plan.tempFile), ec); }
        return true;
    }
    if (name == "run" && verb.empty() && !plan.argv[0].empty() && plan.argv[0][0] == '-') {
        result = ErrorResult("`verb` must be a verb name (see the help tool)"); return true; }

    const int timeout = (int)std::min(3600LL, std::max(0LL, IntArg(args, "timeout_sec", 0)));
    plat::ProcResult r = RunSelf(opt, plan.argv, timeout, cancel);
    if (!plan.tempFile.empty()) { std::error_code ec; std::filesystem::remove(FsPath(plan.tempFile), ec); }

    // The "xrefs" tool's own description promises data pointers alongside call
    // sites, but its backing verb (`xref`) explicitly does NOT cover them --
    // `reverseme help xref` says so itself ("For data references to a global use
    // xrefdata, ripxref or dataxref"). A string/global referenced only via a raw
    // data pointer (common for animation-state name tables, dispatch tables,
    // ...) therefore came back with an empty result that looked like "nothing
    // references this", silently breaking the documented contract and wasting a
    // model's turns re-deriving what `dataxref` already knows in one more call.
    // Merge `dataxref --json`'s pointer entries in here instead of requiring a
    // second `run` call for every lean-mode client to discover the gap itself.
    if (name == "xrefs" && !BoolArg(args, "direct") && !r.crashed && !r.timedOut && !r.cancelled && !r.startFailed && r.exitCode == 0) {
        std::string module = args["module"].str(), target = args["target"].str();
        plat::ProcResult dr = RunSelf(opt, { "dataxref", module, target, "--json" }, timeout, cancel);
        if (!dr.crashed && !dr.timedOut && !dr.cancelled && !dr.startFailed && dr.exitCode == 0) {
            Value doc, ddoc; std::string perr, dperr;
            if (rmjson::Parse(Utf8Clean(r.out), doc, perr) && doc.isObj() &&
                rmjson::Parse(Utf8Clean(dr.out), ddoc, dperr) && ddoc.isObj()) {
                doc.o["data_pointers"] = ddoc.o.count("entries") ? ddoc.o["entries"] : Value(Array{});
                r.out = rmjson::Dump(doc);
            }
        }
    }

    result = ShapeResult(opt, plan, pg, r, timeout);
    return true;
}

} // namespace rmmcp
