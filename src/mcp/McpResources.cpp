// McpResources.cpp -- MCP resources (the built-in guides, the command reference,
// per-verb help, the SQL schema) and prompts (canned investigations).
//
//   reverseme://docs/<NAME>   docs/release/*.md compiled into the binary (USAGE, LIVE,
//                             PLATFORMS, MCP, ...), COMMANDS (= help --markdown), and in a
//                             source checkout the other docs/*.md beside the build (SQL,
//                             TYPES, EMIT, ...), read from disk
//   reverseme://help/<id>     `reverseme help <id>`: a verb, topic or recipe
//   reverseme://schema/sql    the SQL database's tables and columns (`help database`)
#include "mcp/McpInternal.h"
#include "help/Help.h"
#include "help/HelpData.h"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace rmmcp {

namespace {

const char* kDocs = "reverseme://docs/";
const char* kHelp = "reverseme://help/";
const char* kSchema = "reverseme://schema/sql";

std::string Upper(std::string s) { for (auto& c : s) c = (char)std::toupper((unsigned char)c); return s; }
std::string Lower(std::string s) { for (auto& c : s) c = (char)std::tolower((unsigned char)c); return s; }

// docs/*.md next to the executable (a source checkout: <repo>/build/reverseme -> <repo>/docs;
// a release folder: <dir>/reverseme -> <dir>/docs). name (upper case) -> path.
std::vector<std::pair<std::string, std::string>> DiskDocs(const Options& opt) {
    namespace fs = std::filesystem;
    std::vector<std::pair<std::string, std::string>> r;
    fs::path exe = FsPath(opt.self);
    std::error_code ec;
    fs::path real = fs::canonical(exe, ec);
    if (!ec) exe = real;
    for (const fs::path& d : { exe.parent_path() / "docs", exe.parent_path().parent_path() / "docs" }) {
        if (!fs::is_directory(d, ec)) continue;
        for (auto& e : fs::directory_iterator(d, ec)) {
            if (e.path().extension() != ".md") continue;
            auto u = e.path().stem().u8string(), p = e.path().u8string();
            std::string name = Upper(std::string(u.begin(), u.end()));
            if (name == "COMMANDS") continue;             // generated: always from this binary
            if (std::none_of(r.begin(), r.end(), [&](auto& x) { return x.first == name; }))
                r.push_back({ name, std::string(p.begin(), p.end()) });
        }
        if (!r.empty()) break;
    }
    std::sort(r.begin(), r.end());
    return r;
}

Value Res(const std::string& uri, const std::string& name, const std::string& title,
          const std::string& desc, const char* mime) {
    Object o;
    o["uri"] = Value(uri); o["name"] = Value(name); o["title"] = Value(title);
    o["description"] = Value(desc); o["mimeType"] = Value(mime);
    return Value(o);
}

bool Embedded(const std::string& upperName) {
    for (auto& d : rmhelp::EmbeddedDocList()) if (Upper(d.first) == upperName) return true;
    return false;
}

} // namespace

Value ListResources(const Options& opt) {
    Array r;
    for (auto& d : rmhelp::EmbeddedDocList())
        r.push_back(Res(kDocs + Upper(d.first), Upper(d.first) + ".md", d.second,
                        "Built-in guide (`reverseme docs " + d.first + "`).", "text/markdown"));
    r.push_back(Res(std::string(kDocs) + "COMMANDS", "COMMANDS.md", "Command reference",
                    "Every verb, topic and recipe (`reverseme help --markdown`). Large; prefer reverseme://help/<verb>.",
                    "text/markdown"));
    for (auto& d : DiskDocs(opt))
        if (!Embedded(d.first))
            r.push_back(Res(kDocs + d.first, d.first + ".md", d.first, "Developer guide from the source tree (docs/" +
                            d.first + ".md).", "text/markdown"));
    r.push_back(Res(kSchema, "schema-sql", "SQL schema",
                    "Tables, columns and example queries of the `sql` database (`reverseme help database`).", "text/plain"));
    for (const auto& v : rmhelp::Verbs())
        r.push_back(Res(kHelp + std::string(v.name), std::string("help ") + v.name, std::string("reverseme ") + v.name,
                        v.summary, "text/plain"));
    for (const auto& t : rmhelp::Topics())
        r.push_back(Res(kHelp + std::string(t.id), std::string("help ") + t.id, t.title, "Concept topic.", "text/plain"));
    return Value(r);
}

Value ListResourceTemplates() {
    Array r;
    Object h;
    h["uriTemplate"] = Value("reverseme://help/{id}"); h["name"] = Value("help");
    h["title"] = Value("reverseme help <id>");
    h["description"] = Value("The help entry of a verb (or alias), concept topic or recipe id.");
    h["mimeType"] = Value("text/plain");
    r.push_back(Value(h));
    Object d;
    d["uriTemplate"] = Value("reverseme://docs/{name}"); d["name"] = Value("docs");
    d["title"] = Value("ReverseMe guide");
    d["description"] = Value("A guide by name: USAGE, LIVE, PLATFORMS, MCP, COMMANDS (and SQL, TYPES, EMIT, ... in a source checkout).");
    d["mimeType"] = Value("text/markdown");
    r.push_back(Value(d));
    return Value(r);
}

bool ReadResource(const Options& opt, const std::string& uri, const std::atomic<bool>* cancel,
                  Value& result, std::string& err) {
    std::vector<std::string> argv;
    std::string text, mime = "text/plain";
    auto starts = [&](const char* p) { return uri.compare(0, std::strlen(p), p) == 0; };
    if (uri == kSchema) argv = { "help", "database" };
    else if (starts(kHelp)) {
        std::string id = uri.substr(std::strlen(kHelp));
        if (id.empty() || id[0] == '-' || id.find_first_of(" \t\n/") != std::string::npos) { err = "Resource not found: " + uri; return false; }
        argv = { "help", id };
    } else if (starts(kDocs)) {
        std::string name = Upper(uri.substr(std::strlen(kDocs)));
        if (name.size() > 3 && name.compare(name.size() - 3, 3, ".MD") == 0) name.resize(name.size() - 3);
        mime = "text/markdown";
        if (name == "COMMANDS" || Embedded(name)) argv = { "docs", Lower(name), "--no-pager" };
        else {
            for (auto& d : DiskDocs(opt)) if (d.first == name) {
                std::ifstream f(FsPath(d.second), std::ios::binary);
                std::stringstream ss; ss << f.rdbuf(); text = ss.str();
            }
            if (text.empty()) { err = "Resource not found: " + uri; return false; }
        }
    } else { err = "Resource not found: " + uri; return false; }
    if (!argv.empty()) {
        plat::ProcResult r = RunSelf(opt, argv, 60, cancel);
        if (r.exitCode != 0) { err = "Resource not found: " + uri + (r.err.empty() ? "" : " (" + CleanStderr(r.err, 300) + ")"); return false; }
        text = r.out;
    }
    Object c;
    c["uri"] = Value(uri); c["mimeType"] = Value(mime); c["text"] = Value(Utf8Clean(text));
    Object o; o["contents"] = Value(Array{ Value(c) });
    result = Value(o);
    return true;
}

// ---- prompts -----------------------------------------------------------------
namespace {

struct PromptDef {
    const char* name; const char* title; const char* description;
    const char* arg1; const char* arg1desc; const char* arg2; const char* arg2desc;
    const char* text;   // {1} {2} = the arguments, {m} = the module
};

const PromptDef kPrompts[] = {
    { "investigate_function", "Investigate a function",
      "Work out what one function does: decompile it, look at its callers, the strings it uses "
      "and its summary, then propose a name.",
      "module", "The binary's file name (see list_modules).", "function", "Name, RVA, VA or sub_<VA>.",
      "Investigate the function {2} in {m}.\n"
      "1. Call `explain` (module={m}, target={2}) for its strings, calls, callers and fields.\n"
      "2. Call `decompile` (module={m}, function={2}) and read the code. Follow unnamed callees "
      "(sub_<VA>) that look important with `explain` or `decompile`.\n"
      "3. Call `callers` (module={m}, function={2}) and decompile one or two callers to see how "
      "it is used and what its arguments mean.\n"
      "4. If it references strings, `strings` with a distinctive substring finds related text.\n"
      "Then summarise: what the function does, its parameters and return value, side effects "
      "(globals and struct fields written), and a proposed name with the evidence for it. "
      "Only call names_set if the user asks you to record the name." },
    { "find_global_writers", "Find who writes a global",
      "Find every function that writes a global variable (or a field of the object it points to), "
      "and with what values.",
      "module", "The binary's file name.", "global", "The global: g_<VA>, a data address (RVA/VA) or a data name.",
      "Find who writes the global {2} in {m}.\n"
      "1. Call `explain` (module={m}, target={2}): for a global it lists the writer functions and "
      "the values they store.\n"
      "2. Call `xrefs` (module={m}, target={2}, all=true) for every code site that references it.\n"
      "3. Decompile the writers that matter and note the conditions under which they write.\n"
      "4. If {2} holds a pointer to an object, `fieldio` (module={m}, disp=<offset>, via={2}) "
      "lists who reads/writes a field of that object.\n"
      "Report each writer (name/address), the value written, and when it happens." },
    { "find_by_string", "Find code by a string",
      "Find the code that uses a piece of text (an error message, a log line, a name).",
      "module", "The binary's file name.", "text", "Text that appears in the binary (case-insensitive).",
      "Find the code in {m} that uses the text \"{2}\".\n"
      "1. Call `strings` (module={m}, pattern={2}) to find the literal(s) and their addresses.\n"
      "2. For each relevant literal, call `xrefs` (module={m}, target=<the literal's address>) to "
      "find the functions that reference it.\n"
      "3. `decompile` those functions and explain what they do with the text.\n"
      "An alternative for many strings at once: `sql` with SELECT ... FROM strings JOIN "
      "string_refs (see sql_schema)." },
};

} // namespace

Value ListPrompts() {
    Array r;
    for (const auto& p : kPrompts) {
        Array args;
        for (auto [n, d] : { std::pair<const char*, const char*>{ p.arg1, p.arg1desc }, { p.arg2, p.arg2desc } }) {
            Object a; a["name"] = Value(n); a["description"] = Value(d); a["required"] = Value(true);
            args.push_back(Value(a));
        }
        Object o; o["name"] = Value(p.name); o["title"] = Value(p.title);
        o["description"] = Value(p.description); o["arguments"] = Value(args);
        r.push_back(Value(o));
    }
    return Value(r);
}

bool GetPrompt(const std::string& name, const Value& args, Value& result, std::string& err) {
    for (const auto& p : kPrompts) {
        if (name != p.name) continue;
        std::string m = args[p.arg1].str(), two = args[p.arg2].str();
        if (m.empty() || two.empty()) { err = std::string("prompt ") + p.name + " needs arguments " + p.arg1 + " and " + p.arg2; return false; }
        std::string t = p.text;
        auto rep = [&](const std::string& k, const std::string& v) {
            for (size_t i = t.find(k); i != std::string::npos; i = t.find(k, i + v.size())) t.replace(i, k.size(), v); };
        rep("{m}", m); rep("{2}", two);
        Object content; content["type"] = Value("text"); content["text"] = Value(t);
        Object msg; msg["role"] = Value("user"); msg["content"] = Value(content);
        Object o; o["description"] = Value(p.description); o["messages"] = Value(Array{ Value(msg) });
        result = Value(o);
        return true;
    }
    err = "Unknown prompt: " + name;
    return false;
}

} // namespace rmmcp
