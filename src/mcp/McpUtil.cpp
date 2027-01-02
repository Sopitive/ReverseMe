// McpUtil.cpp -- running the CLI as a child, UTF-8 hygiene, and the verb
// classification that the allow flags (--allow-write, --allow-live) enforce.
#include "mcp/McpInternal.h"
#include "help/HelpData.h"
#include "ask/AskForm.h"
#include "StoreAnchor.h"

#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <set>

namespace rmmcp {

plat::ProcResult RunSelf(const Options& opt, const std::vector<std::string>& args,
                         int timeoutSec, const std::atomic<bool>* cancel) {
    std::vector<std::string> argv;
    argv.reserve(args.size() + 1);
    argv.push_back(opt.self);
    for (auto& a : args) argv.push_back(a);
    const int t = timeoutSec > 0 ? timeoutSec : opt.timeoutSec;
    return plat::RunProcess(argv, t * 1000, cancel, (size_t)64 << 20, opt.confine);
}

std::string Utf8Clean(const std::string& s) {
    std::string o;
    o.reserve(s.size());
    const unsigned char* p = (const unsigned char*)s.data();
    const size_t n = s.size();
    for (size_t i = 0; i < n;) {
        unsigned char c = p[i];
        size_t len = c < 0x80 ? 1 : (c >> 5) == 6 ? 2 : (c >> 4) == 14 ? 3 : (c >> 3) == 30 ? 4 : 0;
        bool ok = len != 0 && i + len <= n;
        for (size_t k = 1; ok && k < len; ++k) ok = (p[i + k] & 0xC0) == 0x80;
        if (ok && len == 2) ok = c >= 0xC2;                                   // overlong
        if (ok && len == 3) ok = !(c == 0xE0 && p[i + 1] < 0xA0) && !(c == 0xED && p[i + 1] >= 0xA0);
        if (ok && len == 4) ok = c <= 0xF4 && !(c == 0xF0 && p[i + 1] < 0x90) && !(c == 0xF4 && p[i + 1] >= 0x90);
        if (ok && len == 1 && c < 0x20 && c != '\n' && c != '\t' && c != '\r') ok = false;
        if (ok) { o.append(s, i, len); i += len; }
        else { o += "\xEF\xBF\xBD"; ++i; }
    }
    return o;
}

std::string CleanStderr(const std::string& err, size_t cap) {
    std::string o;
    size_t i = 0;
    while (i < err.size()) {
        size_t e = err.find('\n', i);
        std::string line = err.substr(i, e == std::string::npos ? std::string::npos : e - i);
        i = e == std::string::npos ? err.size() : e + 1;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.find('\r') != std::string::npos) continue;              // progress meter
        if (line.rfind("[ReverseMe] store:", 0) == 0 || line.rfind("[ReverseMe] names:", 0) == 0) continue;
        if (line.rfind("[db] ", 0) == 0 || line.rfind("  indexed ", 0) == 0) continue;
        if (line.empty() && (o.empty() || o.back() == '\n')) continue;
        o += line; o += '\n';
    }
    if (o.size() > cap) { o.resize(cap); o += "\n[... stderr truncated]\n"; }
    return Utf8Clean(o);
}

std::string CanonicalVerb(const std::string& spelling) {
    for (const auto& v : rmhelp::Verbs()) {
        if (spelling == v.name) return v.name;
        std::string al = v.aliases;
        size_t i = 0;
        while (i < al.size()) {
            size_t e = al.find(' ', i);
            if (al.substr(i, e == std::string::npos ? std::string::npos : e - i) == spelling) return v.name;
            if (e == std::string::npos) break;
            i = e + 1;
        }
    }
    return std::string();
}

namespace {
bool LooksLikeAddress(const std::string& s) {
    std::string t = s;
    if (t.size() > 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X')) t = t.substr(2);
    if (t.empty() || t.size() > 16) return false;
    for (char c : t) if (!std::isxdigit((unsigned char)c)) return false;
    return true;
}
bool Has(const std::vector<std::string>& a, const char* f) {
    for (size_t i = 1; i < a.size(); ++i) if (OptionName(a[i]) == f) return true;
    return false;
}
// "--dry-run" excuses a writing form only for a verb that documents it: another verb would ignore the option and write.
bool DryRun(const std::string& verb, const std::vector<std::string>& a) {
    for (const auto& v : rmhelp::Verbs()) {
        if (verb != v.name) continue;
        const std::string doc = std::string(v.synopsis) + "\n" + v.options;
        return (Has(a, "--dry-run") && doc.find("--dry-run") != std::string::npos) ||
               (Has(a, "-n") && doc.find("--dry-run, -n") != std::string::npos);
    }
    return false;
}
} // namespace

std::string OptionName(const std::string& arg) {
    size_t e = arg.size() > 1 && arg[0] == '-' ? arg.find('=') : std::string::npos;
    return arg.substr(0, e);
}

Access ClassifyCommand(const std::vector<std::string>& argv, std::string& why) {
    why.clear();
    if (argv.empty()) { why = "no verb"; return Access::Blocked; }
    const std::string spelled = argv[0];
    if (spelled.rfind("__", 0) == 0) { why = "internal worker verb"; return Access::Blocked; }
    std::string verb = CanonicalVerb(spelled);
    if (verb.empty()) verb = spelled;
    if (verb == "mcp") { why = "the MCP server cannot start itself"; return Access::Blocked; }
    if (verb == "repl") { why = "repl is interactive (use script, or one call per command)"; return Access::Blocked; }
    const bool dry = DryRun(verb, argv);

    // Live: the help registry's "live" category, plus the live form of `vtable`.
    for (const auto& v : rmhelp::Verbs())
        if (verb == v.name && std::strcmp(v.category, "live") == 0) {
            why = "'" + verb + "' talks to a live process"; return Access::Live; }
    if (verb == "instrument" || verb == "trace") { why = "'" + verb + "' instruments a live process"; return Access::Live; }
    if (verb == "vtable" && argv.size() == 3 && LooksLikeAddress(argv[1]) && !Has(argv, "--dll")) {
        why = "`vtable <address> <count>` reads a live process"; return Access::Live; }
    if (verb == "patches" && Has(argv, "--live")) { why = "'patches --live' reads a running process"; return Access::Live; }
    if (verb == "script") { why = "script runs any verb (needs --allow-write and --allow-live)"; return Access::Live; }

    // Writes: the store, dllpaths.txt, a file the caller names, or data sent off the machine.
    for (size_t i = 1; i < argv.size(); ++i) {
        const std::string a = OptionName(argv[i]);
        if (a == "--dll") { why = "--dll records the path in .reverseme/dllpaths.txt"; return Access::Write; }
        if (a == "--out-file") { why = "--out-file writes a file"; return Access::Write; }
        if (a == "-o" || (a == "--out" && verb != "calltree" && verb != "symbols")) {
            why = a + " writes a file"; return Access::Write; }
        if (a == "--apply" && !dry) { why = "--apply writes the annotation store"; return Access::Write; }
        if (a == "--import-bytecmp" || a == "--import-semantic" || a == "--import-equiv" || a == "--import-emit") { why = a + " writes the database"; return Access::Write; }
    }
    if (verb == "ask") {   // the question form sends digests to a remote service and stores answers; --dry-run / --list-questions send nothing
        std::vector<std::string> av = { "reverseme" }; for (const auto& a : argv) av.push_back(a);
        std::vector<char*> cv; for (auto& a : av) cv.push_back(const_cast<char*>(a.c_str()));
        bool form = jask::IsQuestionForm((int)cv.size(), cv.data());
        if (form && !dry && !Has(argv, "--list-questions")) { why = "ask sends function digests to a remote service and stores the answers (and tags with --apply)"; return Access::Write; }
        return Access::Read;
    }
    if (verb == "locate") { why = "locate sends function digests to the configured model"; return Access::Write; }
    if (verb == "class" && argv.size() > 1 && !dry) {   // the class association layer's set commands write the annotation store
        static const std::set<std::string> kSet = { "define", "assign", "unassign", "rename", "delete", "import" };
        if (kSet.count(argv[1])) { why = "'class " + argv[1] + "' writes the annotation store"; return Access::Write; }
    }
    if (verb == "code" && argv.size() > 1 && argv[1] == "index") { why = "code index writes the code index database (and --decompiled decompiles the module into the cache)"; return Access::Write; }
    static const std::set<std::string> kAlways = { "label", "tag", "untag", "emit", "decompile-all", "classify" };
    if (kAlways.count(verb)) {
        why = verb == "classify" ? "classify sends function digests to a remote service and stores answers"
                                 : "'" + verb + "' writes the store or an output directory";
        return Access::Write;
    }
    const std::string sub = argv.size() > 2 ? argv[2] : std::string();
    if (verb == "cachegc" && !dry) { why = "cachegc deletes cache folders"; return Access::Write; }
    if (verb == "names" && sub == "import") {
        if (!dry) { why = "names import writes the store"; return Access::Write; }
        for (size_t i = 1; i + 1 < argv.size(); ++i)
            if (argv[i] == "--from" && (argv[i + 1] == "ida" || argv[i + 1] == "ghidra")) { why = "names import --from " + argv[i + 1] + " runs an external program"; return Access::Write; }
        return Access::Read;
    }
    if (verb == "import") {   // --from ida|ghidra runs an external program even with --dry-run
        if (!dry) { why = "import writes the annotation and user-type stores"; return Access::Write; }
        for (size_t i = 1; i + 1 < argv.size(); ++i) if (argv[i] == "--from" && argv[i + 1] != "file") { why = "import --from " + argv[i + 1] + " runs an external program"; return Access::Write; }
        return Access::Read;
    }
    if (verb == "sigs" && (((argv.size() > 1 && argv[1] == "make") || sub == "make") || (sub == "clear" && !dry))) {
        why = "sigs " + std::string(sub == "clear" ? "clear" : "make") + " writes"; return Access::Write; }
    if (verb == "sigs" && sub == "clear") return Access::Read;      // (a dry run)
    if (verb == "cachegc") return Access::Read;                     // (a dry run)
    if (verb == "sdk" && !dry) {
        if (argv.size() > 1 && argv[1] == "extract") { why = "sdk extract writes an output directory"; return Access::Write; }
        if (Has(argv, "--apply")) { why = "sdk names --apply writes the annotation store"; return Access::Write; }
        if (argv.size() > 1 && (argv[1] == "auto" || argv[1] == "types") && (Has(argv, "--out") || Has(argv, "-o"))) { why = "sdk " + argv[1] + " --out writes files"; return Access::Write; }
    }
    static const std::set<std::string> kTypesWrite = { "import", "apply", "set-arg", "set-ret", "set-global",
                                                       "set-local", "set-tls-block", "unset" };
    if (verb == "types" && kTypesWrite.count(sub)) {
        if (dry) return Access::Read;
        why = "types " + sub + " writes the user-type store"; return Access::Write; }
    if (verb == "probe" && dry) return Access::Read;
    if (verb == "compare" && !Has(argv, "--no-fetch")) {
        why = "compare without --no-fetch may fetch and store reference output"; return Access::Write; }
    if (verb == "compare") return Access::Read;
    return ReadOnlyCommand(verb, argv, why) ? Access::Read : Access::Write;
}

void ConfineIfReadOnly(Options& opt, std::string& note) {
    if (opt.allowWrite || opt.allowLive) return;
    auto env = [](const char* k) { const char* v = std::getenv(k); return std::string(v ? v : ""); };
    const std::string home = env("HOME"), xdg = env("XDG_CACHE_HOME").empty() ? home + "/.cache" : env("XDG_CACHE_HOME");
    const std::string cache = env("REVERSEME_CACHE_DIR").empty() ? rmstore::SubDir("cache") : env("REVERSEME_CACHE_DIR");
    std::error_code ec;
    const std::string abs = std::filesystem::absolute(FsPath(cache), ec).string();
    opt.confine = plat::ReadOnlyConfine({ abs, xdg + "/ReverseMe", home + "/.cache/reverseme", home + "/.cache/reverseme-sdknames" }, abs + "/tmp", note);
}

} // namespace rmmcp
