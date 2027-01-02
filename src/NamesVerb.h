#pragma once
#include "rust_demangle.h"
// ---------------------------------------------------------------------------
// NamesVerb.h  --  `names <module> stats|list|resolve|import|export`
//
// Included INTO Cli.cpp (after AnnotTarget), so it uses that TU's static
// helpers: AnnotTarget, LoadPeImage/ExSec, JsonEsc, ExeDir-based tool lookup.
// The provider itself (precedence, auto-name filter, resolver) is Names.h.
// See docs/NAMES.md for the user-facing description.
//
//   names <mod> stats   [--json]
//   names <mod> list    [pattern] [--source project|store|export] [--by WHO] [--max N] [--json]
//   names <mod> resolve <tok|rva> ...           how a token resolves + where the name came from
//   names <mod> import  --from ida <db.i64|db.idb> [--native|--idalib] [--no-copy]
//                       --from ghidra <project.gpr|project-dir> <program>
//                       --from file <names.json|.csv|.txt>
//                       [--force] [--dry-run] [--funcs-only] [--by WHO] [--confidence high|med|low]
//   names <mod> export  --format ida-py|ghidra-py|ghidra-java|json|csv [--out FILE] [--all] [--source S]
// ---------------------------------------------------------------------------
#ifdef _WIN32
#include "compat/win/rm_win_extra.h"
#include "help/Help.h"   // UsageHint: usage errors exit 2 and point at `reverseme help <verb>`
#else
#include <sys/wait.h>
#endif
#include <unistd.h>
#include <fcntl.h>
#include <filesystem>
#include <regex>
#include "CheckRefs.h"   // names <module> check-refs
#include "import/Doc.h"
#include "import/IdbNative.h"   // names import --from ida: the native .idb/.i64 reader (no idalib / Python)
#include "templ/Families.h"

namespace namesverb {

// ---- process helpers -------------------------------------------------------
// fork/exec with extra env; the child's stdout is sent to OUR stderr so a
// `--json` stdout stays one document.
inline int RunProc(const std::vector<std::string>& args, const std::vector<std::pair<std::string, std::string>>& env = {}) {
#ifdef _WIN32
    return rmwin::RunWait(args, env, /*stdoutToStderr*/true);   // CreateProcess (compat/win/win_process.cpp)
#else
    fflush(stdout); fflush(stderr);
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        dup2(2, 1);
        for (auto& kv : env) setenv(kv.first.c_str(), kv.second.c_str(), 1);
        std::vector<char*> av; for (auto& a : args) av.push_back(const_cast<char*>(a.c_str())); av.push_back(nullptr);
        execvp(av[0], av.data());
        fprintf(stderr, "[ERROR] cannot run %s: %s\n", av[0], strerror(errno));
        _exit(127);
    }
    int st = 0; if (waitpid(pid, &st, 0) < 0) return -1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128;
#endif
}

inline std::string MakeTempDir() {
    const char* t = getenv("TMPDIR"); std::string tmpl = std::string((t && *t) ? t : "/tmp") + "/reverseme-names-XXXXXX";
    std::vector<char> b(tmpl.begin(), tmpl.end()); b.push_back(0);
    return mkdtemp(b.data()) ? std::string(b.data()) : std::string();
}

// tools/ lives in the repo. REVERSEME_TOOLS_DIR wins; else walk up from the exe
// (build/ -> repo). Never the current folder or REVERSEME_ROOT (the project someone opened): these scripts are run.
inline std::string ToolsDir() {
    if (const char* e = getenv("REVERSEME_TOOLS_DIR"); e && *e) return e;
    for (std::string d = rmstore::ExeDir(); !d.empty(); ) {
        if (rmnames::FileExists(d + "/tools/ida_export_names.py")) return d + "/tools";
        size_t s = d.find_last_of('/'); if (s == std::string::npos || s == 0) break; d = d.substr(0, s);
    }
    return rmstore::ExeDir() + "/tools";
}

inline std::string ReadFile(const std::string& p) { std::ifstream f(p, std::ios::binary); std::ostringstream ss; ss << f.rdbuf(); return ss.str(); }

// ---- ingest ----------------------------------------------------------------
struct Item { uint64_t addr = 0; bool isRva = false; std::string name, kind, comment, proto, decorated; bool user = true; };
struct Doc  { std::string tool, sha, from; uint64_t imageBase = 0; bool haveBase = false; std::vector<Item> items;
               size_t generic = 0; };   // proj: generic labels skipped (method_N/ctor/dtor/...)

// ---- MSVC decorated name -> short qualified display name --------------------
// "?data_mine_insert_multiplayer_statistics@@YAXXZ" -> "data_mine_insert_multiplayer_statistics"
// "??1c_foo@ns@@QEAA@XZ" -> "ns::c_foo::~c_foo",  "??_7c_foo@@6B@" -> "c_foo::`vftable'"
// Returns "" for anything it doesn't fully understand (templates, etc.); the caller then
// tries llvm-undname, and failing that keeps the decorated name.
inline std::string MsvcShortName(const std::string& m) {
    if (m.size() < 3 || m[0] != '?') return "";
    size_t i = 1; std::vector<std::string> back;
    enum K { Plain, Ctor, Dtor, Vft, Sdd, Vdd, DynInit, DynExit, Op } kind = Plain; std::string op;
    if (m[1] == '?') {
        static const std::pair<const char*, const char*> ops[] = {
            {"_U", "operator new[]"}, {"_V", "operator delete[]"}, {"2", "operator new"}, {"3", "operator delete"},
            {"4", "operator="}, {"8", "operator=="}, {"9", "operator!="}, {"A", "operator[]"}, {"C", "operator->"},
            {"D", "operator*"}, {"G", "operator-"}, {"H", "operator+"}, {"M", "operator<"}, {"N", "operator<="},
            {"O", "operator>"}, {"P", "operator>="}, {"R", "operator()"}, {"Y", "operator+="}, {"Z", "operator-="} };
        if (m.compare(2, 3, "__E") == 0) { kind = DynInit; i = 5; }
        else if (m.compare(2, 3, "__F") == 0) { kind = DynExit; i = 5; }
        else if (m[2] == '0') { kind = Ctor; i = 3; }
        else if (m[2] == '1') { kind = Dtor; i = 3; }
        else if (m.compare(2, 2, "_7") == 0) { kind = Vft; i = 4; }
        else if (m.compare(2, 2, "_G") == 0) { kind = Sdd; i = 4; }
        else if (m.compare(2, 2, "_E") == 0) { kind = Vdd; i = 4; }
        else { bool f = false; for (auto& o : ops) { size_t n = strlen(o.first);
                   if (m.compare(2, n, o.first) == 0) { kind = Op; op = o.second; i = 2 + n; f = true; break; } }
               if (!f) return ""; }
    }
    auto frag = [&](std::string& out) -> bool {
        if (i >= m.size()) return false;
        if (isdigit((unsigned char)m[i])) { size_t k = (size_t)(m[i] - '0'); if (k >= back.size()) return false; out = back[k]; ++i; return true; }
        if (m[i] == '?' || m[i] == '$') return false;                 // template / nested special: give up
        size_t e = m.find('@', i); if (e == std::string::npos || e == i) return false;
        out = m.substr(i, e - i); i = e + 1; if (back.size() < 10) back.push_back(out); return true;
    };
    std::vector<std::string> parts;                                  // innermost first
    while (i < m.size() && m[i] != '@') { std::string f; if (!frag(f)) return ""; parts.push_back(f); }
    if (i >= m.size() || parts.empty()) return "";
    std::string q; for (size_t k = parts.size(); k-- > 0; ) q += (q.empty() ? "" : "::") + parts[k];
    const std::string& cls = parts[0];
    switch (kind) {
        case Plain:   return q;
        case Ctor:    return q + "::" + cls;
        case Dtor:    return q + "::~" + cls;
        case Vft:     return q + "::`vftable'";
        case Sdd:     return q + "::`scalar deleting dtor'";
        case Vdd:     return q + "::`vector deleting dtor'";
        case DynInit: return "`dynamic initializer for '" + q + "''";
        case DynExit: return "`dynamic atexit destructor for '" + q + "''";
        case Op:      return q + "::" + op;
    }
    return "";
}

// Qualified name out of a full llvm-undname line ("public: void __cdecl ns::c<int>::f(int)" -> "ns::c<int>::f").
inline std::string NameFromFullDemangle(const std::string& full) {
    int angle = 0, paren = 0; bool tick = false; size_t cut = full.size();
    for (size_t k = 0; k < full.size(); ++k) { char c = full[k];
        if (c == '`') tick = true; else if (c == '\'' && tick) tick = false;
        else if (tick) continue;
        else if (c == '<') ++angle; else if (c == '>') { if (angle) --angle; }
        else if (c == '(' && angle == 0) { if (k >= 8 && full.compare(k - 8, 8, "operator") == 0) continue; cut = k; break; } }
    std::string head = full.substr(0, cut);
    angle = 0; tick = false; size_t start = 0;
    for (size_t k = 0; k < head.size(); ++k) { char c = head[k];
        if (c == '`') tick = true; else if (c == '\'' && tick) tick = false;
        else if (tick) continue;
        else if (c == '<') ++angle; else if (c == '>') { if (angle) --angle; }
        else if (c == ' ' && angle == 0) start = k + 1; }
    (void)paren;
    // "void * __cdecl operator new(...)": the space inside `operator new` is not a separator
    if (start >= 9 && head.compare(start - 9, 9, "operator ") == 0) {
        size_t k = start - 9; while (k > 0 && head[k - 1] != ' ') --k; start = k; }
    std::string r = head.substr(start);
    while (!r.empty() && r.back() == ' ') r.pop_back();
    return r;
}

// Demangle a batch: internal short form first, llvm-undname (if installed) for the rest.
inline void DemangleAll(std::vector<Item>& items) {
    std::vector<size_t> hard;
    for (size_t k = 0; k < items.size(); ++k) {
        Item& it = items[k]; if (it.name.empty()) continue;
        // Rust (legacy `_ZN...E` / v0 `_R...`) -- its own scheme, decoded dependency-free, before the MSVC `?` path.
        { std::string rust; if (rustdemangle::rustDemangle(it.name, rust)) { it.decorated = it.name; it.name = rust; continue; } }
        if (it.name[0] != '?') continue;
        std::string s = MsvcShortName(it.name);
        if (!s.empty()) { it.decorated = it.name; it.name = s; } else hard.push_back(k);
    }
    if (hard.empty()) return;
    const char* tool = getenv("REVERSEME_UNDNAME"); std::string undname = (tool && *tool) ? tool : "llvm-undname";
    std::string tmp = MakeTempDir(); if (tmp.empty()) return;
    std::string in = tmp + "/in.txt", out = tmp + "/out.txt";
    { std::ofstream f(in); for (size_t k : hard) f << items[k].name << "\n"; }
    // no shell (cmd.exe on Windows rejects the quoting and `2>/dev/null`): the tool reads `in`, writes `out`
#ifdef _WIN32
    int rc = rmwin::RunFiles({ undname }, in, out);
#else
    int rc = -1;
    { fflush(stdout); fflush(stderr);
      pid_t pid = fork();
      if (pid == 0) {
          // (descriptors, not freopen: glibc crashes on freopen of a TermSafe.h stream)
          const int i = open(in.c_str(), O_RDONLY), o = open(out.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600), e = open("/dev/null", O_WRONLY);
          if (i < 0 || o < 0 || e < 0 || dup2(i, 0) < 0 || dup2(o, 1) < 0 || dup2(e, 2) < 0) _exit(126);
          execlp(undname.c_str(), undname.c_str(), (char*)nullptr);
          _exit(127);
      }
      int st = 0; if (pid > 0 && waitpid(pid, &st, 0) >= 0) rc = WIFEXITED(st) ? WEXITSTATUS(st) : 128; }
#endif
    // exits non-zero if ANY name failed; the rest are still valid
    if (rc != -1 && rmnames::FileExists(out)) {
        // stdin mode prints "<input>\n<output>\n\n" per name; on an error the output line is
        // missing (the message goes to stderr), so split on blank lines, not on line pairs.
        // Key each output by the echoed input line, so one odd record can't shift the rest.
        std::string all = ReadFile(out); std::map<std::string, std::string> res; size_t p0 = 0;
        while (p0 < all.size()) {
            size_t e = all.find("\n\n", p0); std::string rec = all.substr(p0, e == std::string::npos ? std::string::npos : e - p0);
            p0 = (e == std::string::npos) ? all.size() : e + 2;
            while (!rec.empty() && rec[0] == '\n') rec.erase(0, 1);
            size_t nl = rec.find('\n'); if (rec.empty() || nl == std::string::npos) continue;
            res[rec.substr(0, nl)] = rec.substr(nl + 1);
        }
        for (size_t k : hard) {
            auto it = res.find(items[k].name); if (it == res.end() || it->second.empty()) continue;
            std::string s = NameFromFullDemangle(it->second);
            // An extraction that still carries an access specifier or a parameter list
            // (conversion operators inside local-static names) is worse than the
            // decorated form -- keep that one decorated.
            if (s.empty() || s.find('(') != std::string::npos || s.find("public:") != std::string::npos || s.find("__cdecl") != std::string::npos ||
                s.find("private:") != std::string::npos || s.find("protected:") != std::string::npos) continue;
            items[k].decorated = items[k].name; items[k].name = s;
        }
    }
    std::error_code ec; std::filesystem::remove_all(tmp, ec);
}

// GUI-generated placeholders in .proj label sets: per-class `method_N`/`ctor`/`dtor` slots,
// switch labels. Real labels on an address, but not names you can search for.
inline bool IsGenericLabel(const std::string& n) {
    static const char* kStems[] = { "method", "ctor", "dtor", "vfunc", "deallocate", "switchD", "switchdataD", "default",
                                    "caseD", "thunk_FUN", "DelayLoad_Ordinal", "vftable" };
    std::string stem = n; while (!stem.empty()) {
        size_t us = stem.rfind('_'); if (us == std::string::npos) break;
        std::string tail = stem.substr(us + 1); bool hex = !tail.empty();
        for (char c : tail) if (!isxdigit((unsigned char)c)) hex = false;
        if (!hex) break; stem = stem.substr(0, us); }
    if (stem.compare(0, 9, "vftable_") == 0) return true;
    for (const char* s : kStems) if (stem == s) return true;
    return n.compare(0, 8, "vftable_") == 0;
}

struct ProjBlock { std::string name, dll; std::string labels, dataLabels; };
inline std::vector<ProjBlock> ParseProjFile(const std::string& path) {
    std::vector<ProjBlock> out; std::ifstream f(path, std::ios::binary); std::string line; ProjBlock* cur = nullptr;
    while (std::getline(f, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
        if (line == "[binary]") { out.emplace_back(); cur = &out.back(); continue; }
        if (!line.empty() && line[0] == '[') { cur = nullptr; continue; }
        if (!cur) continue;
        if (line.rfind("name=", 0) == 0) cur->name = line.substr(5);
        else if (line.rfind("dll=", 0) == 0) cur->dll = line.substr(4);
        else if (line.rfind("labels=", 0) == 0) cur->labels = line.substr(7);
        else if (line.rfind("dataLabels=", 0) == 0) cur->dataLabels = line.substr(11);
    }
    return out;
}
inline void SplitLabels(const std::string& blob, const char* kind, std::vector<Item>& out) {
    size_t p = 0;
    while (p < blob.size()) { size_t bar = blob.find('|', p);
        std::string part = blob.substr(p, bar == std::string::npos ? std::string::npos : bar - p);
        size_t colon = part.find(':'); uint64_t a = 0;
        if (colon != std::string::npos && rmnames::ParseHexTok(part.substr(0, colon), a) && colon + 1 < part.size()) {
            Item it; it.addr = a; it.name = part.substr(colon + 1); it.kind = kind; it.user = true; out.push_back(it); }
        if (bar == std::string::npos) break; p = bar + 1; }
}

inline bool NumOrHex(const rmjson::Value& v, uint64_t& out) {
    if (v.isNum()) { out = (uint64_t)v.n; return true; }
    if (v.isStr()) return rmnames::ParseHexTok(rmnames::Trim(v.s), out);
    return false;
}

inline bool ItemFromObj(const rmjson::Value& o, Item& it) {
    it.name = o["name"].str(); if (it.name.empty()) it.name = o["label"].str();
    if (it.name.empty()) return false;
    if (NumOrHex(o["rva"], it.addr)) it.isRva = true;
    else if (!(NumOrHex(o["va"], it.addr) || NumOrHex(o["ea"], it.addr) || NumOrHex(o["address"], it.addr) || NumOrHex(o["addr"], it.addr))) return false;
    it.kind = o["kind"].str("func"); it.comment = o["comment"].str(); it.proto = o["prototype"].str();
    if (o["user"].type == rmjson::Type::Bool) it.user = o["user"].b;
    return true;
}

inline bool ParseJsonDoc(const std::string& text, Doc& d, std::string& err) {
    rmjson::Value v; if (!rmjson::Parse(text, v, err)) return false;
    if (v.isObj() && v.has("names")) {
        d.tool = v["tool"].str(d.tool); d.sha = rmnames::Lower(v["input_sha256"].str());
        if (v["image_base"].isStr() || v["image_base"].isNum()) d.haveBase = NumOrHex(v["image_base"], d.imageBase);
        for (auto& o : v["names"].a) { Item it; if (ItemFromObj(o, it)) d.items.push_back(it); }
        return true;
    }
    if (v.isArr()) { for (auto& o : v.a) { Item it; if (ItemFromObj(o, it)) d.items.push_back(it); } return true; }
    if (v.isObj()) {                                            // {"0x678780":"object_create", ...}
        for (auto& kv : v.o) { Item it; if (!rmnames::ParseHexTok(kv.first, it.addr) || !kv.second.isStr()) continue;
            it.name = kv.second.s; d.items.push_back(it); }
        return true;
    }
    err = "unrecognised JSON shape (want {names:[...]}, [{va|rva,name}], or {addr:name})"; return false;
}

// The native IDB reader's rm-import document -> the names document `names import` applies: every real name (as an
// RVA), the function's prototype when the database carries a type for it, and a comment at the function start.
inline void IdbDocToNames(const rmimport::Doc& nd, Doc& d) {
    d.tool = "ida"; d.sha = rmnames::Lower(nd.sha); d.imageBase = nd.imageBase; d.haveBase = nd.haveBase;
    std::map<uint32_t, const rmimport::FuncRec*> fn; for (auto& f : nd.funcs) fn.emplace(f.start, &f);
    std::map<uint32_t, std::string> reg, rep;
    for (auto& c : nd.comments) { auto& m = c.kind == "repeatable" ? rep : reg; if (!m.count(c.rva)) m[c.rva] = c.text; }
    for (auto& n : nd.names) {
        Item it; it.addr = n.rva; it.isRva = true; it.name = n.name; it.user = n.user;
        it.kind = n.kind == "function" ? "func" : n.kind.empty() ? "label" : n.kind;
        if (it.kind == "func") {
            auto c = reg.find(n.rva);
            if (c != reg.end()) it.comment = c->second;
            else if ((c = rep.find(n.rva)) != rep.end()) it.comment = c->second;
            auto f = fn.find(n.rva);
            if (f != fn.end() && f->second->hasProto) {           // the type without the name, as idc.get_type() spells it
                it.proto = f->second->prototype;
                std::string nm = f->second->name.empty() ? "sub" : f->second->name;
                size_t at = it.proto.find(" " + nm + "(");
                if (at != std::string::npos) it.proto.erase(at, nm.size() + 1);
            }
        }
        d.items.push_back(std::move(it));
    }
}

// CSV/TSV/whitespace text: "<addr> <name>" or "<name> <addr>"; '#' comments; a header row is skipped.
inline void ParseTextDoc(const std::string& text, Doc& d) {
    std::istringstream ss(text); std::string line;
    while (std::getline(ss, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
        std::string t = rmnames::Trim(line); if (t.empty() || t[0] == '#' || t.compare(0, 2, "//") == 0) continue;
        std::vector<std::string> f; std::string cur; bool csv = t.find(',') != std::string::npos || t.find('\t') != std::string::npos;
        for (char c : t) { bool sep = csv ? (c == ',' || c == '\t') : (c == ' ' || c == '\t');
            if (sep) { if (!cur.empty() || csv) f.push_back(rmnames::Trim(cur)); cur.clear(); } else cur += c; }
        f.push_back(rmnames::Trim(cur));
        for (auto& x : f) if (x.size() >= 2 && x.front() == '"' && x.back() == '"') x = x.substr(1, x.size() - 2);
        if (f.size() < 2) continue;
        Item it; uint64_t a = 0;
        if (rmnames::ParseHexTok(f[0], a) && !f[1].empty()) { it.addr = a; it.name = f[1]; }
        else if (rmnames::ParseHexTok(f[1], a) && !f[0].empty()) { it.addr = a; it.name = f[0]; }
        else continue;                                          // header / junk
        d.items.push_back(it);
    }
}

// ---- the verb --------------------------------------------------------------
inline int Usage() {
    std::cerr <<
        "usage: reverseme names <module> stats   [--json]\n"
        "       reverseme names <module> list    [pattern] [--source project|store|export] [--by WHO] [--template T] [--guesses|--no-guesses] [--max N] [--json]\n"
        "       reverseme names <module> audit   [--all] [--json]   (names vs the assert text right after each call)\n"
        "       reverseme names <module> resolve <name|addr> ...\n"
        "       reverseme names demangle <?decorated|@file> ...      (display form an import stores)\n"
        "       reverseme names <module> import  --from ida <db.i64|db.idb> [--native|--idalib] [--no-copy]\n"
        "                                         --from ghidra <project.gpr|project-dir> <program>\n"
        "                                         --from file <names.json|.csv|.txt>\n"
        "                                         --from proj <file.proj> [--block <name>]   (GUI project labels + dataLabels)\n"
        "                                         [--force] [--dry-run] [--funcs-only] [--by WHO] [--confidence high|med|low]\n"
        "       reverseme names <module> export  --format ida-py|ghidra-py|ghidra-java|json|csv [--out FILE] [--all] [--source S]\n"
        "   all forms take [--dll <path>]. Names are keyed by the binary's SHA-256; see docs/NAMES.md.\n";
    return rmhelp::UsageHint("names");
}

inline std::string PyStr(const std::string& s) {      // python/java string literal body
    std::string o; for (unsigned char c : s) { if (c == '\\' || c == '"') { o += '\\'; o += (char)c; }
        else if (c < 0x20 || c >= 0x7F) { char b[8]; snprintf(b, sizeof b, "\\x%02X", c); o += b; } else o += (char)c; }
    return o;
}

inline int Run(int argc, char** argv) {
    std::string dll, from, fmt, outPath, srcFilter, byFilter, byOverride, conf = "med", blockName;
    bool applyMap = false;   // import-map: write (default is proposals only)
    bool json = false, force = false, dry = false, funcsOnly = false, noCopy = false, all = false; int maxN = 0;
    bool forceNative = false, forceIdalib = false;   // import --from ida: require the native IDB reader / force idalib (Python)
    bool dupsOnly = false, regexList = false; std::string tplFilter;
    int guessFilter = 0;   // list: +1 = only guesses (`?` names), -1 = only confident names
    std::vector<std::string> pos;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dll = argv[++i];
        else if (a == "--from" && i + 1 < argc) from = argv[++i];
        else if (a == "--format" && i + 1 < argc) fmt = argv[++i];
        else if (a == "--block" && i + 1 < argc) blockName = argv[++i];
        else if ((a == "--out" || a == "-o") && i + 1 < argc) outPath = argv[++i];
        else if (a == "--source" && i + 1 < argc) srcFilter = argv[++i];
        else if (a == "--by" && i + 1 < argc) { byFilter = argv[++i]; byOverride = byFilter; }
        else if ((a == "--confidence" || a == "--conf") && i + 1 < argc) conf = argv[++i];
        else if (a == "--max" && i + 1 < argc) maxN = atoi(argv[++i]);
        else if (a == "--json") json = true;
        else if (a == "--force") force = true;
        else if (a == "--dry-run" || a == "-n") dry = true;
        else if (a == "--funcs-only") funcsOnly = true;
        else if (a == "--apply") applyMap = true;
        else if (a == "--no-copy") noCopy = true;
        else if (a == "--native") forceNative = true;
        else if (a == "--idalib") forceIdalib = true;
        else if (a == "--all") all = true;
        else if (a == "--dups" || a == "--duplicates") dupsOnly = true;
        else if (a == "--regex" || a == "-E") regexList = true;
        else if (a == "--template" && i + 1 < argc) tplFilter = argv[++i];
        else if (a == "--guesses" || a == "--guess") guessFilter = 1;
        else if (a == "--no-guesses" || a == "--confident") guessFilter = -1;
        else pos.push_back(a); }
    // `names demangle <decorated|@file>...`: the display form an import would store.
    if (!pos.empty() && pos[0] == "demangle") {
        std::vector<Item> items;
        for (size_t k = 1; k < pos.size(); ++k) {
            if (pos[k].size() > 1 && pos[k][0] == '@') { std::ifstream f(pos[k].substr(1)); std::string l;
                while (std::getline(f, l)) { if (!l.empty()) { Item it; it.name = l; items.push_back(it); } } }
            else { Item it; it.name = pos[k]; items.push_back(it); } }
        std::vector<std::string> orig; for (auto& it : items) orig.push_back(it.name);
        DemangleAll(items);
        for (size_t k = 0; k < items.size(); ++k) printf("%s\t%s\n", orig[k].c_str(), items[k].name.c_str());
        return 0;
    }
    // `names import-map <module> <file.map> [--apply]` == `names <module> import --from map <file.map>` (proposals unless --apply)
    bool mapVerb = false;
    if (pos.size() >= 3 && pos[0] == "import-map") { pos = { pos[1], "import", pos[2] }; from = "map"; mapVerb = true; dry = dry || !applyMap; }
    else if (pos.size() >= 2 && pos[1] == "import-map") { pos[1] = "import"; from = "map"; mapVerb = true; dry = dry || !applyMap; }
    if (pos.size() < 2) return Usage();
    std::string sub = pos[1];
    {   static const std::vector<std::string> kSubs = { "stats", "list", "audit", "resolve", "lookup", "check-refs", "import", "import-map", "export" };
        if (std::find(kSubs.begin(), kSubs.end(), sub) == kSubs.end())
            return rmhelp::UnknownSub("names", sub, kSubs, "reverseme names <module> stats|list|audit|resolve|check-refs|import|export ...  |  names demangle <name>...");
    }
    if (sub == "check-refs") return checkrefs::Run(pos, dll, json);
    std::string modName, path, sha; uint64_t base = 0;
    if (!AnnotTarget(pos[0], dll, modName, path, base, sha)) return 2;
    const rmnames::Provider* P = &rmnames::For(modName, path, base);

    // ------------------------------------------------------------------ stats
    if (sub == "stats") {
        size_t raw = 0; auto recs = annot::Load(sha, &raw);
        std::map<std::string, size_t> byAll;
        for (auto& kv : recs) ++byAll[kv.second.by.empty() ? "(unset)" : kv.second.by];
        std::map<std::string, size_t> win; for (auto& kv : P->best) ++win[rmnames::SrcName(kv.second.src)];
        if (json) {
            std::ostringstream o;
            o << "{\"module\":\"" << JsonEsc(modName) << "\",\"binary\":\"" << JsonEsc(path) << "\",\"sha256\":\"" << sha
              << "\",\"store_file\":\"" << JsonEsc(annot::PathForBuild(sha)) << "\",\"project_file\":\"" << JsonEsc(P->projPath)
              << "\",\"names\":" << P->best.size() << ",\"winning\":{\"project\":" << win["project"] << ",\"store\":" << win["store"]
              << ",\"export\":" << win["export"] << "},\"store\":{\"lines\":" << raw << ",\"records\":" << recs.size()
              << ",\"named\":" << P->storeNamed << ",\"auto_named_ignored\":" << P->storeAuto << ",\"unnamed\":" << P->storeUnnamed << ",\"by\":{";
            size_t k = 0; for (auto& kv : P->storeByBy) o << (k++ ? "," : "") << "\"" << JsonEsc(kv.first) << "\":" << kv.second;
            o << "}},\"project\":" << P->projCount << ",\"export\":" << P->exportCount << ",\"shadowed\":" << P->shadowed << ",\"other_builds\":[";
            k = 0; for (auto& ob : P->others) o << (k++ ? "," : "") << "{\"sha16\":\"" << ob.sha16 << "\",\"records\":" << ob.records << ",\"module\":\"" << JsonEsc(ob.module) << "\"}";
            o << "]}\n"; std::cout << o.str(); return 0;
        }
        printf("// names %s\n", modName.c_str());
        printf("binary        %s\n", path.c_str());
        printf("sha256        %s\n", sha.c_str());
        printf("store file    %s  (%zu line(s), %zu record(s) after last-write-wins)\n", annot::PathForBuild(sha).c_str(), raw, recs.size());
        printf("project file  %s\n", P->projPath.empty() ? "(none -- set REVERSEME_PROJECT / REVERSEME_PROJECT_DIR)" : P->projPath.c_str());
        printf("\nnames in effect: %zu   (winning source: project %zu, store %zu, export %zu)\n", P->best.size(), win["project"], win["store"], win["export"]);
        printf("  project labels   %zu\n", P->projCount);
        printf("  store names      %zu   (+%zu auto names like sub_/FUN_ ignored, %zu tag/note-only records)\n", P->storeNamed, P->storeAuto, P->storeUnnamed);
        if (!P->sharedStubs.empty()) {
            size_t nn = 0; for (auto& kv : P->sharedStubs) nn += kv.second;
            printf("  shared stubs     %zu address(es) carrying %zu registered names -> shown as shared_stub_<VA>, each name still resolves\n", P->sharedStubs.size(), nn);
        }
        for (auto& kv : P->storeByBy) printf("      by %-22s %zu\n", kv.first.c_str(), kv.second);
        printf("  PE exports       %zu\n", P->exportCount);
        if (P->shadowed) printf("  shadowed         %zu  (a lower-precedence name on an RVA that already had one)\n", P->shadowed);
        if (P->guesses) printf("  guesses          %zu  (*_PROP propagated or confidence=low; shown as name? -- `names %s list --guesses`)\n", P->guesses, modName.c_str());
        printf("\nall store records by writer (named or not):\n");
        for (auto& kv : byAll) printf("      by %-22s %zu\n", kv.first.c_str(), kv.second);
        if (!P->others.empty()) {
            printf("\nother builds in the store (NOT applied to this binary -- RVAs differ):\n");
            for (auto& ob : P->others) printf("  %s.jsonl  %6zu record(s)  %s\n", ob.sha16.c_str(), ob.records, ob.module.c_str());
        }
        return 0;
    }

    // ------------------------------------------------------------------- list
    if (sub == "list") {
        // A plain pattern is a case-insensitive substring (as it always was). It is an ECMAScript
        // regex (also case-insensitive, searched anywhere in the name) with --regex, or when it
        // contains | ^ $ ( [ or .* -- characters no stored name has.
        std::string raw = pos.size() >= 3 ? pos[2] : std::string(), pat = rmnames::Lower(raw);
        bool useRe = regexList || raw.find_first_of("|^$([") != std::string::npos || raw.find(".*") != std::string::npos;
        std::regex re;
        if (useRe && !raw.empty()) {
            try { re = std::regex(raw, std::regex::ECMAScript | std::regex::icase | std::regex::optimize); }
            catch (const std::regex_error& ex) { std::cerr << "[ERROR] names list: bad regex '" << raw << "': " << ex.what() << "\n"; return 2; }
        }
        size_t n = 0; std::ostringstream o; if (json) o << "{\"module\":\"" << JsonEsc(modName) << "\",\"names\":[";
        for (auto& kv : P->best) {
            const rmnames::Entry& e = kv.second;
            if (!raw.empty()) {                        // the pattern matches the stored spelling or the compact display one
                std::string disp = rmtempl::DisplayRaw(e.name); bool hit;
                if (useRe) hit = std::regex_search(e.name, re) || (disp != e.name && std::regex_search(disp, re));
                else hit = rmnames::Lower(e.name).find(pat) != std::string::npos || (disp != e.name && rmnames::Lower(disp).find(pat) != std::string::npos);
                if (!hit) continue;
            }
            if (!tplFilter.empty()) {                 // --template T: only members of that template (T = scope::name or scope::name::member)
                if (!rmtempl::IsTemplateish(e.name)) continue;
                rmtempl::Sym ty; if (e.name[0] == '?') ty = rmtempl::Demangle(e.name); else { rmtempl::Parser tp(e.name); ty = tp.ParseSymbol(); }
                if (!ty.ok) continue;
                rmtempl::Fam f = rmtempl::FamilyOf(ty.name); if (!f.ok) continue;
                std::string q = rmnames::Lower(f.scope.empty() ? f.tmpl : f.scope + "::" + f.tmpl), qm = q + "::" + rmnames::Lower(f.member), t = rmnames::Lower(tplFilter);
                if (!(q == t || qm == t || q.find(t) != std::string::npos)) continue;
            }
            if (!srcFilter.empty() && srcFilter != rmnames::SrcName(e.src)) continue;
            if (!byFilter.empty() && byFilter != e.by) continue;
            if (guessFilter > 0 && !e.guess) continue;
            if (guessFilter < 0 && e.guess) continue;
            if (maxN && (int)n >= maxN) break;
            if (json) o << (n ? "," : "") << "{\"rva\":\"0x" << std::hex << std::uppercase << kv.first << "\",\"va\":\"0x" << (base + kv.first) << std::dec
                        << "\",\"name\":\"" << JsonEsc(e.name) << "\",\"display\":\"" << JsonEsc(rmnames::Shown(e)) << "\",\"source\":\"" << rmnames::SrcName(e.src) << "\",\"by\":\"" << JsonEsc(e.by)
                        << "\",\"confidence\":\"" << JsonEsc(e.conf) << "\",\"guess\":" << (e.guess ? "true" : "false") << "}";
            else printf("+0x%-8X 0x%-12llX %-48s %s:%s%s%s\n", kv.first, (unsigned long long)(base + kv.first), rmnames::Shown(e).c_str(), rmnames::SrcName(e.src), e.by.c_str(),
                        e.conf.empty() ? "" : (" conf=" + e.conf).c_str(), e.guess ? "  [guess]" : "");
            ++n;
        }
        if (json) { o << "],\"count\":" << n << "}\n"; std::cout << o.str(); }
        else printf("// %zu name(s)%s\n", n, useRe && !raw.empty() ? "  (pattern read as a case-insensitive regex)" : "");
        return 0;
    }

    // ---------------------------------------------------------------- resolve
    // ------------------------------------------------------------------ audit
    // Cross-check names against the engine's own assert text. MSVC asserts compile to
    // `call F ; cmp ; jcc ok ; lea rcx,[rip+record] ; call assert_handler`, where the
    // record's first field is the asserted expression, e.g.
    // "player_mapping_get_input_user(player_index)==NONE". The identifier called first in
    // that expression IS F at that site. Votes are counted per callee over every call site;
    // a name that disagrees with a consistent vote is reported (R6), and an unnamed callee
    // with a consistent vote gets a suggestion. Nothing is written to the store.
    if (sub == "audit") {
        // Duplicate names first: one name on several addresses makes every verb that takes it
        // refuse (exit 2), so they are listed with where each copy came from.
        auto dups = rmnames::Duplicates(*P);
        auto dupJson = [&]() {
            std::ostringstream o; o << "\"duplicates\":["; size_t k = 0;
            for (auto& kv : dups) { o << (k++ ? "," : "") << "{\"name\":\"" << JsonEsc(kv.first) << "\",\"addresses\":[";
                for (size_t i = 0; i < kv.second.size(); ++i) { const rmnames::Entry* e = P->find(kv.second[i]);
                    o << (i ? "," : "") << "{\"rva\":\"0x" << std::hex << std::uppercase << kv.second[i] << std::dec << "\",\"shown\":\""
                      << JsonEsc(P->display(kv.second[i])) << "\",\"source\":\"" << (e ? rmnames::SrcName(e->src) : "?") << "\",\"by\":\""
                      << JsonEsc(e ? e->by : "") << "\"}"; }
                o << "]}"; }
            o << "]"; return o.str(); };
        auto dupText = [&]() {
            printf("// %zu name(s) on more than one address (verbs refuse these names; pass an address):\n", dups.size());
            for (auto& kv : dups) {
                const rmnames::Entry* e0 = P->find(kv.second[0]);
                printf("  DUPLICATE %-40s", (e0 && rmnames::Lower(e0->name) == kv.first ? e0->name : kv.first).c_str());
                for (uint32_t r : kv.second) { const rmnames::Entry* e = P->find(r);
                    printf("  +0x%X(%s%s%s)", r, e ? rmnames::SrcName(e->src) : "?", e && !e->by.empty() ? ":" : "", e ? e->by.c_str() : ""); }
                printf("\n");
            } };
        if (dupsOnly) {
            if (json) std::cout << "{\"module\":\"" << JsonEsc(modName) << "\"," << dupJson() << "}\n"; else dupText();
            return 0;
        }
        std::vector<uint8_t> img; std::vector<ExSec> secs;
        if (!LoadPeImage(path, img, secs)) { std::cerr << "[ERROR] couldn't load PE image\n"; return 2; }
        NativeAnalyze::Report rep; std::string err; NativeAnalyze::Analyze(path, rep, err);
        std::map<uint32_t, std::string> strAt; for (auto& se : rep.strings) if (se.value.size() >= 4) strAt[se.rva] = se.value;
        std::map<uint32_t, std::string> recs; RecordStrings(img, secs, base, strAt, recs);
        auto firstCall = [](const std::string& e) -> std::string {         // leading identifier followed by '('
            size_t i = 0; while (i < e.size() && (e[i] == '!' || e[i] == '(' || e[i] == ' ')) ++i;
            size_t j = i; while (j < e.size() && (isalnum((unsigned char)e[j]) || e[j] == '_' || e[j] == ':')) ++j;
            if (j == i || j >= e.size() || e[j] != '(') return "";
            std::string id = e.substr(i, j - i);
            bool upper = true; for (char c : id) if (islower((unsigned char)c)) { upper = false; break; }
            return upper ? "" : id; };                                          // ALL_CAPS = a macro, not a callee
        std::map<uint32_t, std::map<std::string, int>> votes;
        csh h = 0; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) return 4;
        cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
        for (auto& fe : rep.functions) {
            if (fe.endRva <= fe.beginRva || fe.endRva - fe.beginRva > 0x40000) continue;
            const ExSec* sc = nullptr; for (auto& x : secs) if (fe.beginRva >= x.va && fe.beginRva < x.va + x.rs) { sc = &x; break; }
            if (!sc || !(sc->ch & 0x20000000u)) continue;
            size_t fo = (size_t)sc->rp + (fe.beginRva - sc->va), len = (std::min)((size_t)(fe.endRva - fe.beginRva), img.size() - fo);
            cs_insn* ins = nullptr; size_t n = cs_disasm(h, img.data() + fo, len, base + fe.beginRva, 0, &ins);
            for (size_t i = 0; i < n; ++i) {
                if (ins[i].id != X86_INS_CALL || ins[i].detail->x86.op_count != 1 || ins[i].detail->x86.operands[0].type != X86_OP_IMM) continue;
                uint32_t callee = (uint32_t)(ins[i].detail->x86.operands[0].imm - base);
                bool testsRet = false;                                     // F's RETURN VALUE must be what is tested
                for (size_t k = i + 1; k < n && k <= i + 6; ++k) {
                    if (ins[k].id == X86_INS_CALL) break;                  // another call: the assert (if any) is not about F
                    const cs_x86& x = ins[k].detail->x86;
                    auto isRax = [](unsigned rg) { return rg == X86_REG_AL || rg == X86_REG_AX || rg == X86_REG_EAX || rg == X86_REG_RAX; };
                    bool isCmp = ins[k].id == X86_INS_TEST || ins[k].id == X86_INS_CMP;
                    if (!testsRet && !isCmp && x.op_count >= 1 && x.operands[0].type == X86_OP_REG && isRax(x.operands[0].reg)) break;   // rax overwritten: not F's result
                    if (isCmp && x.op_count >= 1 && x.operands[0].type == X86_OP_REG && isRax(x.operands[0].reg)) testsRet = true;
                    if (!testsRet) continue;
                    if (ins[k].id != X86_INS_LEA || x.op_count != 2 || x.operands[1].type != X86_OP_MEM || x.operands[1].mem.base != X86_REG_RIP) continue;
                    uint32_t r = (uint32_t)(ins[k].address + ins[k].size + x.operands[1].mem.disp - base);
                    auto it = recs.find(r); if (it == recs.end()) continue;
                    std::string expr = it->second.substr(0, it->second.find(" | "));
                    std::string id = firstCall(expr); if (!id.empty()) ++votes[callee][id];
                    break;
                }
            }
            if (n) cs_free(ins, n);
        }
        cs_close(&h);
        struct Row { uint32_t rva; std::string cur, said; int n, total; bool named; };
        std::vector<Row> rows;
        for (auto& kv : votes) {
            int total = 0; std::pair<std::string, int> top{ "", 0 };
            for (auto& v : kv.second) { total += v.second; if (v.second > top.second) top = v; }
            if (top.second < 2 && !all) continue;                          // one site is an anecdote
            if (top.second * 4 < total * 3) continue;                     // not consistent (< 75%)
            const rmnames::Entry* e = P->find(kv.first);
            std::string cur = e ? e->name : "";
            std::string curBare = cur; if (curBare.size() > 5 && curBare.compare(curBare.size() - 5, 5, "_PROP") == 0) curBare.resize(curBare.size() - 5);
            auto tail = [](const std::string& q) { size_t c = q.rfind("::"); return c == std::string::npos ? q : q.substr(c + 2); };
            if (e && (rmnames::Lower(tail(curBare)) == rmnames::Lower(tail(top.first)))) continue;   // agrees
            rows.push_back({ kv.first, cur, top.first, top.second, total, e != nullptr });
        }
        if (json) {
            std::ostringstream o; o << "{\"module\":\"" << JsonEsc(modName) << "\",\"findings\":[";
            for (size_t i = 0; i < rows.size(); ++i) { auto& r = rows[i];
                o << (i ? "," : "") << "{\"rva\":\"0x" << std::hex << std::uppercase << r.rva << std::dec << "\",\"current\":\"" << JsonEsc(r.cur)
                  << "\",\"asserts_say\":\"" << JsonEsc(r.said) << "\",\"votes\":" << r.n << ",\"sites\":" << r.total << "}"; }
            o << "]," << dupJson() << "}\n"; std::cout << o.str(); return 0;
        }
        size_t nCon = 0, nSug = 0;
        printf("// names %s audit: callee names vs the assert expression that follows each call\n", modName.c_str());
        for (auto& r : rows) if (r.named) { ++nCon;
            printf("  CONFLICT +0x%-8X %-48s asserts say %s  (%d/%d site(s))\n", r.rva, P->display(r.rva).c_str(), r.said.c_str(), r.n, r.total); }
        for (auto& r : rows) if (!r.named) { ++nSug;
            if (!all && nSug > 50) continue;
            printf("  suggest  +0x%-8X %-48s asserts say %s  (%d/%d site(s))\n", r.rva, P->display(r.rva).c_str(), r.said.c_str(), r.n, r.total); }
        if (!all && nSug > 50) printf("  ... %zu more suggestion(s) (--all)\n", nSug - 50);
        printf("// %zu conflict(s) with an existing name, %zu suggestion(s) for unnamed functions (>=2 agreeing sites, >=75%%; --all for single-site). Apply with `label`.\n", nCon, nSug);
        dupText();
        return 0;
    }

    if (sub == "resolve" || sub == "lookup") {
        if (pos.size() < 3) return Usage();
        int rc = 0;
        for (size_t i = 2; i < pos.size(); ++i) {
            uint32_t r = 0; std::string err;
            if (!rmnames::Resolve(*P, pos[i], r, err)) { std::cerr << "[ERROR] " << err << "\n"; rc = 4; continue; }
            const rmnames::Entry* e = P->find(r);
            printf("%-28s -> +0x%X (VA 0x%llX)  %s  [%s]\n", pos[i].c_str(), r, (unsigned long long)(base + r), P->display(r).c_str(),
                   e ? (std::string(rmnames::SrcName(e->src)) + ":" + e->by + (e->conf.empty() ? "" : " conf=" + e->conf) + (e->guess ? " GUESS" : "")).c_str() : "no name; sub_<VA> fallback");
            auto al = P->aliases.find(r);
            if (al != P->aliases.end()) {                              // ICF: several names, one function
                std::string l; for (auto& n : al->second) l += (l.empty() ? "" : ", ") + rmtempl::Display(n);
                printf("    // also: %s  (%zu more name(s) fold onto this address)\n", l.c_str(), al->second.size());
            }
            if (e && rmtempl::IsTemplateish(e->name) && rmtempl::Display(e->name) != e->name) printf("    // full: %s\n", e->name.c_str());
        }
        return rc;
    }

    // ----------------------------------------------------------------- export
    if (sub == "export") {
        if (fmt.empty()) fmt = "json";
        std::vector<std::pair<uint32_t, const rmnames::Entry*>> rows;
        for (auto& kv : P->best) {
            if (!all && srcFilter.empty() && kv.second.src == rmnames::Src::Export) continue;   // the binary already has those
            if (!srcFilter.empty() && srcFilter != rmnames::SrcName(kv.second.src)) continue;
            if (guessFilter < 0 && kv.second.guess) continue;      // --no-guesses: don't push guesses into IDA/Ghidra
            if (guessFilter > 0 && !kv.second.guess) continue;
            rows.push_back({ kv.first, &kv.second });
        }
        std::ostringstream o;
        if (fmt == "json") {
            o << "{\"tool\":\"reverseme\",\"module\":\"" << JsonEsc(modName) << "\",\"input_sha256\":\"" << sha << "\",\"image_base\":\"0x"
              << std::hex << std::uppercase << base << std::dec << "\",\"names\":[\n";
            for (size_t i = 0; i < rows.size(); ++i)
                o << (i ? ",\n" : "") << "{\"rva\":\"0x" << std::hex << std::uppercase << rows[i].first << "\",\"va\":\"0x" << (base + rows[i].first) << std::dec
                  << "\",\"name\":\"" << JsonEsc(rows[i].second->name) << "\",\"source\":\"" << rmnames::SrcName(rows[i].second->src)
                  << "\",\"by\":\"" << JsonEsc(rows[i].second->by) << "\"}";
            o << "\n]}\n";
        } else if (fmt == "csv") {
            o << "rva,va,name,source,by\n";
            for (auto& r : rows) { char b[64]; snprintf(b, sizeof b, "0x%X,0x%llX,", r.first, (unsigned long long)(base + r.first));
                o << b << r.second->name << "," << rmnames::SrcName(r.second->src) << "," << r.second->by << "\n"; }
        } else if (fmt == "ida-py" || fmt == "ida" || fmt == "idapython") {
            o << "# Generated by ReverseMe `names " << modName << " export --format ida-py`\n"
              << "# Applies " << rows.size() << " name(s) to " << modName << " (sha256 " << sha << ").\n"
              << "# IDA: File > Script file...   |  idalib: exec(open(path).read()) after idapro.open_database().\n"
              << "# Names are RVAs, rebased onto the database's image base. A name already set by a\n"
              << "# user in IDA is kept unless OVERWRITE_USER_NAMES = True. Duplicate names get IDA's _N suffix.\n"
              << "import idaapi, ida_name, ida_nalt, ida_bytes\n\n"
              << "EXPECTED_SHA256 = \"" << sha << "\"\nOVERWRITE_USER_NAMES = False\nFORCE_OTHER_BUILD = False\n\nNAMES = [\n";
            for (auto& r : rows) { char b[32]; snprintf(b, sizeof b, "    (0x%X, \"", r.first); o << b << PyStr(r.second->name) << "\"),\n"; }
            o << "]\n\n"
              << "def _apply():\n"
              << "    sha = ida_nalt.retrieve_input_file_sha256()\n"
              << "    sha = sha.hex() if isinstance(sha, (bytes, bytearray)) else (sha or '')\n"
              << "    if sha and sha.lower() != EXPECTED_SHA256 and not FORCE_OTHER_BUILD:\n"
              << "        print('ReverseMe: database input sha256 %s != %s -- different build, NOT applied (set FORCE_OTHER_BUILD)' % (sha, EXPECTED_SHA256))\n"
              << "        return\n"
              << "    base = idaapi.get_imagebase()\n"
              << "    ok = kept = same = bad = 0\n"
              << "    for rva, name in NAMES:\n"
              << "        ea = base + rva\n"
              << "        cur = ida_name.get_name(ea) or ''\n"
              << "        if cur == name:\n"
              << "            same += 1; continue\n"
              << "        if cur and ida_bytes.has_user_name(ida_bytes.get_flags(ea)) and not OVERWRITE_USER_NAMES:\n"
              << "            kept += 1; continue\n"
              << "        flags = ida_name.SN_NOWARN | ida_name.SN_NOCHECK | ida_name.SN_FORCE\n"
              << "        if ida_name.set_name(ea, name, flags) or ida_name.set_name(ea, ida_name.validate_name(name, ida_name.VNT_IDENT) or name, flags):\n"
              << "            ok += 1\n"
              << "        else:\n"
              << "            bad += 1\n"
              << "    print('ReverseMe: %d renamed, %d already named so, %d user names kept, %d failed' % (ok, same, kept, bad))\n\n"
              << "_apply()\n";
        } else if (fmt == "ghidra-py" || fmt == "pyghidra") {
            o << "# Generated by ReverseMe `names " << modName << " export --format ghidra-py`\n"
              << "# Applies " << rows.size() << " name(s) to " << modName << " (sha256 " << sha << ").\n"
              << "# Ghidra 12 runs .py scripts through PyGhidra (launch with support/pyghidraRun, or headless\n"
              << "# `pyghidraRun -H ... -postScript <this>`). Use --format ghidra-java for the stock launcher.\n"
              << "#@category ReverseMe\n"
              << "from ghidra.program.model.symbol import SourceType\n\n"
              << "EXPECTED_SHA256 = \"" << sha << "\"\nOVERWRITE_USER_NAMES = False\nFORCE_OTHER_BUILD = False\n\nNAMES = [\n";
            for (auto& r : rows) { char b[32]; snprintf(b, sizeof b, "    (0x%X, \"", r.first); o << b << PyStr(r.second->name) << "\"),\n"; }
            o << "]\n\n"
              << "def _apply():\n"
              << "    prog = currentProgram\n"
              << "    sha = (prog.getExecutableSHA256() or '').lower()\n"
              << "    if sha and sha != EXPECTED_SHA256 and not FORCE_OTHER_BUILD:\n"
              << "        print('ReverseMe: program sha256 %s != %s -- different build, NOT applied' % (sha, EXPECTED_SHA256))\n"
              << "        return\n"
              << "    base = prog.getImageBase()\n"
              << "    st = prog.getSymbolTable(); fm = prog.getFunctionManager()\n"
              << "    ok = kept = same = bad = 0\n"
              << "    for rva, name in NAMES:\n"
              << "        addr = base.add(rva)\n"
              << "        f = fm.getFunctionAt(addr)\n"
              << "        sym = f.getSymbol() if f is not None else st.getPrimarySymbol(addr)\n"
              << "        if sym is not None and sym.getName() == name:\n"
              << "            same += 1; continue\n"
              << "        if sym is not None and sym.getSource() == SourceType.USER_DEFINED and not OVERWRITE_USER_NAMES:\n"
              << "            kept += 1; continue\n"
              << "        try:\n"
              << "            if f is not None:\n"
              << "                f.setName(name, SourceType.USER_DEFINED)\n"
              << "            else:\n"
              << "                st.createLabel(addr, name, SourceType.USER_DEFINED).setPrimary()\n"
              << "            ok += 1\n"
              << "        except Exception as e:\n"
              << "            bad += 1\n"
              << "    print('ReverseMe: %d renamed, %d already named so, %d user names kept, %d failed' % (ok, same, kept, bad))\n\n"
              << "_apply()\n";
        } else if (fmt == "ghidra-java" || fmt == "ghidra") {
            o << "// Generated by ReverseMe `names " << modName << " export --format ghidra-java`\n"
              << "// Applies " << rows.size() << " name(s) to " << modName << " (sha256 " << sha << ").\n"
              << "// Save as ReverseMeApplyNames.java in a ghidra_scripts dir (the class name must match the file),\n"
              << "// or run headless: analyzeHeadless <proj> <name> -process <prog> -noanalysis -scriptPath <dir> -postScript ReverseMeApplyNames.java\n"
              << "//@category ReverseMe\n"
              << "import ghidra.app.script.GhidraScript;\nimport ghidra.program.model.address.Address;\n"
              << "import ghidra.program.model.listing.Function;\nimport ghidra.program.model.symbol.*;\n\n"
              << "public class ReverseMeApplyNames extends GhidraScript {\n"
              << "    static final String EXPECTED_SHA256 = \"" << sha << "\";\n"
              << "    static final boolean OVERWRITE_USER_NAMES = false, FORCE_OTHER_BUILD = false;\n"
              << "    static final long[] RVAS = {";
            for (size_t i = 0; i < rows.size(); ++i) { char b[24]; snprintf(b, sizeof b, "%s0x%XL", i ? "," : "", rows[i].first); o << b; if (i % 8 == 7) o << "\n        "; }
            o << "};\n    static final String[] NAMES = {";
            for (size_t i = 0; i < rows.size(); ++i) { o << (i ? "," : "") << "\"" << PyStr(rows[i].second->name) << "\""; if (i % 6 == 5) o << "\n        "; }
            o << "};\n\n    @Override public void run() throws Exception {\n"
              << "        String sha = currentProgram.getExecutableSHA256();\n"
              << "        if (sha != null && !sha.equalsIgnoreCase(EXPECTED_SHA256) && !FORCE_OTHER_BUILD) {\n"
              << "            println(\"ReverseMe: program sha256 \" + sha + \" != \" + EXPECTED_SHA256 + \" -- different build, NOT applied\"); return; }\n"
              << "        Address base = currentProgram.getImageBase(); SymbolTable st = currentProgram.getSymbolTable();\n"
              << "        int ok = 0, kept = 0, same = 0, bad = 0;\n"
              << "        for (int i = 0; i < RVAS.length; i++) {\n"
              << "            Address a = base.add(RVAS[i]); Function f = getFunctionAt(a);\n"
              << "            Symbol s = (f != null) ? f.getSymbol() : st.getPrimarySymbol(a);\n"
              << "            if (s != null && s.getName().equals(NAMES[i])) { same++; continue; }\n"
              << "            if (s != null && s.getSource() == SourceType.USER_DEFINED && !OVERWRITE_USER_NAMES) { kept++; continue; }\n"
              << "            try { if (f != null) f.setName(NAMES[i], SourceType.USER_DEFINED);\n"
              << "                  else st.createLabel(a, NAMES[i], SourceType.USER_DEFINED).setPrimary(); ok++; }\n"
              << "            catch (Exception e) { bad++; }\n"
              << "        }\n"
              << "        println(\"ReverseMe: \" + ok + \" renamed, \" + same + \" already named so, \" + kept + \" user names kept, \" + bad + \" failed\");\n"
              << "    }\n}\n";
        } else { std::cerr << "[ERROR] names export: unknown --format '" << fmt << "' (ida-py|ghidra-py|ghidra-java|json|csv)\n"; return 1; }
        if (outPath.empty() || outPath == "-") std::cout << o.str();
        else { std::ofstream f(outPath, std::ios::binary); if (!f) { std::cerr << "[ERROR] cannot write " << outPath << "\n"; return 2; }
               f << o.str(); fprintf(stderr, "// wrote %zu name(s) as %s -> %s\n", rows.size(), fmt.c_str(), outPath.c_str()); }
        return 0;
    }

    // ----------------------------------------------------------------- import
    if (sub == "import") {
        if (from.empty()) { std::cerr << "[ERROR] names import: --from ida|ghidra|file is required\n"; return Usage(); }
        Doc d; std::string err, srcDesc, tmp; std::vector<rmmap::MapItem> mapItems;
        auto cleanup = [&]() { if (!tmp.empty()) { std::error_code ec; std::filesystem::remove_all(tmp, ec); } };
        if (from == "ida") {
            if (pos.size() < 3) { std::cerr << "[ERROR] names import --from ida <db.i64|db.idb>\n"; return 1; }
            std::string db = pos[2];
            if (!rmnames::FileExists(db)) { std::cerr << "[ERROR] no such IDA database: " << db << "\n"; return 2; }
            // Native IDB reader (import/IdbNative.cpp): no IDA, idalib or Python, and it only reads the file, so no copy.
            // Default when the file is a database it understands; --idalib forces the exporter, --native requires this.
            bool gotNative = false;
            if (!forceIdalib) {
                if (rmimport::IsIdbFile(db)) {
                    rmimport::Doc nd; std::string nerr;
                    if (rmimport::ParseIdbNative(db, nd, nerr)) { IdbDocToNames(nd, d); gotNative = true; srcDesc = "IDA database " + db + " (native reader)"; }
                    else if (forceNative) { std::cerr << "[ERROR] native IDB reader: " << nerr << "\n"; return 3; }
                    else fprintf(stderr, "// native IDB reader: %s\n// falling back to idalib\n", nerr.c_str());
                } else if (forceNative) { std::cerr << "[ERROR] --native: " << db << " is not an IDA database\n"; return 3; }
            }
            if (!gotNative) {
            tmp = MakeTempDir(); if (tmp.empty()) { std::cerr << "[ERROR] mkdtemp failed\n"; return 2; }
            std::string use = db;
            if (!noCopy) {   // idalib unpacks/repacks next to the database -- never touch the user's file
                use = tmp + "/" + std::filesystem::path(db).filename().string();
                std::error_code ec; std::filesystem::copy_file(db, use, ec);
                if (ec) { std::cerr << "[ERROR] copying " << db << " -> " << use << ": " << ec.message() << "\n"; cleanup(); return 2; }
            }
            const char* py = getenv("REVERSEME_IDA_PYTHON");
            std::string script = ToolsDir() + "/ida_export_names.py", outJson = tmp + "/ida_names.json";
            std::vector<std::pair<std::string, std::string>> env;
            if (const char* idd = getenv("REVERSEME_IDADIR"); idd && *idd) env.push_back({ "IDADIR", idd });
            std::vector<std::string> args = { (py && *py) ? py : "python3", script, use, "-o", outJson };
            fprintf(stderr, "// running IDA exporter: %s %s %s -o %s\n", args[0].c_str(), script.c_str(), use.c_str(), outJson.c_str());
            int rc = RunProc(args, env);
            if (rc != 0) { std::cerr << "[ERROR] IDA exporter failed (exit " << rc << "). Set REVERSEME_IDA_PYTHON to a python that can `import idapro`\n"
                                        "        (pip install <IDA>/idalib/python/idapro-*.whl) and REVERSEME_IDADIR to the IDA install.\n"; cleanup(); return 3; }
            if (!ParseJsonDoc(ReadFile(outJson), d, err)) { std::cerr << "[ERROR] exporter output: " << err << "\n"; cleanup(); return 3; }
            if (d.tool.empty()) d.tool = "ida";
            srcDesc = "IDA database " + db;
            }
        } else if (from == "ghidra") {
            if (pos.size() < 4) { std::cerr << "[ERROR] names import --from ghidra <project.gpr|project-dir> <program>\n"; return 1; }
            std::string proj = pos[2], program = pos[3], loc, name;
            namespace fs = std::filesystem;
            if (proj.size() > 4 && proj.compare(proj.size() - 4, 4, ".gpr") == 0) { fs::path p(proj); loc = p.parent_path().string(); name = p.stem().string(); }
            else { std::error_code ec; std::vector<std::string> gprs;
                for (auto& e : fs::directory_iterator(proj, ec)) if (e.path().extension() == ".gpr") gprs.push_back(e.path().stem().string());
                if (gprs.size() == 1) { loc = proj; name = gprs[0]; }
                else { fs::path p(proj); loc = p.parent_path().string(); name = p.filename().string(); } }
            if (loc.empty()) loc = ".";
            const char* gh = getenv("REVERSEME_GHIDRA_HOME"); std::string home = (gh && *gh) ? gh : "/opt/ghidra";
            tmp = MakeTempDir(); if (tmp.empty()) { std::cerr << "[ERROR] mkdtemp failed\n"; return 2; }
            std::string outJson = tmp + "/ghidra_names.json";
            std::vector<std::string> args = { home + "/support/analyzeHeadless", loc, name, "-process", program, "-noanalysis", "-readOnly",
                                              "-scriptPath", ToolsDir() + "/ghidra", "-postScript", "ExportNames.java", outJson };
            fprintf(stderr, "// running Ghidra headless (read-only): project %s/%s program %s\n", loc.c_str(), name.c_str(), program.c_str());
            int rc = RunProc(args);
            if (rc != 0 || !rmnames::FileExists(outJson)) { std::cerr << "[ERROR] Ghidra export failed (exit " << rc << "). Is the project open in the GUI (lock)? "
                                                              "Set REVERSEME_GHIDRA_HOME if Ghidra is not in /opt/ghidra.\n"; cleanup(); return 3; }
            if (!ParseJsonDoc(ReadFile(outJson), d, err)) { std::cerr << "[ERROR] Ghidra export output: " << err << "\n"; cleanup(); return 3; }
            if (d.tool.empty()) d.tool = "ghidra";
            srcDesc = "Ghidra project " + loc + "/" + name + " program " + program;
        } else if (from == "file") {
            if (pos.size() < 3) { std::cerr << "[ERROR] names import --from file <names.json|.csv|.txt>\n"; return 1; }
            std::string text = ReadFile(pos[2]);
            if (text.empty()) { std::cerr << "[ERROR] empty or unreadable: " << pos[2] << "\n"; return 2; }
            size_t fc = text.find_first_not_of(" \t\r\n");
            if (fc != std::string::npos && (text[fc] == '{' || text[fc] == '[')) { if (!ParseJsonDoc(text, d, err)) { std::cerr << "[ERROR] " << pos[2] << ": " << err << "\n"; return 2; } }
            else ParseTextDoc(text, d);
            d.tool = "import"; srcDesc = "file " + pos[2];
        } else if (from == "proj") {
            if (pos.size() < 3) { std::cerr << "[ERROR] names import --from proj <file.proj> [--block <name>]\n"; return 1; }
            auto blocks = ParseProjFile(pos[2]);
            if (blocks.empty()) { std::cerr << "[ERROR] no [binary] blocks in " << pos[2] << "\n"; return 2; }
            // Function starts of THIS binary: the fingerprint. A .proj records no hash, so a block is
            // accepted only if its function labels land on this binary's .pdata function starts.
            std::set<uint32_t> starts;
            { NativeAnalyze::Report rep; std::string e; if (NativeAnalyze::Analyze(path, rep, e)) for (auto& fe : rep.functions) starts.insert(fe.beginRva); }
            auto norm = [](std::string x) { x = rmnames::Lower(x); size_t sl = x.find_last_of("/\\"); if (sl != std::string::npos) x = x.substr(sl + 1);
                                             size_t d = x.rfind('.'); if (d != std::string::npos) x.erase(d); return x; };
            std::string want = blockName.empty() ? norm(modName) : rmnames::Lower(blockName);
            struct Cand { size_t idx; size_t fn = 0, onStart = 0; double score = 0; };
            std::vector<Cand> cands;
            for (size_t b = 0; b < blocks.size(); ++b) {
                const ProjBlock& B = blocks[b];
                bool match = blockName.empty() ? (norm(B.name) == want || norm(B.dll) == want) : (rmnames::Lower(B.name) == want);
                if (!match) continue;
                Cand c; c.idx = b; std::vector<Item> fl; SplitLabels(B.labels, "func", fl);
                for (auto& it : fl) { if (IsGenericLabel(it.name) || rmnames::IsAutoName(it.name)) continue; ++c.fn;
                    if (starts.count(rmnames::VaToRva(it.addr, base))) ++c.onStart; }
                c.score = c.fn ? (double)c.onStart / (double)c.fn : 0; cands.push_back(c);
            }
            printf("// proj %s: %zu block(s); candidates for '%s':\n", pos[2].c_str(), blocks.size(), want.c_str());
            for (auto& c : cands) printf("//   [%zu] name=%s dll=%s : %zu named fn labels, %zu (%.1f%%) on this binary's .pdata function starts\n",
                                         c.idx, blocks[c.idx].name.c_str(), blocks[c.idx].dll.c_str(), c.fn, c.onStart, 100.0 * c.score);
            if (cands.empty()) { std::cerr << "[ERROR] no [binary] block matches '" << want << "'. Blocks:"; for (auto& B : blocks) std::cerr << " " << B.name; std::cerr << "\n        pass --block <name>\n"; return 2; }
            std::sort(cands.begin(), cands.end(), [](const Cand& a, const Cand& b) { return a.score > b.score; });
            const Cand& best = cands[0];
            if (best.score < 0.6 && !force) {
                std::cerr << "[ERROR] best block lands only " << (int)(100 * best.score) << "% of its function labels on this binary's function starts: "
                             "it was made for a DIFFERENT build of " << modName << " (" << path << ").\n        Point --dll at the build the labels came from, or --force.\n";
                return 5; }
            const ProjBlock& B = blocks[best.idx];
            SplitLabels(B.labels, "func", d.items); size_t nf = d.items.size();
            SplitLabels(B.dataLabels, "data", d.items);
            std::vector<Item> keep; keep.reserve(d.items.size());
            for (auto& it : d.items) { if (IsGenericLabel(it.name)) { ++d.generic; continue; } keep.push_back(it); }
            d.items.swap(keep);
            DemangleAll(d.items);
            d.tool = "proj"; d.from = B.name;
            char sc[64]; snprintf(sc, sizeof sc, "%.1f%%", 100.0 * best.score);
            srcDesc = "proj " + pos[2] + " block [" + B.name + "] dll=" + B.dll + " (" + sc + " of fn labels on .pdata starts)";
            printf("//   using block [%zu] %s: %zu fn + %zu data label(s), %zu generic (method_N/ctor/dtor/switch...) skipped\n",
                   best.idx, B.name.c_str(), nf, d.items.size() + d.generic - nf, d.generic);
        } else if (from == "map") {
            if (pos.size() < 3) { std::cerr << "[ERROR] names import-map <module> <file.map> [--apply]\n"; return 1; }
            rmmap::MapFile mf; std::string merr;
            if (!rmmap::ReadMapFile(pos[2], mf, merr)) { std::cerr << "[ERROR] " << pos[2] << ": " << merr << "\n"; return 2; }
            if (mf.preferred != base) {
                std::cerr << "[ERROR] the map's preferred load address 0x" << std::hex << mf.preferred << " is not this image's base 0x" << base << std::dec
                          << "\n        (a map of a different build or a rebased image).\n";
                if (!force) return 5; }
            std::vector<uint8_t> mimg; std::vector<ExSec> msecs;
            if (!LoadPeImage(path, mimg, msecs)) { std::cerr << "[ERROR] can't load " << path << "\n"; return 2; }
            std::vector<rmmap::PeSec> ps; for (auto& x : msecs) ps.push_back({ x.name, x.va, (std::max)(x.vs, x.rs), (x.ch & 0x20000000u) != 0, x.vs });
            std::map<uint32_t, uint32_t> pd;
            { NativeAnalyze::Report rep; std::string e; if (NativeAnalyze::Analyze(path, rep, e)) for (auto& fe : rep.functions) pd[fe.beginRva] = fe.endRva > fe.beginRva ? fe.endRva - fe.beginRva : 0; }
            std::vector<rmmap::MapItem> mi; rmmap::MapStats st; rmmap::BuildItems(mf, ps, pd, mi, st);
            mapItems = mi;
            uint32_t peTs = 0; if (mimg.size() > 0x40) { uint32_t e0 = 0; memcpy(&e0, &mimg[0x3C], 4); if ((size_t)e0 + 12 <= mimg.size()) memcpy(&peTs, &mimg[(size_t)e0 + 8], 4); }
            printf("// map %s: module %s, timestamp %08X%s, preferred load address 0x%llX, %zu public(s) + %zu static(s), %zu section(s)\n", pos[2].c_str(), mf.module.c_str(),
                   mf.timestamp, (peTs && peTs != mf.timestamp) ? " (PE header says " : "", (unsigned long long)mf.preferred, mf.publics, mf.statics, mf.sections.size());
            if (peTs && peTs != mf.timestamp) printf("//   NOTE: PE header time stamp is %08X (an XEX image keeps its own); the layout check below decides\n", peTs);
            if (mf.junkBytes) printf("//   ignored %zu byte(s) of binary data after the symbol listing\n", mf.junkBytes);
            printf("//   usable %zu of %zu: %zu function(s), %zu import slot(s), %zu data symbol(s)\n", st.usable, st.total, st.funcs, st.imports, st.dataSyms);
            printf("//   skipped: %zu EH/unwind labels, %zu string-literal pool symbols, %zu absolute/linker-defined, %zu outside the image, %zu duplicate rva\n",
                   st.skippedEh, st.skippedLiteral, st.skippedAbs, st.outsideImage, st.duplicateRva);
            { std::string sc; for (auto& kv : st.perSection) sc += (sc.empty() ? "" : ", ") + kv.first + " " + std::to_string(kv.second);
              printf("//   per section: %s\n", sc.c_str()); }
            printf("//   functions: %zu in code, %zu start exactly on a .pdata function start, %zu have no .pdata entry (%zu sized from the symbol list); size vs .pdata: %zu agree, %zu differ\n",
                   st.funcsInCode, st.funcsOnPdata, st.funcsNoPdata, st.sizeFromMap, st.sizeAgree, st.sizeDiffer);
            double fit = st.pdataTotal ? (double)st.pdataNamed / (double)st.pdataTotal : 1.0;
            if (st.pdataTotal) printf("//   function table: %zu of %zu entries (%.1f%%) start at a function the map names\n", st.pdataNamed, st.pdataTotal, 100.0 * fit);
            double rev = st.funcsInCode ? (double)st.funcsOnPdata / (double)st.funcsInCode : 1.0;   // the other direction: mapped functions on table entries
            if (st.pdataTotal >= 3 && fit < 0.5 && rev < 0.35 && !force) {
                std::cerr << "[ERROR] only " << (int)(100 * fit) << "% of this image's function-table entries start at a function this map names (and " << (int)(100 * rev)
                          << "% of the map's functions are on the table): the map belongs to a DIFFERENT build"
                             " (a link map and its image must come from the same link).\n        Use the map that came with this exact image, or --force.\n"; return 5; }
            { std::vector<size_t> bad; for (auto& m2 : mi) if (m2.func && !pd.empty() && !pd.count(m2.rva)) bad.push_back(&m2 - &mi[0]);
              printf("//   %zu function symbol(s) with no matching .pdata function start (leaf functions without unwind data, or thunks)\n", bad.size()); }
            for (auto& m2 : mi) {
                Item it; it.addr = m2.rva; it.isRva = true; it.name = m2.name; it.kind = m2.func ? "func" : "data";
                it.comment = "obj: " + (m2.lib.empty() ? m2.obj : m2.lib + ":" + m2.obj) + (m2.size ? "\nsize: " + std::to_string(m2.size) : std::string());
                if (m2.isImport) it.comment += "\nimport slot";
                d.items.push_back(std::move(it)); }
            d.tool = "map"; d.from = mf.module; d.imageBase = mf.preferred; d.haveBase = true;
            srcDesc = "link map " + pos[2];
        } else { std::cerr << "[ERROR] names import: unknown --from '" << from << "' (ida|ghidra|file|proj|map)\n"; return 1; }
        cleanup();
        DemangleAll(d.items);   // MSVC-decorated -> short display name; decorated form kept in the note

        // ---- build identity: refuse another build's names ----
        if (!d.sha.empty() && d.sha != sha) {
            std::cerr << "[ERROR] the " << d.tool << " database was made from a DIFFERENT file (input sha256 " << d.sha.substr(0, 16)
                      << "…) than " << path << " (" << sha.substr(0, 16) << "…).\n        RVAs drift between builds, so its names would land on the wrong code. "
                         "Re-run with --force only if you know the layout is identical.\n";
            if (!force) return 5;
        } else if (d.sha.empty() && d.tool != "proj" && d.tool != "map")
            fprintf(stderr, "// note: the source carries no input hash; names are applied to %s (sha %s…) as given\n", path.c_str(), sha.substr(0, 16).c_str());

        std::vector<uint8_t> img; std::vector<ExSec> secs;
        if (!LoadPeImage(path, img, secs)) { std::cerr << "[ERROR] can't load " << path << "\n"; return 2; }
        auto secOf = [&](uint32_t r) -> const ExSec* { for (auto& s : secs) if (r >= s.va && r < s.va + std::max(s.vs, s.rs)) return &s; return nullptr; };

        std::string by = !byOverride.empty() ? byOverride : d.tool;
        auto cur = annot::Load(sha);
        size_t nIn = d.items.size(), nAuto = 0, nKind = 0, nOut = 0, nNotCode = 0, nSame = 0, nKept = 0, nNew = 0, nOver = 0, nDup = 0;
        std::vector<annot::Record> writes; std::vector<std::string> keptEx, overEx; std::set<uint32_t> seen;
        std::map<uint32_t, std::vector<std::string>> foldedNames;   // several names on one address (ICF / COMDAT folding): kept as `also:` aliases
        for (auto& it : d.items) {
            if (rmnames::IsAutoName(it.name)) { ++nAuto; continue; }
            bool isFn = it.kind.empty() || it.kind == "func";
            if (!isFn && (funcsOnly || !it.user)) { ++nKind; continue; }        // IDA string literals (aFoo) etc. are not user names
            uint32_t rva = it.isRva ? (uint32_t)it.addr
                         : (d.haveBase && it.addr >= d.imageBase) ? (uint32_t)(it.addr - d.imageBase) : rmnames::VaToRva(it.addr, base);
            const ExSec* s = secOf(rva);
            if (!s) { ++nOut; continue; }
            if (isFn && !(s->ch & 0x20000000u)) { ++nNotCode; continue; }
            if (!seen.insert(rva).second) { ++nDup; if (isFn) foldedNames[rva].push_back(it.name); continue; }
            auto ci = cur.find(rva);
            annot::Record r; bool had = ci != cur.end();
            if (had) r = ci->second;
            if (had && r.name == it.name) { ++nSame; continue; }
            // a library-signature name (by=sig:*) is the weakest real name: any import replaces it
            if (had && !r.name.empty() && !rmnames::IsAutoName(r.name) && !force && r.by.compare(0, 4, "sig:") != 0) {
                ++nKept; if (keptEx.size() < 5) { char b[32]; snprintf(b, sizeof b, "+0x%X ", rva); keptEx.push_back(b + r.name + " (by " + r.by + ") kept over " + it.name); }
                continue; }
            if (had && !r.name.empty() && !rmnames::IsAutoName(r.name)) { ++nOver; if (overEx.size() < 5) { char b[32]; snprintf(b, sizeof b, "+0x%X ", rva); overEx.push_back(b + r.name + " -> " + it.name); } }
            else ++nNew;
            r.rva = rva; r.name = it.name; r.by = by; r.confidence = conf; r.module = modName; r.ts = annot::NowStamp();
            r.evidence = "imported from " + srcDesc + (d.sha.empty() ? std::string(" (no input hash in source)") : std::string(" (input sha256 matches)"));
            {
                std::string n2;
                if (!it.comment.empty()) n2 = it.comment;
                if (!it.proto.empty()) n2 += (n2.empty() ? "" : "\n") + std::string("proto: ") + it.proto;
                if (r.note.empty()) r.note = n2;
                if (!it.decorated.empty() && r.note.find(it.decorated) == std::string::npos)
                    r.note += (r.note.empty() ? "" : "\n") + std::string("decorated: ") + it.decorated;
                if (it.kind == "data" && std::find(r.tags.begin(), r.tags.end(), "global") == r.tags.end()) r.tags.push_back("global");
            }
            writes.push_back(r);
        }
        for (auto& w : writes) {                                   // aliases: the other names the source gave this address
            auto f = foldedNames.find(w.rva); if (f == foldedNames.end()) continue;
            std::string al; for (auto& n : f->second) if (n != w.name && al.find(n) == std::string::npos) al += (al.empty() ? "" : " ; ") + n;
            if (!al.empty() && w.note.find("also: ") == std::string::npos) w.note += (w.note.empty() ? "" : "\n") + std::string("also: ") + al;
        }
        printf("// names import %s: %zu item(s) from %s\n", modName.c_str(), nIn, srcDesc.c_str());
        printf("//   %zu new, %zu overwritten%s, %zu unchanged, %zu kept (existing better name; --force to overwrite)\n",
               nNew, nOver, force ? " (--force)" : "", nSame, nKept);
        printf("//   skipped: %zu auto names, %zu non-user data/labels%s, %zu outside the image, %zu func names not in code, %zu duplicate rva\n",
               nAuto, nKind, funcsOnly ? " (--funcs-only)" : "", nOut, nNotCode, nDup);
        for (auto& e : keptEx) printf("//   kept   %s\n", e.c_str());
        for (auto& e : overEx) printf("//   over   %s\n", e.c_str());
        if (nIn && (nOut + nNotCode) * 2 > nIn) printf("// WARNING: most addresses do not land in this image's code -- wrong build or wrong image base?\n");
        if (mapVerb && dry && !applyMap) {   // proposals: show a sample, write nothing
            size_t shown = 0; for (auto& w : writes) { if (shown++ >= (size_t)(maxN > 0 ? maxN : 12)) break; printf("//   propose +0x%X  %s\n", w.rva, w.name.c_str()); }
            printf("// proposals only: %zu record(s) would be written (by=%s); re-run with --apply to write them to %s\n", writes.size(), by.c_str(), annot::PathForBuild(sha).c_str());
            return 0; }
        if (dry) { printf("// --dry-run: nothing written (%zu record(s) would be appended to %s)\n", writes.size(), annot::PathForBuild(sha).c_str()); return 0; }
        for (auto& r : writes) { std::string werr; if (!annot::Append(sha, r, werr)) { std::cerr << "[ERROR] " << werr << "\n"; return 2; } }
        rmnames::Invalidate();
        printf("// wrote %zu record(s) (by=%s) to %s\n", writes.size(), by.c_str(), annot::PathForBuild(sha).c_str());
        if (!mapItems.empty()) {   // the object-file attribution, for the SQL table map_symbols (db <m> / db <m> --map)
            bincache::EnsureCacheDir(); std::string mp = bincache::BinCacheDir(sha) + "/mapsyms_" + sha.substr(0, 16) + ".tsv", me;
            if (rmmap::SaveSidecar(mp, mapItems, me)) printf("// wrote %zu map symbol(s) (object/library attribution) to %s\n", mapItems.size(), mp.c_str());
            else fprintf(stderr, "[WARN] %s\n", me.c_str());
        }
        return 0;
    }

    return Usage();   // unreachable: every subcommand in kSubs is handled above
}

} // namespace namesverb

static int RunNames(int argc, char** argv) { return namesverb::Run(argc, argv); }
